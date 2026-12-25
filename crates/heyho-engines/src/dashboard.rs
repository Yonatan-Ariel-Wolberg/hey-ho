// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **VectorPlot**, **FlowSketch** & **MetricBoard** — Multi-Panel Plots, Native Diagrams & Zero-CDN Offline Dashboards.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero external CDN URLs or network fetches; strict `xml_escape` XSS sanitization across all SVG/HTML labels and attributes; finite-value and strictly-positive `log10` axis validation.
//! - **Key Public APIs:** `VectorPlot`, `PlotSeries`, `PanelChartKind`, `PlotPanel`, `MultiPanelFigure`, `FlowSketch`, `DiagramKind`, `SmartDiagram`, `MetricBoard`, `KpiTrend`, `KpiCard`, `DashboardPlot`, `DashboardDiagram`, `DashboardTable`, `ReactiveDashboard`
//!
//! Composes 11-type multi-panel Okabe-Ito **VectorPlot** figures, 7-family native **FlowSketch**
//! diagrams, and self-contained offline **MetricBoard** HTML5 dashboards with live client-side
//! cross-filtering and sortable **TabulaPress** tables.

use crate::charts::OKABE_ITO_PALETTE;
use crate::table_exporter::{to_html as export_table_html, PublicationTable, TableFormatSpec};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::xml::xml_escape;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, VecDeque};

// ===========================================================================
// PART 1: VectorPlot (MultiPanelFigure)
// ===========================================================================

/// Convenience product-name alias for [`MultiPanelFigure`].
pub type VectorPlot = MultiPanelFigure;

/// One plotted data series with optional symmetric y error bars and point labels.
#[derive(Clone, Debug, PartialEq)]
pub struct PlotSeries {
    pub name: String,
    pub x: Vec<f64>,
    pub y: Vec<f64>,
    pub y_err: Vec<f64>,
    pub color: Option<String>,
    pub labels: Vec<String>,
}

impl PlotSeries {
    #[must_use]
    pub fn new(name: impl Into<String>, x: Vec<f64>, y: Vec<f64>) -> Self {
        Self {
            name: name.into(),
            x,
            y,
            y_err: Vec::new(),
            color: None,
            labels: Vec::new(),
        }
    }
}

/// Orientation for a reference threshold line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefOrientation {
    Horizontal,
    Vertical,
}

/// Reference guideline drawn across a panel plot area.
#[derive(Clone, Debug, PartialEq)]
pub struct ReferenceLine {
    pub orientation: RefOrientation,
    pub value: f64,
    pub label: Option<String>,
    pub color: Option<String>,
    pub dashed: bool,
}

/// Text callout positioned in panel data coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct TextAnnotation {
    pub x: f64,
    pub y: f64,
    pub text: String,
    pub color: Option<String>,
}

/// Five-number summary plus optional outlier points for [`PanelChartKind::BoxPlot`].
#[derive(Clone, Debug, PartialEq)]
pub struct BoxPlotGroup {
    pub label: String,
    pub min: f64,
    pub q1: f64,
    pub median: f64,
    pub q3: f64,
    pub max: f64,
    pub outliers: Vec<f64>,
}

/// Raw numeric sample distribution for [`PanelChartKind::Violin`].
#[derive(Clone, Debug, PartialEq)]
pub struct ViolinGroup {
    pub label: String,
    pub samples: Vec<f64>,
}

/// Effect-size study entry for [`PanelChartKind::ForestPlot`].
#[derive(Clone, Debug, PartialEq)]
pub struct ForestEntry {
    pub label: String,
    pub estimate: f64,
    pub ci_low: f64,
    pub ci_high: f64,
    pub is_summary: bool,
}

/// Step contribution entry for [`PanelChartKind::Waterfall`].
#[derive(Clone, Debug, PartialEq)]
pub struct WaterfallBar {
    pub label: String,
    pub delta: f64,
    pub is_total: bool,
}

/// All 11 publication chart types supported per panel in **VectorPlot**.
#[derive(Clone, Debug, PartialEq)]
pub enum PanelChartKind {
    Scatter {
        series: Vec<PlotSeries>,
    },
    Line {
        series: Vec<PlotSeries>,
    },
    Bar {
        categories: Vec<String>,
        values: Vec<f64>,
        errors: Vec<f64>,
    },
    GroupedBar {
        categories: Vec<String>,
        series: Vec<PlotSeries>,
    },
    BoxPlot {
        groups: Vec<BoxPlotGroup>,
    },
    Violin {
        groups: Vec<ViolinGroup>,
    },
    Heatmap {
        row_labels: Vec<String>,
        col_labels: Vec<String>,
        values: Vec<Vec<f64>>,
        show_values: bool,
    },
    Histogram {
        values: Vec<f64>,
        bins: usize,
    },
    ForestPlot {
        rows: Vec<ForestEntry>,
        null_value: f64,
    },
    RocPrCurve {
        series: Vec<PlotSeries>,
        is_pr: bool,
        auc_values: Vec<f64>,
    },
    Waterfall {
        bars: Vec<WaterfallBar>,
    },
}

/// One subplot panel inside a [`MultiPanelFigure`].
#[derive(Clone, Debug, PartialEq)]
pub struct PlotPanel {
    pub panel_label: Option<String>,
    pub title: String,
    pub x_label: String,
    pub y_label: String,
    pub log_x: bool,
    pub log_y: bool,
    pub show_legend: bool,
    pub reference_lines: Vec<ReferenceLine>,
    pub annotations: Vec<TextAnnotation>,
    pub kind: PanelChartKind,
}

impl PlotPanel {
    #[must_use]
    pub fn new(title: impl Into<String>, kind: PanelChartKind) -> Self {
        Self {
            panel_label: None,
            title: title.into(),
            x_label: String::new(),
            y_label: String::new(),
            log_x: false,
            log_y: false,
            show_legend: true,
            reference_lines: Vec::new(),
            annotations: Vec::new(),
            kind,
        }
    }
}

/// Multi-panel (`rows x cols`) publication SVG compositor (**VectorPlot**).
#[derive(Clone, Debug, PartialEq)]
pub struct MultiPanelFigure {
    pub rows: usize,
    pub cols: usize,
    pub panel_width: f64,
    pub panel_height: f64,
    pub title: Option<String>,
    /// Concise List-of-Figures (LOF) short header.
    pub short_caption: Option<String>,
    /// Full descriptive figure caption.
    pub caption: Option<String>,
    pub panels: Vec<PlotPanel>,
}

impl MultiPanelFigure {
    /// Emits a LaTeX `\caption[short]{full}` snippet for seamless thesis embedding.
    #[must_use]
    pub fn latex_caption(&self) -> String {
        let full = self.caption.as_deref().unwrap_or("");
        if let Some(short) = &self.short_caption {
            format!("\\caption[{short}]{{{full}}}")
        } else {
            format!("\\caption{{{full}}}")
        }
    }

    /// Renders the complete multi-panel grid into a crisp, self-contained vector SVG.
    pub fn render_svg(&self) -> Result<String> {
        if self.rows == 0 || self.cols == 0 || self.panels.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "MultiPanelFigure requires rows >= 1, cols >= 1, and >= 1 panel".into(),
            ));
        }
        if !self.panel_width.is_finite()
            || !self.panel_height.is_finite()
            || self.panel_width < 120.0
            || self.panel_height < 120.0
        {
            return Err(HeyHoError::InvalidFormat(
                "MultiPanelFigure panel dimensions must be finite and >= 120".into(),
            ));
        }

        let gap = 18.0;
        let top_header = if self.title.is_some() { 42.0 } else { 12.0 };
        let footer_h = if self.caption.is_some() { 42.0 } else { 12.0 };
        let total_w = self.cols as f64 * self.panel_width + (self.cols + 1) as f64 * gap;
        let total_h = top_header
            + self.rows as f64 * self.panel_height
            + (self.rows + 1) as f64 * gap
            + footer_h;

        let short_meta = self
            .short_caption
            .as_deref()
            .or(self.title.as_deref())
            .unwrap_or("VectorPlot Figure");
        let desc_meta = self.caption.as_deref().unwrap_or(short_meta);

        let mut svg = String::with_capacity(8192);
        svg.push_str(&format!(
            concat!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_w:.1} {total_h:.1}" "##,
                r##"width="{total_w:.0}" height="{total_h:.0}" preserveAspectRatio="xMidYMid meet" "##,
                r##"shape-rendering="geometricPrecision" data-engine="VectorPlot" "##,
                r##"data-short-caption="{short_attr}" font-family="DejaVu Sans, Helvetica, Arial, sans-serif">"##,
                "\n<title>{short_attr}</title>\n<desc>{desc_attr}</desc>\n",
                r##"<rect x="0" y="0" width="{total_w:.1}" height="{total_h:.1}" fill="#ffffff"/>"##,
                "\n"
            ),
            total_w = total_w,
            total_h = total_h,
            short_attr = xml_escape(short_meta),
            desc_attr = xml_escape(desc_meta)
        ));

        if let Some(title) = &self.title {
            svg.push_str(&format!(
                r##"<text x="{:.1}" y="28.0" text-anchor="middle" font-size="16" font-weight="700" fill="#111827">{}</text>"##,
                total_w * 0.5,
                xml_escape(title)
            ));
            svg.push('\n');
        }

        for (idx, panel) in self.panels.iter().enumerate() {
            let r = idx / self.cols;
            let c = idx % self.cols;
            if r >= self.rows {
                break;
            }
            let ox = gap + c as f64 * (self.panel_width + gap);
            let oy = top_header + gap + r as f64 * (self.panel_height + gap);
            let auto_lbl = format!("({})", ((b'A' + (idx % 26) as u8) as char));
            let label = panel.panel_label.as_deref().unwrap_or(&auto_lbl);
            svg.push_str(&format!(
                r##"<g transform="translate({ox:.1},{oy:.1})" class="vectorplot-panel" data-panel="{idx}">"##
            ));
            svg.push('\n');
            render_single_panel(panel, label, self.panel_width, self.panel_height, &mut svg)?;
            svg.push_str("</g>\n");
        }

        if let Some(cap) = &self.caption {
            let cap_y = total_h - 14.0;
            svg.push_str(&format!(
                r##"<text x="{gap:.1}" y="{cap_y:.1}" font-size="11" fill="#374151">{}</text>"##,
                xml_escape(cap)
            ));
            svg.push('\n');
        }

        svg.push_str("</svg>\n");
        Ok(svg)
    }
}

// Enforce finite coordinates and strictly positive domain on `log10` axes before layout.
fn transform_coord(val: f64, is_log: bool, axis: &str) -> Result<f64> {
    if !val.is_finite() {
        return Err(HeyHoError::InvalidFormat(format!(
            "non-finite {axis} coordinate ({val})"
        )));
    }
    if is_log {
        if val <= 0.0 {
            return Err(HeyHoError::InvalidFormat(format!(
                "log10 {axis} axis requires strictly positive values, got {val}"
            )));
        }
        Ok(val.log10())
    } else {
        Ok(val)
    }
}

fn format_tick(val: f64, is_log: bool) -> String {
    if is_log {
        if (val - val.round()).abs() < 1e-6 {
            format!("10^{}", val.round() as i64)
        } else {
            format!("{:.2}", 10.0_f64.powf(val))
        }
    } else if val.abs() >= 1000.0 || (val != 0.0 && val.abs() < 0.01) {
        format!("{val:.1e}")
    } else if (val - val.round()).abs() < 1e-6 {
        format!("{}", val.round() as i64)
    } else {
        format!("{val:.2}")
    }
}

fn nice_range(min_v: f64, max_v: f64, pad_frac: f64) -> (f64, f64) {
    if !min_v.is_finite() || !max_v.is_finite() {
        return (0.0, 1.0);
    }
    if (max_v - min_v).abs() < 1e-12 {
        let delta = min_v.abs().max(1.0) * 0.1;
        return (min_v - delta, max_v + delta);
    }
    let span = max_v - min_v;
    (min_v - span * pad_frac, max_v + span * pad_frac)
}

fn series_color(series: &PlotSeries, idx: usize) -> &str {
    series
        .color
        .as_deref()
        .unwrap_or(OKABE_ITO_PALETTE[idx % OKABE_ITO_PALETTE.len()])
}

#[allow(clippy::too_many_arguments)]
fn render_axes_frame(
    px: f64,
    py: f64,
    pw: f64,
    ph: f64,
    x_min: f64,
    x_max: f64,
    y_min: f64,
    y_max: f64,
    panel: &PlotPanel,
    draw_x_ticks: bool,
    draw_y_ticks: bool,
    out: &mut String,
) {
    out.push_str(&format!(
        r##"<rect x="{px:.1}" y="{py:.1}" width="{pw:.1}" height="{ph:.1}" fill="#fcfdff" stroke="#cbd5e1" stroke-width="1"/>"##
    ));
    out.push('\n');

    let ticks = 5usize;
    if draw_y_ticks {
        let y_vals: Vec<f64> = if panel.log_y
            && (y_max - y_min) >= 1.0
            && (y_max - y_min) <= 10.0
            && (y_min - y_min.round()).abs() < 1e-6
            && (y_max - y_max.round()).abs() < 1e-6
        {
            (y_min.round() as i64..=y_max.round() as i64)
                .map(|k| k as f64)
                .collect()
        } else {
            (0..=ticks)
                .map(|i| y_min + (i as f64 / ticks as f64) * (y_max - y_min))
                .collect()
        };
        for val in y_vals {
            let frac = (val - y_min) / (y_max - y_min).max(1e-12);
            let sy = py + ph - frac * ph;
            out.push_str(&format!(
                r##"<line x1="{px:.1}" y1="{sy:.1}" x2="{:.1}" y2="{sy:.1}" stroke="#e2e8f0" stroke-width="0.8"/>"##,
                px + pw
            ));
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="#475569">{}</text>"##,
                px - 6.0,
                sy + 3.2,
                xml_escape(&format_tick(val, panel.log_y))
            ));
            out.push('\n');
        }
    }
    if draw_x_ticks {
        let x_vals: Vec<f64> = if panel.log_x
            && (x_max - x_min) >= 1.0
            && (x_max - x_min) <= 10.0
            && (x_min - x_min.round()).abs() < 1e-6
            && (x_max - x_max.round()).abs() < 1e-6
        {
            (x_min.round() as i64..=x_max.round() as i64)
                .map(|k| k as f64)
                .collect()
        } else {
            (0..=ticks)
                .map(|i| x_min + (i as f64 / ticks as f64) * (x_max - x_min))
                .collect()
        };
        for val in x_vals {
            let frac = (val - x_min) / (x_max - x_min).max(1e-12);
            let sx = px + frac * pw;
            out.push_str(&format!(
                r##"<line x1="{sx:.1}" y1="{py:.1}" x2="{sx:.1}" y2="{:.1}" stroke="#e2e8f0" stroke-width="0.8"/>"##,
                py + ph
            ));
            out.push_str(&format!(
                r##"<text x="{sx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#475569">{}</text>"##,
                py + ph + 14.0,
                xml_escape(&format_tick(val, panel.log_x))
            ));
            out.push('\n');
        }
    }

    // Crisp axis lines.
    out.push_str(&format!(
        r##"<line x1="{px:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#1e293b" stroke-width="1.2"/>"##,
        py + ph,
        px + pw,
        py + ph
    ));
    out.push_str(&format!(
        r##"<line x1="{px:.1}" y1="{py:.1}" x2="{px:.1}" y2="{:.1}" stroke="#1e293b" stroke-width="1.2"/>"##,
        py + ph
    ));
    out.push('\n');
}

#[allow(clippy::too_many_arguments)]
fn render_overlays(
    panel: &PlotPanel,
    px: f64,
    py: f64,
    pw: f64,
    ph: f64,
    x_min: f64,
    x_max: f64,
    y_min: f64,
    y_max: f64,
    out: &mut String,
) -> Result<()> {
    let map_x = |v: f64| px + ((v - x_min) / (x_max - x_min).max(1e-12)) * pw;
    let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;

    for rl in &panel.reference_lines {
        let color = rl.color.as_deref().unwrap_or("#64748b");
        let dash = if rl.dashed {
            r##" stroke-dasharray="5,3""##
        } else {
            ""
        };
        match rl.orientation {
            RefOrientation::Horizontal => {
                let tv = transform_coord(rl.value, panel.log_y, "reference_line.y")?;
                let sy = map_y(tv).clamp(py, py + ph);
                out.push_str(&format!(
                    r##"<line x1="{px:.1}" y1="{sy:.1}" x2="{:.1}" y2="{sy:.1}" stroke="{}" stroke-width="1.2"{dash}/>"##,
                    px + pw,
                    xml_escape(color)
                ));
                if let Some(lbl) = &rl.label {
                    out.push_str(&format!(
                        r##"<text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9" fill="{}">{}</text>"##,
                        px + pw - 4.0,
                        sy - 3.0,
                        xml_escape(color),
                        xml_escape(lbl)
                    ));
                }
            }
            RefOrientation::Vertical => {
                let tv = transform_coord(rl.value, panel.log_x, "reference_line.x")?;
                let sx = map_x(tv).clamp(px, px + pw);
                out.push_str(&format!(
                    r##"<line x1="{sx:.1}" y1="{py:.1}" x2="{sx:.1}" y2="{:.1}" stroke="{}" stroke-width="1.2"{dash}/>"##,
                    py + ph,
                    xml_escape(color)
                ));
                if let Some(lbl) = &rl.label {
                    out.push_str(&format!(
                        r##"<text x="{:.1}" y="{:.1}" font-size="9" fill="{}">{}</text>"##,
                        sx + 4.0,
                        py + 12.0,
                        xml_escape(color),
                        xml_escape(lbl)
                    ));
                }
            }
        }
        out.push('\n');
    }

    for ann in &panel.annotations {
        let tx = transform_coord(ann.x, panel.log_x, "annotation.x")?;
        let ty = transform_coord(ann.y, panel.log_y, "annotation.y")?;
        let sx = map_x(tx).clamp(px + 4.0, px + pw - 4.0);
        let sy = map_y(ty).clamp(py + 10.0, py + ph - 4.0);
        let color = ann.color.as_deref().unwrap_or("#0f172a");
        out.push_str(&format!(
            r##"<text x="{sx:.1}" y="{sy:.1}" font-size="9.5" font-weight="600" fill="{}">{}</text>"##,
            xml_escape(color),
            xml_escape(&ann.text)
        ));
        out.push('\n');
    }
    Ok(())
}

fn render_legend(items: &[(String, String)], px: f64, py: f64, pw: f64, out: &mut String) {
    if items.is_empty() {
        return;
    }
    let box_w = 112.0_f64.min(pw * 0.45);
    let box_h = items.len() as f64 * 14.0 + 10.0;
    let lx = px + pw - box_w - 6.0;
    let ly = py + 6.0;
    out.push_str(&format!(
        r##"<rect x="{lx:.1}" y="{ly:.1}" width="{box_w:.1}" height="{box_h:.1}" rx="3" fill="#ffffff" fill-opacity="0.9" stroke="#cbd5e1" stroke-width="0.8"/>"##
    ));
    out.push('\n');
    for (i, (name, color)) in items.iter().enumerate() {
        let iy = ly + 13.0 + i as f64 * 14.0;
        out.push_str(&format!(
            r##"<rect x="{:.1}" y="{:.1}" width="9" height="9" rx="1.5" fill="{}"/>"##,
            lx + 6.0,
            iy - 7.5,
            xml_escape(color)
        ));
        out.push_str(&format!(
            r##"<text x="{:.1}" y="{iy:.1}" font-size="9" fill="#1e293b">{}</text>"##,
            lx + 19.0,
            xml_escape(name)
        ));
        out.push('\n');
    }
}

fn heatmap_color(norm: f64) -> String {
    // Perceptually clean blue-white-vermilion diverging scale (colorblind-safe).
    let t = norm.clamp(0.0, 1.0);
    let (r, g, b) = if t < 0.5 {
        let u = t * 2.0;
        (
            (0.0 + 248.0 * u) as u8,
            (114.0 + 136.0 * u) as u8,
            (178.0 + 74.0 * u) as u8,
        )
    } else {
        let u = (t - 0.5) * 2.0;
        (
            (248.0 - 35.0 * u) as u8,
            (250.0 - 156.0 * u) as u8,
            (252.0 - 252.0 * u) as u8,
        )
    };
    format!("#{r:02x}{g:02x}{b:02x}")
}

fn render_single_panel(
    panel: &PlotPanel,
    panel_label: &str,
    w: f64,
    h: f64,
    out: &mut String,
) -> Result<()> {
    // Panel frame card.
    out.push_str(&format!(
        r##"<rect x="0" y="0" width="{w:.1}" height="{h:.1}" rx="6" fill="#ffffff" stroke="#e2e8f0" stroke-width="1"/>"##
    ));
    out.push('\n');
    // Bold (A)/(B) label + panel title.
    out.push_str(&format!(
        r##"<text x="10" y="20" font-size="13" font-weight="700" fill="#0f172a">{}</text>"##,
        xml_escape(panel_label)
    ));
    out.push_str(&format!(
        r##"<text x="{:.1}" y="20" text-anchor="middle" font-size="12" font-weight="600" fill="#1e293b">{}</text>"##,
        w * 0.5 + 8.0,
        xml_escape(&panel.title)
    ));
    out.push('\n');

    let left_pad = match &panel.kind {
        PanelChartKind::ForestPlot { .. } | PanelChartKind::Heatmap { .. } => 86.0,
        _ => 56.0,
    };
    let right_pad = match &panel.kind {
        PanelChartKind::Heatmap { .. } => 50.0,
        _ => 18.0,
    };
    let top_pad = 32.0;
    let bottom_pad = 44.0;
    let px = left_pad;
    let py = top_pad;
    let pw = (w - left_pad - right_pad).max(40.0);
    let ph = (h - top_pad - bottom_pad).max(40.0);

    // Axis titles.
    if !panel.x_label.is_empty() {
        out.push_str(&format!(
            r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" fill="#334155">{}</text>"##,
            px + pw * 0.5,
            h - 8.0,
            xml_escape(&panel.x_label)
        ));
        out.push('\n');
    }
    if !panel.y_label.is_empty() {
        let cy = py + ph * 0.5;
        out.push_str(&format!(
            r##"<text x="14" y="{cy:.1}" text-anchor="middle" font-size="10.5" fill="#334155" transform="rotate(-90 14 {cy:.1})">{}</text>"##,
            xml_escape(&panel.y_label)
        ));
        out.push('\n');
    }

    match &panel.kind {
        PanelChartKind::Scatter { series } | PanelChartKind::Line { series } => {
            let is_line = matches!(panel.kind, PanelChartKind::Line { .. });
            if series.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "empty Scatter/Line series".into(),
                ));
            }
            let mut xs = Vec::new();
            let mut ys = Vec::new();
            for s in series {
                if s.x.len() != s.y.len() || s.x.is_empty() {
                    return Err(HeyHoError::InvalidFormat(
                        "mismatched or empty x/y series".into(),
                    ));
                }
                for i in 0..s.x.len() {
                    xs.push(transform_coord(s.x[i], panel.log_x, "x")?);
                    let ty = transform_coord(s.y[i], panel.log_y, "y")?;
                    ys.push(ty);
                    if let Some(&err) = s.y_err.get(i) {
                        if err.is_finite() && err > 0.0 && !panel.log_y {
                            ys.push(ty - err);
                            ys.push(ty + err);
                        }
                    }
                }
            }
            let raw_x_min = xs.iter().copied().fold(f64::INFINITY, f64::min);
            let raw_x_max = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let (x_min, x_max) = if panel.log_x {
                (
                    raw_x_min.floor(),
                    raw_x_max.ceil().max(raw_x_min.floor() + 1.0),
                )
            } else {
                nice_range(raw_x_min, raw_x_max, 0.06)
            };
            let raw_y_min = ys.iter().copied().fold(f64::INFINITY, f64::min);
            let raw_y_max = ys.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let (y_min, y_max) = if panel.log_y {
                (
                    raw_y_min.floor(),
                    raw_y_max.ceil().max(raw_y_min.floor() + 1.0),
                )
            } else {
                nice_range(raw_y_min, raw_y_max, 0.08)
            };
            render_axes_frame(
                px, py, pw, ph, x_min, x_max, y_min, y_max, panel, true, true, out,
            );

            let map_x = |v: f64| px + ((v - x_min) / (x_max - x_min).max(1e-12)) * pw;
            let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;

            let mut legend_items = Vec::new();
            for (s_idx, s) in series.iter().enumerate() {
                let col = series_color(s, s_idx);
                legend_items.push((s.name.clone(), col.to_string()));
                let mut pts = Vec::with_capacity(s.x.len());
                for i in 0..s.x.len() {
                    let sx = map_x(transform_coord(s.x[i], panel.log_x, "x")?);
                    let ty = transform_coord(s.y[i], panel.log_y, "y")?;
                    let sy = map_y(ty);
                    pts.push((sx, sy));
                    if let Some(&err) = s.y_err.get(i) {
                        if err.is_finite() && err > 0.0 {
                            let (lo, hi) = if panel.log_y {
                                ((s.y[i] - err).max(1e-9).log10(), (s.y[i] + err).log10())
                            } else {
                                (ty - err, ty + err)
                            };
                            let y_lo = map_y(lo);
                            let y_hi = map_y(hi);
                            out.push_str(&format!(
                                r##"<line x1="{sx:.1}" y1="{y_hi:.1}" x2="{sx:.1}" y2="{y_lo:.1}" stroke="{col}" stroke-width="1.2"/>"##
                            ));
                            out.push_str(&format!(
                                r##"<line x1="{:.1}" y1="{y_hi:.1}" x2="{:.1}" y2="{y_hi:.1}" stroke="{col}" stroke-width="1.2"/>"##,
                                sx - 3.5, sx + 3.5
                            ));
                            out.push_str(&format!(
                                r##"<line x1="{:.1}" y1="{y_lo:.1}" x2="{:.1}" y2="{y_lo:.1}" stroke="{col}" stroke-width="1.2"/>"##,
                                sx - 3.5, sx + 3.5
                            ));
                        }
                    }
                }
                if is_line && pts.len() >= 2 {
                    let path_d: String = pts
                        .iter()
                        .enumerate()
                        .map(|(i, (x, y))| {
                            if i == 0 {
                                format!("M{x:.1},{y:.1}")
                            } else {
                                format!("L{x:.1},{y:.1}")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    out.push_str(&format!(
                        r##"<path d="{path_d}" fill="none" stroke="{col}" stroke-width="2"/>"##
                    ));
                    out.push('\n');
                }
                for (i, &(sx, sy)) in pts.iter().enumerate() {
                    let r = if is_line { 3.0 } else { 3.8 };
                    out.push_str(&format!(
                        r##"<circle cx="{sx:.1}" cy="{sy:.1}" r="{r:.1}" fill="{col}" fill-opacity="0.88" stroke="#ffffff" stroke-width="0.7"/>"##
                    ));
                    if let Some(lbl) = s.labels.get(i) {
                        if !lbl.is_empty() {
                            out.push_str(&format!(
                                r##"<text x="{:.1}" y="{:.1}" font-size="8.5" fill="#334155">{}</text>"##,
                                sx + 5.0,
                                sy - 4.0,
                                xml_escape(lbl)
                            ));
                        }
                    }
                }
                out.push('\n');
            }
            render_overlays(panel, px, py, pw, ph, x_min, x_max, y_min, y_max, out)?;
            if panel.show_legend && legend_items.len() > 1 {
                render_legend(&legend_items, px, py, pw, out);
            }
        }
        PanelChartKind::Bar {
            categories,
            values,
            errors,
        } => {
            if categories.is_empty() || categories.len() != values.len() {
                return Err(HeyHoError::InvalidFormat(
                    "Bar requires matching non-empty categories/values".into(),
                ));
            }
            let mut y_lo = 0.0_f64;
            let mut y_hi = 0.0_f64;
            for (i, &v) in values.iter().enumerate() {
                let tv = transform_coord(v, panel.log_y, "bar.value")?;
                let err = errors.get(i).copied().unwrap_or(0.0);
                y_lo = y_lo.min(tv - err);
                y_hi = y_hi.max(tv + err);
            }
            let (y_min, y_max) = nice_range(y_lo, y_hi, 0.1);
            let y_min = if y_lo >= 0.0 && !panel.log_y {
                0.0
            } else {
                y_min
            };
            render_axes_frame(
                px,
                py,
                pw,
                ph,
                0.0,
                categories.len() as f64,
                y_min,
                y_max,
                panel,
                false,
                true,
                out,
            );

            let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;
            let base_y = map_y(if y_min <= 0.0 && y_max >= 0.0 {
                0.0
            } else {
                y_min
            });
            let slot = pw / categories.len() as f64;
            let bw = (slot * 0.62).max(8.0);

            for (i, (cat, &v)) in categories.iter().zip(values.iter()).enumerate() {
                let tv = transform_coord(v, panel.log_y, "bar.value")?;
                let cx = px + (i as f64 + 0.5) * slot;
                let top_y = map_y(tv);
                let rect_y = top_y.min(base_y);
                let rect_h = (base_y - top_y).abs().max(1.0);
                let col = OKABE_ITO_PALETTE[i % OKABE_ITO_PALETTE.len()];
                out.push_str(&format!(
                    r##"<rect x="{:.1}" y="{rect_y:.1}" width="{bw:.1}" height="{rect_h:.1}" fill="{col}" rx="2" data-category="{}"/>"##,
                    cx - bw * 0.5,
                    xml_escape(cat)
                ));
                if let Some(&err) = errors.get(i) {
                    if err.is_finite() && err > 0.0 && !panel.log_y {
                        let e_hi = map_y(tv + err);
                        let e_lo = map_y(tv - err);
                        out.push_str(&format!(
                            r##"<line x1="{cx:.1}" y1="{e_hi:.1}" x2="{cx:.1}" y2="{e_lo:.1}" stroke="#0f172a" stroke-width="1.2"/>"##
                        ));
                        out.push_str(&format!(
                            r##"<line x1="{:.1}" y1="{e_hi:.1}" x2="{:.1}" y2="{e_hi:.1}" stroke="#0f172a" stroke-width="1.2"/>"##,
                            cx - 4.0, cx + 4.0
                        ));
                        out.push_str(&format!(
                            r##"<line x1="{:.1}" y1="{e_lo:.1}" x2="{:.1}" y2="{e_lo:.1}" stroke="#0f172a" stroke-width="1.2"/>"##,
                            cx - 4.0, cx + 4.0
                        ));
                    }
                }
                out.push_str(&format!(
                    r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                    py + ph + 14.0,
                    xml_escape(cat)
                ));
                out.push('\n');
            }
            render_overlays(
                panel,
                px,
                py,
                pw,
                ph,
                0.0,
                categories.len() as f64,
                y_min,
                y_max,
                out,
            )?;
        }
        PanelChartKind::GroupedBar { categories, series } => {
            if categories.is_empty() || series.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "GroupedBar requires categories and series".into(),
                ));
            }
            let mut y_lo = 0.0_f64;
            let mut y_hi = 0.0_f64;
            for s in series {
                for (i, &v) in s.y.iter().enumerate() {
                    let tv = transform_coord(v, panel.log_y, "grouped_bar.y")?;
                    let err = s.y_err.get(i).copied().unwrap_or(0.0);
                    y_lo = y_lo.min(tv - err);
                    y_hi = y_hi.max(tv + err);
                }
            }
            let (y_min, y_max) = nice_range(y_lo, y_hi, 0.1);
            let y_min = if y_lo >= 0.0 && !panel.log_y {
                0.0
            } else {
                y_min
            };
            render_axes_frame(
                px,
                py,
                pw,
                ph,
                0.0,
                categories.len() as f64,
                y_min,
                y_max,
                panel,
                false,
                true,
                out,
            );

            let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;
            let base_y = map_y(if y_min <= 0.0 && y_max >= 0.0 {
                0.0
            } else {
                y_min
            });
            let n_cat = categories.len();
            let n_ser = series.len();
            let group_w = pw / n_cat as f64;
            let bar_w = ((group_w * 0.76) / n_ser as f64).max(4.0);

            let mut legend_items = Vec::new();
            for (s_idx, s) in series.iter().enumerate() {
                let col = series_color(s, s_idx);
                legend_items.push((s.name.clone(), col.to_string()));
                for c_idx in 0..n_cat {
                    let v = s.y.get(c_idx).copied().unwrap_or(0.0);
                    let tv = transform_coord(v, panel.log_y, "grouped_bar.y")?;
                    let gx = px + c_idx as f64 * group_w + group_w * 0.12 + s_idx as f64 * bar_w;
                    let ty = map_y(tv);
                    let ry = ty.min(base_y);
                    let rh = (base_y - ty).abs().max(1.0);
                    out.push_str(&format!(
                        r##"<rect x="{gx:.1}" y="{ry:.1}" width="{:.1}" height="{rh:.1}" fill="{col}" rx="1.5"/>"##,
                        (bar_w - 1.5).max(2.0)
                    ));
                    if let Some(&err) = s.y_err.get(c_idx) {
                        if err.is_finite() && err > 0.0 && !panel.log_y {
                            let cx = gx + bar_w * 0.5;
                            let e_hi = map_y(tv + err);
                            let e_lo = map_y(tv - err);
                            out.push_str(&format!(
                                r##"<line x1="{cx:.1}" y1="{e_hi:.1}" x2="{cx:.1}" y2="{e_lo:.1}" stroke="#0f172a" stroke-width="1"/>"##
                            ));
                        }
                    }
                }
            }
            for (c_idx, cat) in categories.iter().enumerate() {
                let cx = px + (c_idx as f64 + 0.5) * group_w;
                out.push_str(&format!(
                    r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                    py + ph + 14.0,
                    xml_escape(cat)
                ));
            }
            out.push('\n');
            render_overlays(panel, px, py, pw, ph, 0.0, n_cat as f64, y_min, y_max, out)?;
            if panel.show_legend {
                render_legend(&legend_items, px, py, pw, out);
            }
        }
        PanelChartKind::BoxPlot { groups } => {
            if groups.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "BoxPlot requires >= 1 group".into(),
                ));
            }
            let mut lo = f64::INFINITY;
            let mut hi = f64::NEG_INFINITY;
            for g in groups {
                for &v in [g.min, g.q1, g.median, g.q3, g.max]
                    .iter()
                    .chain(g.outliers.iter())
                {
                    let tv = transform_coord(v, panel.log_y, "boxplot")?;
                    lo = lo.min(tv);
                    hi = hi.max(tv);
                }
            }
            let (y_min, y_max) = nice_range(lo, hi, 0.1);
            render_axes_frame(
                px,
                py,
                pw,
                ph,
                0.0,
                groups.len() as f64,
                y_min,
                y_max,
                panel,
                false,
                true,
                out,
            );
            let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;
            let slot = pw / groups.len() as f64;
            let bw = (slot * 0.45).clamp(12.0, 46.0);

            for (i, g) in groups.iter().enumerate() {
                let cx = px + (i as f64 + 0.5) * slot;
                let col = OKABE_ITO_PALETTE[i % OKABE_ITO_PALETTE.len()];
                let y_min_s = map_y(transform_coord(g.min, panel.log_y, "min")?);
                let y_q1 = map_y(transform_coord(g.q1, panel.log_y, "q1")?);
                let y_med = map_y(transform_coord(g.median, panel.log_y, "median")?);
                let y_q3 = map_y(transform_coord(g.q3, panel.log_y, "q3")?);
                let y_max_s = map_y(transform_coord(g.max, panel.log_y, "max")?);

                out.push_str(&format!(
                    r##"<line x1="{cx:.1}" y1="{y_max_s:.1}" x2="{cx:.1}" y2="{y_min_s:.1}" stroke="#334155" stroke-width="1.2"/>"##
                ));
                out.push_str(&format!(
                    r##"<line x1="{:.1}" y1="{y_max_s:.1}" x2="{:.1}" y2="{y_max_s:.1}" stroke="#334155" stroke-width="1.2"/>"##,
                    cx - bw * 0.3, cx + bw * 0.3
                ));
                out.push_str(&format!(
                    r##"<line x1="{:.1}" y1="{y_min_s:.1}" x2="{:.1}" y2="{y_min_s:.1}" stroke="#334155" stroke-width="1.2"/>"##,
                    cx - bw * 0.3, cx + bw * 0.3
                ));
                out.push_str(&format!(
                    r##"<rect x="{:.1}" y="{y_q3:.1}" width="{bw:.1}" height="{:.1}" fill="{col}" fill-opacity="0.35" stroke="{col}" stroke-width="1.5"/>"##,
                    cx - bw * 0.5,
                    (y_q1 - y_q3).abs().max(1.0)
                ));
                out.push_str(&format!(
                    r##"<line x1="{:.1}" y1="{y_med:.1}" x2="{:.1}" y2="{y_med:.1}" stroke="#0f172a" stroke-width="2.2"/>"##,
                    cx - bw * 0.5, cx + bw * 0.5
                ));
                for &o in &g.outliers {
                    let yo = map_y(transform_coord(o, panel.log_y, "outlier")?);
                    out.push_str(&format!(
                        r##"<circle cx="{cx:.1}" cy="{yo:.1}" r="2.6" fill="none" stroke="{col}" stroke-width="1.2"/>"##
                    ));
                }
                out.push_str(&format!(
                    r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                    py + ph + 14.0,
                    xml_escape(&g.label)
                ));
                out.push('\n');
            }
            render_overlays(
                panel,
                px,
                py,
                pw,
                ph,
                0.0,
                groups.len() as f64,
                y_min,
                y_max,
                out,
            )?;
        }
        PanelChartKind::Violin { groups } => {
            if groups.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "Violin requires >= 1 group".into(),
                ));
            }
            let mut all_t = Vec::new();
            let mut group_t = Vec::with_capacity(groups.len());
            for g in groups {
                if g.samples.len() < 2 {
                    return Err(HeyHoError::InvalidFormat(
                        "Violin group requires >= 2 samples".into(),
                    ));
                }
                let mut vals = Vec::with_capacity(g.samples.len());
                for &v in &g.samples {
                    let tv = transform_coord(v, panel.log_y, "violin")?;
                    vals.push(tv);
                    all_t.push(tv);
                }
                vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
                group_t.push(vals);
            }
            let (y_min, y_max) = nice_range(
                all_t.iter().copied().fold(f64::INFINITY, f64::min),
                all_t.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                0.12,
            );
            render_axes_frame(
                px,
                py,
                pw,
                ph,
                0.0,
                groups.len() as f64,
                y_min,
                y_max,
                panel,
                false,
                true,
                out,
            );
            let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;
            let slot = pw / groups.len() as f64;
            let half_max_w = (slot * 0.38).clamp(10.0, 38.0);

            for (i, (g, vals)) in groups.iter().zip(group_t.iter()).enumerate() {
                let cx = px + (i as f64 + 0.5) * slot;
                let col = OKABE_ITO_PALETTE[i % OKABE_ITO_PALETTE.len()];
                let n = vals.len() as f64;
                let mean = vals.iter().sum::<f64>() / n;
                let std = (vals.iter().map(|&v| (v - mean).powi(2)).sum::<f64>()
                    / (n - 1.0).max(1.0))
                .sqrt();
                // Silverman's rule-of-thumb Gaussian KDE bandwidth (`1.06 * s * n^{-1/5}`) with
                // a range floor so constant or tightly clustered samples still render a smooth violin.
                let bw = (1.06 * std * n.powf(-0.2))
                    .max((vals[vals.len() - 1] - vals[0]) * 0.1)
                    .max(1e-3);

                let grid_n = 28usize;
                let g_lo = vals[0];
                let g_hi = vals[vals.len() - 1];
                let mut ys_grid = Vec::with_capacity(grid_n + 1);
                let mut dens = Vec::with_capacity(grid_n + 1);
                for k in 0..=grid_n {
                    let yv = g_lo + (g_hi - g_lo) * (k as f64 / grid_n as f64);
                    let d: f64 = vals
                        .iter()
                        .map(|&s| {
                            let u = (yv - s) / bw;
                            (-0.5 * u * u).exp()
                        })
                        .sum();
                    ys_grid.push(yv);
                    dens.push(d);
                }
                let max_d = dens.iter().copied().fold(1e-12_f64, f64::max);

                let mut poly_pts = Vec::with_capacity((grid_n + 1) * 2);
                for k in 0..=grid_n {
                    let dx = (dens[k] / max_d) * half_max_w;
                    poly_pts.push(format!("{:.1},{:.1}", cx + dx, map_y(ys_grid[k])));
                }
                for k in (0..=grid_n).rev() {
                    let dx = (dens[k] / max_d) * half_max_w;
                    poly_pts.push(format!("{:.1},{:.1}", cx - dx, map_y(ys_grid[k])));
                }
                out.push_str(&format!(
                    r##"<polygon points="{}" fill="{col}" fill-opacity="0.35" stroke="{col}" stroke-width="1.3"/>"##,
                    poly_pts.join(" ")
                ));

                // Inner IQR bar + median dot.
                let q1 = vals[vals.len() / 4];
                let med = vals[vals.len() / 2];
                let q3 = vals[(vals.len() * 3) / 4];
                out.push_str(&format!(
                    r##"<line x1="{cx:.1}" y1="{:.1}" x2="{cx:.1}" y2="{:.1}" stroke="#0f172a" stroke-width="3"/>"##,
                    map_y(q3),
                    map_y(q1)
                ));
                out.push_str(&format!(
                    r##"<circle cx="{cx:.1}" cy="{:.1}" r="2.8" fill="#ffffff" stroke="#0f172a" stroke-width="1.2"/>"##,
                    map_y(med)
                ));
                out.push_str(&format!(
                    r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                    py + ph + 14.0,
                    xml_escape(&g.label)
                ));
                out.push('\n');
            }
            render_overlays(
                panel,
                px,
                py,
                pw,
                ph,
                0.0,
                groups.len() as f64,
                y_min,
                y_max,
                out,
            )?;
        }
        PanelChartKind::Heatmap {
            row_labels,
            col_labels,
            values,
            show_values,
        } => {
            if row_labels.is_empty() || col_labels.is_empty() || values.len() != row_labels.len() {
                return Err(HeyHoError::InvalidFormat(
                    "Heatmap requires non-empty matching matrix".into(),
                ));
            }
            let mut vmin = f64::INFINITY;
            let mut vmax = f64::NEG_INFINITY;
            for row in values {
                if row.len() != col_labels.len() {
                    return Err(HeyHoError::InvalidFormat(
                        "Heatmap matrix must be rectangular".into(),
                    ));
                }
                for &v in row {
                    if !v.is_finite() {
                        return Err(HeyHoError::InvalidFormat(
                            "Heatmap contains non-finite value".into(),
                        ));
                    }
                    vmin = vmin.min(v);
                    vmax = vmax.max(v);
                }
            }
            let span = (vmax - vmin).max(1e-12);
            let cw = pw / col_labels.len() as f64;
            let ch = ph / row_labels.len() as f64;
            for (r, row) in values.iter().enumerate() {
                for (c, &v) in row.iter().enumerate() {
                    let norm = (v - vmin) / span;
                    let fill = heatmap_color(norm);
                    let rx = px + c as f64 * cw;
                    let ry = py + r as f64 * ch;
                    out.push_str(&format!(
                        r##"<rect x="{rx:.1}" y="{ry:.1}" width="{cw:.1}" height="{ch:.1}" fill="{fill}" stroke="#ffffff" stroke-width="0.8"/>"##
                    ));
                    if *show_values {
                        let txt_col = if !(0.22..=0.78).contains(&norm) {
                            "#ffffff"
                        } else {
                            "#0f172a"
                        };
                        out.push_str(&format!(
                            r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" fill="{txt_col}">{v:.2}</text>"##,
                            rx + cw * 0.5,
                            ry + ch * 0.5 + 3.0
                        ));
                    }
                }
                out.push_str(&format!(
                    r##"<text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9" fill="#334155">{}</text>"##,
                    px - 5.0,
                    py + (r as f64 + 0.5) * ch + 3.0,
                    xml_escape(&row_labels[r])
                ));
            }
            for (c, lbl) in col_labels.iter().enumerate() {
                out.push_str(&format!(
                    r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9" fill="#334155">{}</text>"##,
                    px + (c as f64 + 0.5) * cw,
                    py + ph + 14.0,
                    xml_escape(lbl)
                ));
            }
            // Colorbar strip on right margin.
            let cb_x = px + pw + 8.0;
            let cb_w = 10.0;
            for s in 0..20 {
                let t = 1.0 - s as f64 / 19.0;
                let seg_h = ph / 20.0;
                out.push_str(&format!(
                    r##"<rect x="{cb_x:.1}" y="{:.1}" width="{cb_w:.1}" height="{:.1}" fill="{}"/>"##,
                    py + s as f64 * seg_h,
                    seg_h + 0.5,
                    heatmap_color(t)
                ));
            }
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{:.1}" font-size="8.5" fill="#475569">{vmax:.2}</text>"##,
                cb_x + cb_w + 3.0,
                py + 8.0
            ));
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{:.1}" font-size="8.5" fill="#475569">{vmin:.2}</text>"##,
                cb_x + cb_w + 3.0,
                py + ph
            ));
            out.push('\n');
        }
        PanelChartKind::Histogram { values, bins } => {
            if values.is_empty() || *bins == 0 {
                return Err(HeyHoError::InvalidFormat(
                    "Histogram requires values and bins >= 1".into(),
                ));
            }
            let mut tvals = Vec::with_capacity(values.len());
            for &v in values {
                tvals.push(transform_coord(v, panel.log_x, "histogram")?);
            }
            let lo = tvals.iter().copied().fold(f64::INFINITY, f64::min);
            let hi = tvals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let span = (hi - lo).max(1e-9);
            let mut counts = vec![0usize; *bins];
            for &v in &tvals {
                let mut b = (((v - lo) / span) * (*bins as f64)).floor() as usize;
                if b >= *bins {
                    b = *bins - 1;
                }
                counts[b] += 1;
            }
            let max_c = counts.iter().copied().max().unwrap_or(1) as f64;
            let (y_min, y_max) = (0.0, (max_c * 1.12).max(1.0));
            render_axes_frame(px, py, pw, ph, lo, hi, y_min, y_max, panel, true, true, out);
            let bw = pw / (*bins as f64);
            for (b, &cnt) in counts.iter().enumerate() {
                let bh = (cnt as f64 / y_max) * ph;
                let rx = px + b as f64 * bw;
                let ry = py + ph - bh;
                out.push_str(&format!(
                    r##"<rect x="{rx:.1}" y="{ry:.1}" width="{:.1}" height="{bh:.1}" fill="{}" fill-opacity="0.82" stroke="#ffffff" stroke-width="0.8"/>"##,
                    (bw - 0.8).max(1.0),
                    OKABE_ITO_PALETTE[0]
                ));
            }
            out.push('\n');
            render_overlays(panel, px, py, pw, ph, lo, hi, y_min, y_max, out)?;
        }
        PanelChartKind::ForestPlot { rows, null_value } => {
            if rows.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "ForestPlot requires >= 1 row".into(),
                ));
            }
            let mut lo = transform_coord(*null_value, panel.log_x, "null_value")?;
            let mut hi = lo;
            for r in rows {
                for &v in &[r.ci_low, r.estimate, r.ci_high] {
                    let tv = transform_coord(v, panel.log_x, "forest")?;
                    lo = lo.min(tv);
                    hi = hi.max(tv);
                }
            }
            let (x_min, x_max) = nice_range(lo, hi, 0.12);
            render_axes_frame(
                px,
                py,
                pw,
                ph,
                x_min,
                x_max,
                0.0,
                rows.len() as f64,
                panel,
                true,
                false,
                out,
            );
            let map_x = |v: f64| px + ((v - x_min) / (x_max - x_min).max(1e-12)) * pw;
            let null_x = map_x(transform_coord(*null_value, panel.log_x, "null_value")?);
            out.push_str(&format!(
                r##"<line x1="{null_x:.1}" y1="{py:.1}" x2="{null_x:.1}" y2="{:.1}" stroke="#64748b" stroke-width="1.2" stroke-dasharray="4,3"/>"##,
                py + ph
            ));
            let row_h = ph / rows.len() as f64;
            for (i, r) in rows.iter().enumerate() {
                let cy = py + (i as f64 + 0.5) * row_h;
                let x_lo = map_x(transform_coord(r.ci_low, panel.log_x, "ci_low")?);
                let x_est = map_x(transform_coord(r.estimate, panel.log_x, "estimate")?);
                let x_hi = map_x(transform_coord(r.ci_high, panel.log_x, "ci_high")?);
                let col = if r.is_summary {
                    OKABE_ITO_PALETTE[3]
                } else {
                    OKABE_ITO_PALETTE[0]
                };
                out.push_str(&format!(
                    r##"<text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.2" font-weight="{}" fill="#1e293b">{}</text>"##,
                    px - 6.0,
                    cy + 3.2,
                    if r.is_summary { "700" } else { "400" },
                    xml_escape(&r.label)
                ));
                if r.is_summary {
                    let pts = format!(
                        "{x_lo:.1},{cy:.1} {x_est:.1},{:.1} {x_hi:.1},{cy:.1} {x_est:.1},{:.1}",
                        cy - 5.5,
                        cy + 5.5
                    );
                    out.push_str(&format!(r##"<polygon points="{pts}" fill="{col}"/>"##));
                } else {
                    out.push_str(&format!(
                        r##"<line x1="{x_lo:.1}" y1="{cy:.1}" x2="{x_hi:.1}" y2="{cy:.1}" stroke="{col}" stroke-width="1.6"/>"##
                    ));
                    out.push_str(&format!(
                        r##"<rect x="{:.1}" y="{:.1}" width="7" height="7" fill="{col}"/>"##,
                        x_est - 3.5,
                        cy - 3.5
                    ));
                }
                out.push('\n');
            }
            render_overlays(
                panel,
                px,
                py,
                pw,
                ph,
                x_min,
                x_max,
                0.0,
                rows.len() as f64,
                out,
            )?;
        }
        PanelChartKind::RocPrCurve {
            series,
            is_pr,
            auc_values,
        } => {
            if series.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "RocPrCurve requires >= 1 series".into(),
                ));
            }
            render_axes_frame(px, py, pw, ph, 0.0, 1.0, 0.0, 1.0, panel, true, true, out);
            let map_x = |v: f64| px + v.clamp(0.0, 1.0) * pw;
            let map_y = |v: f64| py + ph - v.clamp(0.0, 1.0) * ph;
            if !*is_pr {
                out.push_str(&format!(
                    r##"<line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#94a3b8" stroke-width="1" stroke-dasharray="4,4"/>"##,
                    map_x(0.0), map_y(0.0), map_x(1.0), map_y(1.0)
                ));
            }
            let mut legend_items = Vec::new();
            for (s_idx, s) in series.iter().enumerate() {
                if s.x.len() != s.y.len() || s.x.is_empty() {
                    return Err(HeyHoError::InvalidFormat(
                        "RocPrCurve mismatched/empty series".into(),
                    ));
                }
                let col = series_color(s, s_idx);
                let label = if let Some(&auc) = auc_values.get(s_idx) {
                    format!("{} ({:.3})", s.name, auc)
                } else {
                    s.name.clone()
                };
                legend_items.push((label, col.to_string()));
                let mut d_parts = Vec::with_capacity(s.x.len());
                for i in 0..s.x.len() {
                    if !s.x[i].is_finite() || !s.y[i].is_finite() {
                        return Err(HeyHoError::InvalidFormat(
                            "RocPrCurve non-finite point".into(),
                        ));
                    }
                    let cmd = if i == 0 { "M" } else { "L" };
                    d_parts.push(format!("{cmd}{:.1},{:.1}", map_x(s.x[i]), map_y(s.y[i])));
                }
                out.push_str(&format!(
                    r##"<path d="{}" fill="none" stroke="{col}" stroke-width="2.1"/>"##,
                    d_parts.join(" ")
                ));
                out.push('\n');
            }
            render_overlays(panel, px, py, pw, ph, 0.0, 1.0, 0.0, 1.0, out)?;
            if panel.show_legend {
                render_legend(&legend_items, px, py, pw, out);
            }
        }
        PanelChartKind::Waterfall { bars } => {
            if bars.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "Waterfall requires >= 1 bar".into(),
                ));
            }
            let mut running = 0.0_f64;
            let mut spans = Vec::with_capacity(bars.len());
            let mut lo = 0.0_f64;
            let mut hi = 0.0_f64;
            for b in bars {
                if !b.delta.is_finite() {
                    return Err(HeyHoError::InvalidFormat(
                        "Waterfall non-finite delta".into(),
                    ));
                }
                let (start, end) = if b.is_total {
                    (0.0, running)
                } else {
                    let s = running;
                    running += b.delta;
                    (s, running)
                };
                lo = lo.min(start).min(end);
                hi = hi.max(start).max(end);
                spans.push((start, end));
            }
            let (y_min, y_max) = nice_range(lo, hi, 0.12);
            render_axes_frame(
                px,
                py,
                pw,
                ph,
                0.0,
                bars.len() as f64,
                y_min,
                y_max,
                panel,
                false,
                true,
                out,
            );
            let map_y = |v: f64| py + ph - ((v - y_min) / (y_max - y_min).max(1e-12)) * ph;
            let slot = pw / bars.len() as f64;
            let bw = (slot * 0.58).max(8.0);

            for (i, (b, &(start, end))) in bars.iter().zip(spans.iter()).enumerate() {
                let cx = px + (i as f64 + 0.5) * slot;
                let y0 = map_y(start);
                let y1 = map_y(end);
                let col = if b.is_total {
                    OKABE_ITO_PALETTE[0]
                } else if end >= start {
                    OKABE_ITO_PALETTE[2]
                } else {
                    OKABE_ITO_PALETTE[3]
                };
                out.push_str(&format!(
                    r##"<rect x="{:.1}" y="{:.1}" width="{bw:.1}" height="{:.1}" fill="{col}" rx="2"/>"##,
                    cx - bw * 0.5,
                    y0.min(y1),
                    (y1 - y0).abs().max(1.5)
                ));
                if i + 1 < bars.len() {
                    let next_cx = px + (i as f64 + 1.5) * slot;
                    out.push_str(&format!(
                        r##"<line x1="{:.1}" y1="{y1:.1}" x2="{:.1}" y2="{y1:.1}" stroke="#94a3b8" stroke-width="1" stroke-dasharray="3,2"/>"##,
                        cx + bw * 0.5,
                        next_cx - bw * 0.5
                    ));
                }
                out.push_str(&format!(
                    r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9" fill="#334155">{}</text>"##,
                    py + ph + 14.0,
                    xml_escape(&b.label)
                ));
                out.push('\n');
            }
            render_overlays(
                panel,
                px,
                py,
                pw,
                ph,
                0.0,
                bars.len() as f64,
                y_min,
                y_max,
                out,
            )?;
        }
    }

    Ok(())
}

// ===========================================================================
// PART 2: FlowSketch (SmartDiagram — 7 Native Vector Diagrams)
// ===========================================================================

/// Convenience product-name alias for [`SmartDiagram`].
pub type FlowSketch = SmartDiagram;

/// Layout orientation for [`DiagramKind::Flowchart`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowDirection {
    TopDown,
    LeftRight,
}

/// Geometric shape of a flowchart node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowNodeShape {
    Process,
    Decision,
    Terminator,
    Data,
    Database,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowNode {
    pub id: String,
    pub label: String,
    pub shape: FlowNodeShape,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagNode {
    pub id: String,
    pub label: String,
    pub stage: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagEdge {
    pub from: String,
    pub to: String,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqMessage {
    pub from: String,
    pub to: String,
    pub label: String,
    pub dashed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErEntity {
    pub name: String,
    pub attributes: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErRelation {
    pub from: String,
    pub to: String,
    pub cardinality: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GanttBar {
    pub id: String,
    pub section: String,
    pub label: String,
    pub start: f64,
    pub end: f64,
    pub progress: f64,
    pub milestone: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MindMapNode {
    pub label: String,
    pub children: Vec<MindMapNode>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineEvent {
    pub date: String,
    pub title: String,
    pub detail: String,
    pub category: String,
}

/// All 7 native diagram families compiled offline by **FlowSketch**.
#[derive(Clone, Debug, PartialEq)]
pub enum DiagramKind {
    Flowchart {
        direction: FlowDirection,
        nodes: Vec<FlowNode>,
        edges: Vec<FlowEdge>,
    },
    Dag {
        nodes: Vec<DagNode>,
        edges: Vec<DagEdge>,
    },
    Sequence {
        participants: Vec<String>,
        messages: Vec<SeqMessage>,
    },
    EntityRelationship {
        entities: Vec<ErEntity>,
        relations: Vec<ErRelation>,
    },
    Gantt {
        tasks: Vec<GanttBar>,
        time_unit: String,
    },
    MindMap {
        root: MindMapNode,
    },
    Timeline {
        events: Vec<TimelineEvent>,
    },
}

/// Native publication diagram specification (**FlowSketch**).
#[derive(Clone, Debug, PartialEq)]
pub struct SmartDiagram {
    pub title: String,
    pub width: f64,
    pub height: f64,
    pub kind: DiagramKind,
}

impl SmartDiagram {
    /// Renders this **FlowSketch** diagram to a self-contained publication vector SVG.
    pub fn render_svg(&self) -> Result<String> {
        if !self.width.is_finite()
            || !self.height.is_finite()
            || self.width < 200.0
            || self.height < 140.0
        {
            return Err(HeyHoError::InvalidFormat(
                "SmartDiagram width/height must be finite and >= 200x140".into(),
            ));
        }
        let w = self.width;
        let h = self.height;
        let mut svg = String::with_capacity(4096);
        svg.push_str(&format!(
            concat!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w:.1} {h:.1}" "##,
                r##"width="{w:.0}" height="{h:.0}" preserveAspectRatio="xMidYMid meet" "##,
                r##"shape-rendering="geometricPrecision" data-engine="FlowSketch" "##,
                r##"font-family="DejaVu Sans, Helvetica, Arial, sans-serif">"##,
                "\n<title>{title}</title>\n",
                r##"<defs><marker id="fs-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse"><path d="M0,1 L10,5 L0,9 z" fill="#334155"/></marker></defs>"##,
                "\n",
                r##"<rect x="0" y="0" width="{w:.1}" height="{h:.1}" rx="6" fill="#ffffff" stroke="#e2e8f0" stroke-width="1"/>"##,
                "\n",
                r##"<text x="{cx:.1}" y="26" text-anchor="middle" font-size="14" font-weight="700" fill="#0f172a">{title}</text>"##,
                "\n"
            ),
            w = w,
            h = h,
            title = xml_escape(&self.title),
            cx = w * 0.5
        ));

        let top_y = 44.0;
        let body_h = (h - top_y - 16.0).max(80.0);
        let body_w = (w - 32.0).max(160.0);

        match &self.kind {
            DiagramKind::Flowchart {
                direction,
                nodes,
                edges,
            } => {
                render_flowchart_svg(
                    *direction, nodes, edges, 16.0, top_y, body_w, body_h, &mut svg,
                )?;
            }
            DiagramKind::Dag { nodes, edges } => {
                render_dag_svg(nodes, edges, 16.0, top_y, body_w, body_h, &mut svg)?;
            }
            DiagramKind::Sequence {
                participants,
                messages,
            } => {
                render_sequence_svg(
                    participants,
                    messages,
                    16.0,
                    top_y,
                    body_w,
                    body_h,
                    &mut svg,
                )?;
            }
            DiagramKind::EntityRelationship {
                entities,
                relations,
            } => {
                render_er_svg(entities, relations, 16.0, top_y, body_w, body_h, &mut svg)?;
            }
            DiagramKind::Gantt { tasks, time_unit } => {
                render_gantt_svg(tasks, time_unit, 16.0, top_y, body_w, body_h, &mut svg)?;
            }
            DiagramKind::MindMap { root } => {
                render_mindmap_svg(root, 16.0, top_y, body_w, body_h, &mut svg);
            }
            DiagramKind::Timeline { events } => {
                render_timeline_svg(events, 16.0, top_y, body_w, body_h, &mut svg)?;
            }
        }

        svg.push_str("</svg>\n");
        Ok(svg)
    }
}

fn assign_topological_layers(node_ids: &[String], edges: &[(String, String)]) -> Vec<Vec<usize>> {
    let n = node_ids.len();
    let idx_map: HashMap<&str, usize> = node_ids
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    let mut indeg = vec![0usize; n];
    let mut adj = vec![Vec::<usize>::new(); n];
    for (u, v) in edges {
        if let (Some(&ui), Some(&vi)) = (idx_map.get(u.as_str()), idx_map.get(v.as_str())) {
            if ui != vi {
                adj[ui].push(vi);
                indeg[vi] += 1;
            }
        }
    }
    let mut rank = vec![0usize; n];
    let mut q = VecDeque::new();
    for (i, &deg) in indeg.iter().enumerate().take(n) {
        if deg == 0 {
            q.push_back(i);
        }
    }
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        for &v in &adj[u] {
            rank[v] = rank[v].max(rank[u] + 1);
            indeg[v] = indeg[v].saturating_sub(1);
            if indeg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    // Cycle fallback: place any remaining unvisited nodes sequentially.
    if visited < n {
        let max_r = rank.iter().copied().max().unwrap_or(0);
        for i in 0..n {
            if indeg[i] > 0 {
                rank[i] = max_r + 1;
            }
        }
    }
    let max_rank = rank.iter().copied().max().unwrap_or(0);
    let mut layers = vec![Vec::new(); max_rank + 1];
    for (i, r) in rank.into_iter().enumerate() {
        layers[r].push(i);
    }
    layers
}

#[allow(clippy::too_many_arguments)]
fn render_flowchart_svg(
    direction: FlowDirection,
    nodes: &[FlowNode],
    edges: &[FlowEdge],
    ox: f64,
    oy: f64,
    bw: f64,
    bh: f64,
    out: &mut String,
) -> Result<()> {
    if nodes.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "Flowchart requires >= 1 node".into(),
        ));
    }
    let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let pairs: Vec<(String, String)> = edges
        .iter()
        .map(|e| (e.from.clone(), e.to.clone()))
        .collect();
    let layers = assign_topological_layers(&ids, &pairs);
    let n_layers = layers.len().max(1);

    let mut pos: HashMap<&str, (f64, f64, f64, f64)> = HashMap::new();
    for (li, layer) in layers.iter().enumerate() {
        let count = layer.len().max(1);
        for (pi, &ni) in layer.iter().enumerate() {
            let (cx, cy, nw, nh) = match direction {
                FlowDirection::TopDown => {
                    let nw = (bw / count as f64 * 0.72).clamp(90.0, 150.0);
                    let nh = (bh / n_layers as f64 * 0.56).clamp(32.0, 52.0);
                    let cx = ox + (pi as f64 + 0.5) * (bw / count as f64);
                    let cy = oy + (li as f64 + 0.5) * (bh / n_layers as f64);
                    (cx, cy, nw, nh)
                }
                FlowDirection::LeftRight => {
                    let nw = (bw / n_layers as f64 * 0.65).clamp(90.0, 145.0);
                    let nh = (bh / count as f64 * 0.58).clamp(34.0, 54.0);
                    let cx = ox + (li as f64 + 0.5) * (bw / n_layers as f64);
                    let cy = oy + (pi as f64 + 0.5) * (bh / count as f64);
                    (cx, cy, nw, nh)
                }
            };
            pos.insert(nodes[ni].id.as_str(), (cx, cy, nw, nh));
        }
    }

    for edge in edges {
        if let (Some(&(x1, y1, w1, h1)), Some(&(x2, y2, w2, h2))) =
            (pos.get(edge.from.as_str()), pos.get(edge.to.as_str()))
        {
            let (sx, sy, ex, ey) = match direction {
                FlowDirection::TopDown => (x1, y1 + h1 * 0.5, x2, y2 - h2 * 0.5),
                FlowDirection::LeftRight => (x1 + w1 * 0.5, y1, x2 - w2 * 0.5, y2),
            };
            out.push_str(&format!(
                r##"<line x1="{sx:.1}" y1="{sy:.1}" x2="{ex:.1}" y2="{ey:.1}" stroke="#334155" stroke-width="1.5" marker-end="url(#fs-arrow)"/>"##
            ));
            if let Some(lbl) = &edge.label {
                out.push_str(&format!(
                    r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9" fill="#475569">{}</text>"##,
                    0.5 * (sx + ex),
                    0.5 * (sy + ey) - 4.0,
                    xml_escape(lbl)
                ));
            }
            out.push('\n');
        }
    }

    for (i, node) in nodes.iter().enumerate() {
        let &(cx, cy, nw, nh) = pos.get(node.id.as_str()).unwrap();
        let stroke = OKABE_ITO_PALETTE[i % 4];
        match node.shape {
            FlowNodeShape::Process => {
                out.push_str(&format!(
                    r##"<rect x="{:.1}" y="{:.1}" width="{nw:.1}" height="{nh:.1}" rx="6" fill="#eef6fc" stroke="{stroke}" stroke-width="1.6"/>"##,
                    cx - nw * 0.5, cy - nh * 0.5
                ));
            }
            FlowNodeShape::Terminator => {
                out.push_str(&format!(
                    r##"<rect x="{:.1}" y="{:.1}" width="{nw:.1}" height="{nh:.1}" rx="{:.1}" fill="#ecfdf5" stroke="#009E73" stroke-width="1.6"/>"##,
                    cx - nw * 0.5, cy - nh * 0.5, nh * 0.5
                ));
            }
            FlowNodeShape::Decision => {
                let pts = format!(
                    "{cx:.1},{:.1} {:.1},{cy:.1} {cx:.1},{:.1} {:.1},{cy:.1}",
                    cy - nh * 0.6,
                    cx + nw * 0.55,
                    cy + nh * 0.6,
                    cx - nw * 0.55
                );
                out.push_str(&format!(
                    r##"<polygon points="{pts}" fill="#fffbeb" stroke="#E69F00" stroke-width="1.6"/>"##
                ));
            }
            FlowNodeShape::Data => {
                let skew = 12.0;
                let pts = format!(
                    "{:.1},{:.1} {:.1},{:.1} {:.1},{:.1} {:.1},{:.1}",
                    cx - nw * 0.5 + skew,
                    cy - nh * 0.5,
                    cx + nw * 0.5,
                    cy - nh * 0.5,
                    cx + nw * 0.5 - skew,
                    cy + nh * 0.5,
                    cx - nw * 0.5,
                    cy + nh * 0.5
                );
                out.push_str(&format!(
                    r##"<polygon points="{pts}" fill="#f5f3ff" stroke="#CC79A7" stroke-width="1.6"/>"##
                ));
            }
            FlowNodeShape::Database => {
                let rx = nw * 0.5;
                let ry = 7.0;
                let x0 = cx - rx;
                let y0 = cy - nh * 0.5 + ry;
                let h_body = (nh - 2.0 * ry).max(10.0);
                out.push_str(&format!(
                    r##"<path d="M{x0:.1},{y0:.1} L{x0:.1},{:.1} A{rx:.1},{ry:.1} 0 0,0 {:.1},{:.1} L{:.1},{y0:.1} Z" fill="#f0f9ff" stroke="#0072B2" stroke-width="1.5"/>"##,
                    y0 + h_body, x0 + nw, y0 + h_body, x0 + nw
                ));
                out.push_str(&format!(
                    r##"<ellipse cx="{cx:.1}" cy="{y0:.1}" rx="{rx:.1}" ry="{ry:.1}" fill="#e0f2fe" stroke="#0072B2" stroke-width="1.5"/>"##
                ));
            }
        }
        out.push_str(&format!(
            r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" font-weight="600" fill="#0f172a">{}</text>"##,
            cy + 3.8,
            xml_escape(&node.label)
        ));
        out.push('\n');
    }
    Ok(())
}

fn render_dag_svg(
    nodes: &[DagNode],
    edges: &[DagEdge],
    ox: f64,
    oy: f64,
    bw: f64,
    bh: f64,
    out: &mut String,
) -> Result<()> {
    if nodes.is_empty() {
        return Err(HeyHoError::InvalidFormat("DAG requires >= 1 node".into()));
    }
    let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let pairs: Vec<(String, String)> = edges
        .iter()
        .map(|e| (e.from.clone(), e.to.clone()))
        .collect();
    let layers = assign_topological_layers(&ids, &pairs);
    let n_layers = layers.len().max(1);

    let mut stage_colors: HashMap<String, &str> = HashMap::new();
    for n in nodes {
        if let Some(st) = &n.stage {
            let next_idx = stage_colors.len();
            stage_colors
                .entry(st.clone())
                .or_insert(OKABE_ITO_PALETTE[next_idx % OKABE_ITO_PALETTE.len()]);
        }
    }

    let mut pos: HashMap<&str, (f64, f64, f64, f64)> = HashMap::new();
    for (li, layer) in layers.iter().enumerate() {
        let count = layer.len().max(1);
        for (pi, &ni) in layer.iter().enumerate() {
            let nw = (bw / n_layers as f64 * 0.68).clamp(88.0, 144.0);
            let nh = (bh / count as f64 * 0.58).clamp(34.0, 54.0);
            let cx = ox + (li as f64 + 0.5) * (bw / n_layers as f64);
            let cy = oy + (pi as f64 + 0.5) * (bh / count as f64);
            pos.insert(nodes[ni].id.as_str(), (cx, cy, nw, nh));
        }
    }

    for edge in edges {
        if let (Some(&(x1, y1, w1, _)), Some(&(x2, y2, w2, _))) =
            (pos.get(edge.from.as_str()), pos.get(edge.to.as_str()))
        {
            let sx = x1 + w1 * 0.5;
            let ex = x2 - w2 * 0.5;
            let mx = 0.5 * (sx + ex);
            out.push_str(&format!(
                r##"<path d="M{sx:.1},{y1:.1} C{mx:.1},{y1:.1} {mx:.1},{y2:.1} {ex:.1},{y2:.1}" fill="none" stroke="#475569" stroke-width="1.5" marker-end="url(#fs-arrow)"/>"##
            ));
            if let Some(lbl) = &edge.label {
                out.push_str(&format!(
                    r##"<text x="{mx:.1}" y="{:.1}" text-anchor="middle" font-size="8.8" fill="#475569">{}</text>"##,
                    0.5 * (y1 + y2) - 4.0,
                    xml_escape(lbl)
                ));
            }
            out.push('\n');
        }
    }

    for node in nodes {
        let &(cx, cy, nw, nh) = pos.get(node.id.as_str()).unwrap();
        let accent = node
            .stage
            .as_ref()
            .and_then(|s| stage_colors.get(s).copied())
            .unwrap_or(OKABE_ITO_PALETTE[0]);
        out.push_str(&format!(
            r##"<rect x="{:.1}" y="{:.1}" width="{nw:.1}" height="{nh:.1}" rx="8" fill="#f8fafc" stroke="{accent}" stroke-width="1.8"/>"##,
            cx - nw * 0.5, cy - nh * 0.5
        ));
        out.push_str(&format!(
            r##"<rect x="{:.1}" y="{:.1}" width="6" height="{nh:.1}" rx="3" fill="{accent}"/>"##,
            cx - nw * 0.5,
            cy - nh * 0.5
        ));
        out.push_str(&format!(
            r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.2" font-weight="600" fill="#0f172a">{}</text>"##,
            cx + 2.0,
            cy + if node.stage.is_some() { 1.0 } else { 3.5 },
            xml_escape(&node.label)
        ));
        if let Some(st) = &node.stage {
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="8.2" fill="{accent}">{}</text>"##,
                cx + 2.0,
                cy + 13.5,
                xml_escape(st)
            ));
        }
        out.push('\n');
    }
    Ok(())
}

fn render_sequence_svg(
    participants: &[String],
    messages: &[SeqMessage],
    ox: f64,
    oy: f64,
    bw: f64,
    bh: f64,
    out: &mut String,
) -> Result<()> {
    if participants.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "Sequence diagram requires >= 2 participants".into(),
        ));
    }
    let n = participants.len();
    let step_x = bw / n as f64;
    let box_w = (step_x * 0.72).clamp(80.0, 140.0);
    let box_h = 30.0;
    let mut xs: HashMap<&str, f64> = HashMap::new();

    for (i, p) in participants.iter().enumerate() {
        let cx = ox + (i as f64 + 0.5) * step_x;
        xs.insert(p.as_str(), cx);
        let col = OKABE_ITO_PALETTE[i % OKABE_ITO_PALETTE.len()];
        out.push_str(&format!(
            r##"<line x1="{cx:.1}" y1="{:.1}" x2="{cx:.1}" y2="{:.1}" stroke="#94a3b8" stroke-width="1.2" stroke-dasharray="5,4"/>"##,
            oy + box_h,
            oy + bh - 6.0
        ));
        out.push_str(&format!(
            r##"<rect x="{:.1}" y="{oy:.1}" width="{box_w:.1}" height="{box_h:.1}" rx="5" fill="#f8fafc" stroke="{col}" stroke-width="1.6"/>"##,
            cx - box_w * 0.5
        ));
        out.push_str(&format!(
            r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" font-weight="600" fill="#0f172a">{}</text>"##,
            oy + 19.0,
            xml_escape(p)
        ));
        out.push('\n');
    }

    let msg_span = (bh - box_h - 24.0).max(40.0);
    let msg_step = msg_span / messages.len().max(1) as f64;
    for (idx, msg) in messages.iter().enumerate() {
        if let (Some(&x1), Some(&x2)) = (xs.get(msg.from.as_str()), xs.get(msg.to.as_str())) {
            let y = oy + box_h + 20.0 + idx as f64 * msg_step;
            let dash = if msg.dashed {
                r##" stroke-dasharray="5,3""##
            } else {
                ""
            };
            out.push_str(&format!(
                r##"<line x1="{x1:.1}" y1="{y:.1}" x2="{x2:.1}" y2="{y:.1}" stroke="#1e293b" stroke-width="1.5"{dash} marker-end="url(#fs-arrow)"/>"##
            ));
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                0.5 * (x1 + x2),
                y - 5.0,
                xml_escape(&msg.label)
            ));
            out.push('\n');
        }
    }
    Ok(())
}

fn render_er_svg(
    entities: &[ErEntity],
    relations: &[ErRelation],
    ox: f64,
    oy: f64,
    bw: f64,
    bh: f64,
    out: &mut String,
) -> Result<()> {
    if entities.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "EntityRelationship requires >= 1 entity".into(),
        ));
    }
    let cols = (entities.len() as f64).sqrt().ceil() as usize;
    let rows = entities.len().div_ceil(cols);
    let cell_w = bw / cols as f64;
    let cell_h = bh / rows as f64;
    let mut centers: HashMap<&str, (f64, f64, f64, f64)> = HashMap::new();

    for (i, ent) in entities.iter().enumerate() {
        let r = i / cols;
        let c = i % cols;
        let ew = (cell_w * 0.72).clamp(110.0, 190.0);
        let eh = ((26.0 + ent.attributes.len() as f64 * 15.0).max(46.0)).min(cell_h * 0.85);
        let cx = ox + (c as f64 + 0.5) * cell_w;
        let cy = oy + (r as f64 + 0.5) * cell_h;
        centers.insert(ent.name.as_str(), (cx, cy, ew, eh));
    }

    for rel in relations {
        if let (Some(&(x1, y1, _, _)), Some(&(x2, y2, _, _))) =
            (centers.get(rel.from.as_str()), centers.get(rel.to.as_str()))
        {
            out.push_str(&format!(
                r##"<line x1="{x1:.1}" y1="{y1:.1}" x2="{x2:.1}" y2="{y2:.1}" stroke="#475569" stroke-width="1.5"/>"##
            ));
            out.push_str(&format!(
                r##"<text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9" font-weight="600" fill="#0072B2">{} ({})</text>"##,
                0.5 * (x1 + x2),
                0.5 * (y1 + y2) - 4.0,
                xml_escape(&rel.label),
                xml_escape(&rel.cardinality)
            ));
            out.push('\n');
        }
    }

    for (i, ent) in entities.iter().enumerate() {
        let &(cx, cy, ew, eh) = centers.get(ent.name.as_str()).unwrap();
        let x0 = cx - ew * 0.5;
        let y0 = cy - eh * 0.5;
        let col = OKABE_ITO_PALETTE[i % 4];
        out.push_str(&format!(
            r##"<rect x="{x0:.1}" y="{y0:.1}" width="{ew:.1}" height="{eh:.1}" rx="4" fill="#ffffff" stroke="{col}" stroke-width="1.6"/>"##
        ));
        out.push_str(&format!(
            r##"<rect x="{x0:.1}" y="{y0:.1}" width="{ew:.1}" height="22" rx="4" fill="{col}"/>"##
        ));
        out.push_str(&format!(
            r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">{}</text>"##,
            y0 + 15.0,
            xml_escape(&ent.name)
        ));
        for (ai, attr) in ent.attributes.iter().enumerate() {
            let ay = y0 + 36.0 + ai as f64 * 14.5;
            if ay < y0 + eh - 4.0 {
                out.push_str(&format!(
                    r##"<text x="{:.1}" y="{ay:.1}" font-size="9" fill="#1e293b">{}</text>"##,
                    x0 + 8.0,
                    xml_escape(attr)
                ));
            }
        }
        out.push('\n');
    }
    Ok(())
}

fn render_gantt_svg(
    tasks: &[GanttBar],
    time_unit: &str,
    ox: f64,
    oy: f64,
    bw: f64,
    bh: f64,
    out: &mut String,
) -> Result<()> {
    if tasks.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "Gantt diagram requires >= 1 task".into(),
        ));
    }
    let mut t_min = f64::INFINITY;
    let mut t_max = f64::NEG_INFINITY;
    for t in tasks {
        if !t.start.is_finite() || !t.end.is_finite() || t.end < t.start {
            return Err(HeyHoError::InvalidFormat(
                "Gantt task has invalid start/end".into(),
            ));
        }
        t_min = t_min.min(t.start);
        t_max = t_max.max(t.end);
    }
    let t_span = (t_max - t_min).max(1.0);
    let label_w = (bw * 0.28).clamp(90.0, 170.0);
    let chart_x = ox + label_w;
    let chart_w = (bw - label_w - 10.0).max(80.0);
    let chart_h = (bh - 28.0).max(60.0);
    let row_h = chart_h / tasks.len() as f64;

    let mut sec_colors: HashMap<&str, &str> = HashMap::new();
    for t in tasks {
        let next = sec_colors.len();
        sec_colors
            .entry(t.section.as_str())
            .or_insert(OKABE_ITO_PALETTE[next % OKABE_ITO_PALETTE.len()]);
    }

    // Time gridlines.
    for tick in 0..=5 {
        let frac = tick as f64 / 5.0;
        let gx = chart_x + frac * chart_w;
        let tv = t_min + frac * t_span;
        out.push_str(&format!(
            r##"<line x1="{gx:.1}" y1="{oy:.1}" x2="{gx:.1}" y2="{:.1}" stroke="#e2e8f0" stroke-width="1"/>"##,
            oy + chart_h
        ));
        out.push_str(&format!(
            r##"<text x="{gx:.1}" y="{:.1}" text-anchor="middle" font-size="9" fill="#475569">{tv:.0} {}</text>"##,
            oy + chart_h + 16.0,
            xml_escape(time_unit)
        ));
    }

    for (i, t) in tasks.iter().enumerate() {
        let cy = oy + (i as f64 + 0.5) * row_h;
        let col = sec_colors
            .get(t.section.as_str())
            .copied()
            .unwrap_or(OKABE_ITO_PALETTE[0]);
        out.push_str(&format!(
            r##"<text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="#1e293b">{}</text>"##,
            chart_x - 8.0,
            cy + 3.2,
            xml_escape(&t.label)
        ));
        let x1 = chart_x + ((t.start - t_min) / t_span) * chart_w;
        let x2 = chart_x + ((t.end - t_min) / t_span) * chart_w;
        if t.milestone {
            let pts = format!(
                "{x1:.1},{:.1} {:.1},{cy:.1} {x1:.1},{:.1} {:.1},{cy:.1}",
                cy - 6.0,
                x1 + 6.0,
                cy + 6.0,
                x1 - 6.0
            );
            out.push_str(&format!(r##"<polygon points="{pts}" fill="{col}"/>"##));
        } else {
            let bar_h = (row_h * 0.56).clamp(10.0, 22.0);
            let bar_w = (x2 - x1).max(4.0);
            out.push_str(&format!(
                r##"<rect x="{x1:.1}" y="{:.1}" width="{bar_w:.1}" height="{bar_h:.1}" rx="3" fill="{col}" fill-opacity="0.35" stroke="{col}" stroke-width="1.2"/>"##,
                cy - bar_h * 0.5
            ));
            let prog = t.progress.clamp(0.0, 1.0);
            if prog > 0.0 {
                out.push_str(&format!(
                    r##"<rect x="{x1:.1}" y="{:.1}" width="{:.1}" height="{bar_h:.1}" rx="3" fill="{col}"/>"##,
                    cy - bar_h * 0.5,
                    bar_w * prog
                ));
            }
        }
        out.push('\n');
    }
    Ok(())
}

fn render_mindmap_svg(root: &MindMapNode, ox: f64, oy: f64, bw: f64, bh: f64, out: &mut String) {
    let cx = ox + bw * 0.5;
    let cy = oy + bh * 0.5;
    let total = root.children.len();
    let mid = total.div_ceil(2);
    let right_branches = &root.children[..mid];
    let left_branches = &root.children[mid..];

    let draw_side = |branches: &[MindMapNode], dir: f64, color_offset: usize, out: &mut String| {
        if branches.is_empty() {
            return;
        }
        let step_y = bh / branches.len() as f64;
        for (i, b) in branches.iter().enumerate() {
            let col = OKABE_ITO_PALETTE[(color_offset + i) % OKABE_ITO_PALETTE.len()];
            let bx = cx + dir * (bw * 0.24);
            let by = oy + (i as f64 + 0.5) * step_y;
            let ctrl_x = cx + dir * (bw * 0.12);
            out.push_str(&format!(
                r##"<path d="M{cx:.1},{cy:.1} C{ctrl_x:.1},{cy:.1} {ctrl_x:.1},{by:.1} {bx:.1},{by:.1}" fill="none" stroke="{col}" stroke-width="2"/>"##
            ));
            // Sub-children.
            let sub_n = b.children.len();
            if sub_n > 0 {
                let sub_span = (step_y * 0.85).max(20.0);
                for (si, sub) in b.children.iter().enumerate() {
                    let sx = cx + dir * (bw * 0.42);
                    let sy = by - sub_span * 0.5 + (si as f64 + 0.5) * (sub_span / sub_n as f64);
                    let m_x = 0.5 * (bx + sx);
                    out.push_str(&format!(
                        r##"<path d="M{bx:.1},{by:.1} C{m_x:.1},{by:.1} {m_x:.1},{sy:.1} {sx:.1},{sy:.1}" fill="none" stroke="{col}" stroke-width="1.2"/>"##
                    ));
                    let anchor = if dir > 0.0 { "start" } else { "end" };
                    let tx = sx + dir * 4.0;
                    out.push_str(&format!(
                        r##"<text x="{tx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="9" fill="#334155">{}</text>"##,
                        sy + 3.0,
                        xml_escape(&sub.label)
                    ));
                }
            }
            out.push_str(&format!(
                r##"<rect x="{:.1}" y="{:.1}" width="106" height="24" rx="12" fill="#ffffff" stroke="{col}" stroke-width="1.6"/>"##,
                bx - 53.0, by - 12.0
            ));
            out.push_str(&format!(
                r##"<text x="{bx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#0f172a">{}</text>"##,
                by + 3.2,
                xml_escape(&b.label)
            ));
            out.push('\n');
        }
    };

    draw_side(right_branches, 1.0, 0, out);
    draw_side(left_branches, -1.0, mid, out);

    // Central hub node on top.
    out.push_str(&format!(
        r##"<rect x="{:.1}" y="{:.1}" width="124" height="36" rx="18" fill="{}" stroke="#0f172a" stroke-width="1.5"/>"##,
        cx - 62.0, cy - 18.0, OKABE_ITO_PALETTE[0]
    ));
    out.push_str(&format!(
        r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="11" font-weight="700" fill="#ffffff">{}</text>"##,
        cy + 4.0,
        xml_escape(&root.label)
    ));
    out.push('\n');
}

fn render_timeline_svg(
    events: &[TimelineEvent],
    ox: f64,
    oy: f64,
    bw: f64,
    bh: f64,
    out: &mut String,
) -> Result<()> {
    if events.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "Timeline requires >= 1 event".into(),
        ));
    }
    let spine_y = oy + bh * 0.5;
    out.push_str(&format!(
        r##"<line x1="{:.1}" y1="{spine_y:.1}" x2="{:.1}" y2="{spine_y:.1}" stroke="#334155" stroke-width="2.5"/>"##,
        ox + 18.0,
        ox + bw - 18.0
    ));
    let n = events.len();
    let step = (bw - 60.0).max(40.0) / (n.max(1) as f64);
    let card_w = (step * 0.88).clamp(96.0, 156.0);
    let card_h = 54.0;

    let mut cat_colors: HashMap<&str, &str> = HashMap::new();
    for ev in events {
        let next = cat_colors.len();
        cat_colors
            .entry(ev.category.as_str())
            .or_insert(OKABE_ITO_PALETTE[next % OKABE_ITO_PALETTE.len()]);
    }

    for (i, ev) in events.iter().enumerate() {
        let cx = ox + 30.0 + (i as f64 + 0.5) * step;
        let col = cat_colors
            .get(ev.category.as_str())
            .copied()
            .unwrap_or(OKABE_ITO_PALETTE[0]);
        let above = i % 2 == 0;
        let stem_end = if above {
            spine_y - 24.0
        } else {
            spine_y + 24.0
        };
        let card_y = if above { stem_end - card_h } else { stem_end };

        out.push_str(&format!(
            r##"<line x1="{cx:.1}" y1="{spine_y:.1}" x2="{cx:.1}" y2="{stem_end:.1}" stroke="{col}" stroke-width="1.5"/>"##
        ));
        out.push_str(&format!(
            r##"<circle cx="{cx:.1}" cy="{spine_y:.1}" r="5.5" fill="{col}" stroke="#ffffff" stroke-width="1.5"/>"##
        ));
        out.push_str(&format!(
            r##"<rect x="{:.1}" y="{card_y:.1}" width="{card_w:.1}" height="{card_h:.1}" rx="5" fill="#f8fafc" stroke="{col}" stroke-width="1.4"/>"##,
            cx - card_w * 0.5
        ));
        out.push_str(&format!(
            r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.8" font-weight="700" fill="{col}">{}</text>"##,
            card_y + 14.0,
            xml_escape(&ev.date)
        ));
        out.push_str(&format!(
            r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.8" font-weight="600" fill="#0f172a">{}</text>"##,
            card_y + 29.0,
            xml_escape(&ev.title)
        ));
        out.push_str(&format!(
            r##"<text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.2" fill="#475569">{}</text>"##,
            card_y + 44.0,
            xml_escape(&ev.detail)
        ));
        out.push('\n');
    }
    Ok(())
}

// ===========================================================================
// PART 3: MetricBoard (ReactiveDashboard — 100% Offline Interactive HTML)
// ===========================================================================

/// Convenience product-name alias for [`ReactiveDashboard`].
pub type MetricBoard = ReactiveDashboard;

/// Visual trend arrow on a KPI summary card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KpiTrend {
    Up,
    Down,
    Neutral,
}

/// Top-line KPI statistic card inside a [`ReactiveDashboard`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KpiCard {
    pub id: String,
    pub title: String,
    pub value: String,
    pub delta: Option<String>,
    pub trend: KpiTrend,
    pub category: String,
    pub description: String,
}

/// Embedded **VectorPlot** figure panel in a dashboard.
#[derive(Clone, Debug, PartialEq)]
pub struct DashboardPlot {
    pub id: String,
    pub title: String,
    pub category: String,
    pub figure: MultiPanelFigure,
}

/// Embedded **FlowSketch** smart diagram in a dashboard.
#[derive(Clone, Debug, PartialEq)]
pub struct DashboardDiagram {
    pub id: String,
    pub title: String,
    pub category: String,
    pub diagram: SmartDiagram,
}

/// Embedded sortable/filterable **TabulaPress** table in a dashboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DashboardTable {
    pub id: String,
    pub title: String,
    pub category_column: Option<usize>,
    pub table: PublicationTable,
    pub spec: TableFormatSpec,
}

/// Self-contained 100% offline zero-CDN interactive HTML5 dashboard generator (**MetricBoard**).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ReactiveDashboard {
    pub title: String,
    pub subtitle: String,
    pub kpis: Vec<KpiCard>,
    pub plots: Vec<DashboardPlot>,
    pub diagrams: Vec<DashboardDiagram>,
    pub tables: Vec<DashboardTable>,
}

impl ReactiveDashboard {
    /// Compiles the complete dashboard into a single zero-CDN, offline HTML5 document
    /// with KPI stat cards, embedded **VectorPlot** SVGs, **FlowSketch** SVGs,
    /// sortable/searchable **TabulaPress** tables, and live client-side cross-filtering.
    pub fn render_html(&self) -> Result<String> {
        let mut categories = BTreeSet::new();
        for k in &self.kpis {
            if !k.category.trim().is_empty() {
                categories.insert(k.category.trim().to_string());
            }
        }
        for p in &self.plots {
            if !p.category.trim().is_empty() {
                categories.insert(p.category.trim().to_string());
            }
        }
        for d in &self.diagrams {
            if !d.category.trim().is_empty() {
                categories.insert(d.category.trim().to_string());
            }
        }
        for t in &self.tables {
            if let Some(col_idx) = t.category_column {
                for row in &t.table.rows {
                    if let Some(val) = row.get(col_idx) {
                        if !val.trim().is_empty() {
                            categories.insert(val.trim().to_string());
                        }
                    }
                }
            }
        }

        let mut html = String::with_capacity(16384);
        html.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\"/>\n");
        html.push_str(
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/>\n",
        );
        html.push_str(
            "<meta name=\"generator\" content=\"Hey-Ho MetricBoard (Offline Zero-CDN)\"/>\n",
        );
        html.push_str(&format!("<title>{}</title>\n", xml_escape(&self.title)));
        html.push_str("<style>\n");
        html.push_str(
            ":root{--bg:#f8fafc;--card:#ffffff;--ink:#0f172a;--muted:#475569;--border:#e2e8f0;--accent:#0072B2;--up:#009E73;--down:#D55E00;}\n\
             *{box-sizing:border-box;}body{margin:0;padding:24px;font-family:system-ui,-apple-system,Segoe UI,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--ink);}\n\
             header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px;margin-bottom:20px;border-bottom:2px solid var(--border);padding-bottom:14px;}\n\
             h1{margin:0;font-size:1.6rem;}p.subtitle{margin:4px 0 0;color:var(--muted);font-size:0.95rem;}\n\
             .toolbar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:18px;}\n\
             .chip{border:1px solid var(--border);background:var(--card);color:var(--ink);padding:6px 12px;border-radius:999px;cursor:pointer;font-size:0.85rem;font-weight:600;}\n\
             .chip.active{background:var(--accent);color:#fff;border-color:var(--accent);}\n\
             .search-box{margin-left:auto;padding:7px 12px;border:1px solid var(--border);border-radius:6px;min-width:220px;font-size:0.9rem;}\n\
             .kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:22px;}\n\
             .kpi-card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:14px 16px;cursor:pointer;transition:transform .12s,border-color .12s;}\n\
             .kpi-card:hover,.kpi-card.active{border-color:var(--accent);transform:translateY(-1px);}\n\
             .kpi-title{font-size:0.82rem;color:var(--muted);text-transform:uppercase;letter-spacing:.04em;}\n\
             .kpi-val{font-size:1.7rem;font-weight:700;margin:6px 0 2px;}\n\
             .kpi-delta.up{color:var(--up);font-weight:600;font-size:0.85rem;}.kpi-delta.down{color:var(--down);font-weight:600;font-size:0.85rem;}.kpi-delta.neutral{color:var(--muted);font-size:0.85rem;}\n\
             .kpi-desc{font-size:0.8rem;color:var(--muted);margin-top:6px;}\n\
             .panel-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:18px;margin-bottom:22px;}\n\
             .card{background:var(--card);border:1px solid var(--border);border-radius:10px;padding:16px;overflow-x:auto;}\n\
             .card h2{margin:0 0 12px;font-size:1.08rem;display:flex;justify-content:space-between;align-items:center;}\n\
             .badge{font-size:0.75rem;background:#eef6fc;color:var(--accent);padding:2px 8px;border-radius:999px;font-weight:600;}\n\
             .svg-wrap svg{max-width:100%;height:auto;display:block;}\n\
             table.booktabs{width:100%;border-collapse:collapse;font-size:0.88rem;border-top:2px solid #0f172a;border-bottom:2px solid #0f172a;}\n\
             table.booktabs caption{text-align:left;font-weight:600;margin-bottom:8px;color:var(--ink);}\n\
             table.booktabs th{text-align:left;padding:8px 10px;border-bottom:1px solid #0f172a;cursor:pointer;user-select:none;background:#f8fafc;}\n\
             table.booktabs th:hover{background:#eef6fc;}\n\
             table.booktabs td{padding:7px 10px;border-bottom:1px solid #f1f5f9;}\n\
             table.booktabs tr.midrule-after td{border-bottom:1px solid #94a3b8;}\n\
             .hidden{display:none!important;}\n\
             @media print{.toolbar{display:none;}body{background:#fff;padding:0;}}\n"
        );
        html.push_str("</style>\n</head>\n<body>\n");

        // Header.
        html.push_str(&format!(
            "<header><div><h1>{}</h1><p class=\"subtitle\">{}</p></div><span class=\"badge\">MetricBoard · 100% Offline</span></header>\n",
            xml_escape(&self.title),
            xml_escape(&self.subtitle)
        ));

        // Interactive cross-filter toolbar.
        html.push_str("<div class=\"toolbar\" role=\"toolbar\" aria-label=\"Cross-filters\">\n");
        html.push_str("<button class=\"chip active\" data-filter=\"all\" onclick=\"mbSetCategory('all')\">All</button>\n");
        for cat in &categories {
            let esc_cat = xml_escape(cat);
            html.push_str(&format!(
                "<button class=\"chip\" data-filter=\"{esc_cat}\" onclick=\"mbSetCategory(this.dataset.filter)\">{esc_cat}</button>\n"
            ));
        }
        html.push_str("<input class=\"search-box\" id=\"mb-search\" type=\"search\" placeholder=\"Filter tables &amp; cards...\" oninput=\"mbApplyFilters()\"/>\n");
        html.push_str("</div>\n");

        // KPI Cards.
        if !self.kpis.is_empty() {
            html.push_str(
                "<section class=\"kpi-grid\" aria-label=\"Key Performance Indicators\">\n",
            );
            for kpi in &self.kpis {
                let (cls, arrow) = match kpi.trend {
                    KpiTrend::Up => ("up", "▲"),
                    KpiTrend::Down => ("down", "▼"),
                    KpiTrend::Neutral => ("neutral", "•"),
                };
                let cat_esc = xml_escape(&kpi.category);
                html.push_str(&format!(
                    "<div class=\"kpi-card\" id=\"{}\" data-category=\"{cat_esc}\" onclick=\"mbSetCategory(this.dataset.category)\">\n",
                    xml_escape(&kpi.id)
                ));
                html.push_str(&format!(
                    "<div class=\"kpi-title\">{}</div>\n<div class=\"kpi-val\">{}</div>\n",
                    xml_escape(&kpi.title),
                    xml_escape(&kpi.value)
                ));
                if let Some(delta) = &kpi.delta {
                    html.push_str(&format!(
                        "<div class=\"kpi-delta {cls}\">{arrow} {}</div>\n",
                        xml_escape(delta)
                    ));
                }
                if !kpi.description.is_empty() {
                    html.push_str(&format!(
                        "<div class=\"kpi-desc\">{}</div>\n",
                        xml_escape(&kpi.description)
                    ));
                }
                html.push_str("</div>\n");
            }
            html.push_str("</section>\n");
        }

        // VectorPlot & FlowSketch Panels.
        if !self.plots.is_empty() || !self.diagrams.is_empty() {
            html.push_str("<section class=\"panel-grid\">\n");
            for plot in &self.plots {
                let svg = plot.figure.render_svg()?;
                html.push_str(&format!(
                    "<article class=\"card mb-panel\" id=\"{}\" data-category=\"{}\">\n<h2><span>{}</span><span class=\"badge\">{}</span></h2>\n<div class=\"svg-wrap\">{svg}</div>\n</article>\n",
                    xml_escape(&plot.id),
                    xml_escape(&plot.category),
                    xml_escape(&plot.title),
                    xml_escape(&plot.category)
                ));
            }
            for diag in &self.diagrams {
                let svg = diag.diagram.render_svg()?;
                html.push_str(&format!(
                    "<article class=\"card mb-panel\" id=\"{}\" data-category=\"{}\">\n<h2><span>{}</span><span class=\"badge\">FlowSketch</span></h2>\n<div class=\"svg-wrap\">{svg}</div>\n</article>\n",
                    xml_escape(&diag.id),
                    xml_escape(&diag.category),
                    xml_escape(&diag.title)
                ));
            }
            html.push_str("</section>\n");
        }

        // Sortable & Filterable TabulaPress Tables.
        for tbl in &self.tables {
            let table_html = export_table_html(&tbl.table, &tbl.spec)?;
            let cat_col_attr = tbl
                .category_column
                .map(|c| format!(r##" data-cat-col="{c}""##))
                .unwrap_or_default();
            html.push_str(&format!(
                "<section class=\"card mb-table-card\" id=\"{}\"{cat_col_attr}>\n<h2><span>{}</span><span class=\"badge\">TabulaPress · Click headers to sort</span></h2>\n{table_html}\n</section>\n",
                xml_escape(&tbl.id),
                xml_escape(&tbl.title)
            ));
        }

        // Inline zero-CDN vanilla JS reads `dataset` attributes written via `xml_escape`
        // for offline category cross-filtering, full-text search, and numeric/lexical sorting.
        html.push_str("<script>\n");
        html.push_str(
            "(function(){\n\
             let activeCategory='all';\n\
             function mbSetCategory(cat){\n\
               activeCategory=(!cat||cat===activeCategory)?'all':cat;\n\
               document.querySelectorAll('.chip').forEach(b=>b.classList.toggle('active',b.dataset.filter===activeCategory));\n\
               document.querySelectorAll('.kpi-card').forEach(c=>c.classList.toggle('active',c.dataset.category===activeCategory));\n\
               mbApplyFilters();\n\
             }\n\
             function mbApplyFilters(){\n\
               const q=(document.getElementById('mb-search')?.value||'').trim().toLowerCase();\n\
               document.querySelectorAll('.kpi-card').forEach(el=>{\n\
                 const catOk=activeCategory==='all'||el.dataset.category===activeCategory;\n\
                 const txtOk=!q||el.textContent.toLowerCase().includes(q);\n\
                 el.classList.toggle('hidden',!(catOk&&txtOk));\n\
               });\n\
               document.querySelectorAll('.mb-panel').forEach(el=>{\n\
                 const catOk=activeCategory==='all'||!el.dataset.category||el.dataset.category===activeCategory;\n\
                 const txtOk=!q||el.textContent.toLowerCase().includes(q);\n\
                 el.classList.toggle('hidden',!(catOk&&txtOk));\n\
               });\n\
               document.querySelectorAll('.mb-table-card').forEach(card=>{\n\
                 const catCol=card.dataset.catCol!==undefined?parseInt(card.dataset.catCol,10):-1;\n\
                 card.querySelectorAll('tbody tr').forEach(tr=>{\n\
                   const cells=tr.querySelectorAll('td');\n\
                   const catText=(catCol>=0&&cells[catCol])?cells[catCol].textContent.trim():'';\n\
                   const catOk=activeCategory==='all'||catCol<0||catText===activeCategory;\n\
                   const txtOk=!q||tr.textContent.toLowerCase().includes(q);\n\
                   tr.classList.toggle('hidden',!(catOk&&txtOk));\n\
                 });\n\
               });\n\
             }\n\
             function mbSortTable(th){\n\
               const table=th.closest('table');if(!table)return;\n\
               const tbody=table.querySelector('tbody');if(!tbody)return;\n\
               const idx=Array.from(th.parentNode.children).indexOf(th);\n\
               const asc=th.dataset.sortDir!=='asc';th.dataset.sortDir=asc?'asc':'desc';\n\
               const rows=Array.from(tbody.querySelectorAll('tr'));\n\
               rows.sort((a,b)=>{\n\
                 const ta=(a.children[idx]?.textContent||'').trim();\n\
                 const tb=(b.children[idx]?.textContent||'').trim();\n\
                 const na=parseFloat(ta.replace(/[,%]/g,'')),nb=parseFloat(tb.replace(/[,%]/g,''));\n\
                 const cmp=(!Number.isNaN(na)&&!Number.isNaN(nb))?(na-nb):ta.localeCompare(tb);\n\
                 return asc?cmp:-cmp;\n\
               });\n\
               rows.forEach(r=>tbody.appendChild(r));\n\
             }\n\
             document.querySelectorAll('table.booktabs th').forEach(th=>th.addEventListener('click',()=>mbSortTable(th)));\n\
             window.mbSetCategory=mbSetCategory;\n\
             window.mbApplyFilters=mbApplyFilters;\n\
             })();\n"
        );
        html.push_str("</script>\n</body>\n</html>\n");
        Ok(html)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    fn sample_multi_panel_figure() -> MultiPanelFigure {
        let mut p_scatter = PlotPanel::new(
            "Log-Scale Scatter",
            PanelChartKind::Scatter {
                series: vec![PlotSeries {
                    name: "ModelA".into(),
                    x: vec![1.0, 10.0, 100.0],
                    y: vec![1.5, 12.0, 95.0],
                    y_err: vec![0.2, 1.5, 8.0],
                    color: None,
                    labels: vec!["P1".into(), "P2".into(), "P3".into()],
                }],
            },
        );
        p_scatter.x_label = "Depth (log10)".into();
        p_scatter.y_label = "Signal (log10)".into();
        p_scatter.log_x = true;
        p_scatter.log_y = true;
        p_scatter.reference_lines.push(ReferenceLine {
            orientation: RefOrientation::Horizontal,
            value: 10.0,
            label: Some("Cutoff".into()),
            color: None,
            dashed: true,
        });
        p_scatter.annotations.push(TextAnnotation {
            x: 10.0,
            y: 20.0,
            text: "r = 0.99".into(),
            color: None,
        });

        let p_line = PlotPanel::new(
            "Precision-Recall Trend",
            PanelChartKind::Line {
                series: vec![
                    PlotSeries::new("CohortA", vec![1.0, 2.0, 3.0], vec![0.81, 0.88, 0.93]),
                    PlotSeries::new("CohortB", vec![1.0, 2.0, 3.0], vec![0.75, 0.82, 0.89]),
                ],
            },
        );

        let p_bar = PlotPanel::new(
            "Bar with Error",
            PanelChartKind::Bar {
                categories: vec!["Alpha".into(), "Beta".into(), "Gamma".into()],
                values: vec![0.91, 0.85, 0.78],
                errors: vec![0.02, 0.03, 0.04],
            },
        );

        let p_grouped = PlotPanel::new(
            "Grouped Bar",
            PanelChartKind::GroupedBar {
                categories: vec!["Del".into(), "Dup".into()],
                series: vec![
                    PlotSeries::new("Sens", vec![0.0, 1.0], vec![0.92, 0.84]),
                    PlotSeries::new("Spec", vec![0.0, 1.0], vec![0.96, 0.93]),
                ],
            },
        );

        let p_box = PlotPanel::new(
            "Box Plot",
            PanelChartKind::BoxPlot {
                groups: vec![
                    BoxPlotGroup {
                        label: "G1".into(),
                        min: 1.0,
                        q1: 2.0,
                        median: 3.0,
                        q3: 4.5,
                        max: 6.0,
                        outliers: vec![7.5],
                    },
                    BoxPlotGroup {
                        label: "G2".into(),
                        min: 2.0,
                        q1: 3.5,
                        median: 4.5,
                        q3: 5.5,
                        max: 7.0,
                        outliers: vec![],
                    },
                ],
            },
        );

        let p_violin = PlotPanel::new(
            "Violin Density",
            PanelChartKind::Violin {
                groups: vec![
                    ViolinGroup {
                        label: "Ctrl".into(),
                        samples: vec![1.0, 1.4, 1.8, 2.0, 2.1, 2.6, 3.0],
                    },
                    ViolinGroup {
                        label: "Case".into(),
                        samples: vec![2.5, 3.0, 3.2, 3.5, 3.8, 4.1, 4.9],
                    },
                ],
            },
        );

        let p_heat = PlotPanel::new(
            "Correlation Matrix",
            PanelChartKind::Heatmap {
                row_labels: vec!["M1".into(), "M2".into()],
                col_labels: vec!["F1".into(), "F2".into()],
                values: vec![vec![0.95, 0.42], vec![0.42, 0.91]],
                show_values: true,
            },
        );

        let p_hist = PlotPanel::new(
            "Score Distribution",
            PanelChartKind::Histogram {
                values: vec![0.1, 0.2, 0.25, 0.4, 0.55, 0.7, 0.72, 0.85, 0.92, 0.98],
                bins: 5,
            },
        );

        let p_forest = PlotPanel::new(
            "Forest Odds Ratios",
            PanelChartKind::ForestPlot {
                rows: vec![
                    ForestEntry {
                        label: "Site 1".into(),
                        estimate: 1.4,
                        ci_low: 1.1,
                        ci_high: 1.8,
                        is_summary: false,
                    },
                    ForestEntry {
                        label: "Site 2".into(),
                        estimate: 1.6,
                        ci_low: 1.2,
                        ci_high: 2.1,
                        is_summary: false,
                    },
                    ForestEntry {
                        label: "Pooled".into(),
                        estimate: 1.5,
                        ci_low: 1.25,
                        ci_high: 1.78,
                        is_summary: true,
                    },
                ],
                null_value: 1.0,
            },
        );

        let p_roc = PlotPanel::new(
            "ROC Curves",
            PanelChartKind::RocPrCurve {
                series: vec![PlotSeries::new(
                    "Ensemble",
                    vec![0.0, 0.1, 0.3, 1.0],
                    vec![0.0, 0.82, 0.94, 1.0],
                )],
                is_pr: false,
                auc_values: vec![0.935],
            },
        );

        let p_water = PlotPanel::new(
            "Attribution Waterfall",
            PanelChartKind::Waterfall {
                bars: vec![
                    WaterfallBar {
                        label: "Base".into(),
                        delta: 0.60,
                        is_total: false,
                    },
                    WaterfallBar {
                        label: "+QC".into(),
                        delta: 0.18,
                        is_total: false,
                    },
                    WaterfallBar {
                        label: "+ML".into(),
                        delta: 0.14,
                        is_total: false,
                    },
                    WaterfallBar {
                        label: "Penalty".into(),
                        delta: -0.04,
                        is_total: false,
                    },
                    WaterfallBar {
                        label: "Final".into(),
                        delta: 0.0,
                        is_total: true,
                    },
                ],
            },
        );

        MultiPanelFigure {
            rows: 4,
            cols: 3,
            panel_width: 340.0,
            panel_height: 250.0,
            title: Some("VectorPlot 11-Chart Validation Grid".into()),
            short_caption: Some("Multi-panel benchmark summary".into()),
            caption: Some("Comprehensive 11-panel publication composite across all VectorPlot chart primitives.".into()),
            panels: vec![
                p_scatter, p_line, p_bar, p_grouped, p_box, p_violin,
                p_heat, p_hist, p_forest, p_roc, p_water,
            ],
        }
    }

    #[test]
    fn vectorplot_renders_all_eleven_chart_types_to_well_formed_svg() {
        let fig = sample_multi_panel_figure();
        let svg = fig.render_svg().expect("render multi-panel svg");
        validate_well_formed_xml(&svg).expect("valid SVG XML");
        assert!(svg.contains(r##"data-engine="VectorPlot""##));
        assert!(svg.contains(r##"data-short-caption="Multi-panel benchmark summary""##));
        assert!(svg.contains("(A)"));
        assert!(svg.contains("(K)"));
        assert!(svg.contains("10^1"));
        assert!(svg.contains("r = 0.99"));
        assert!(fig
            .latex_caption()
            .contains(r"\caption[Multi-panel benchmark summary]"));
    }

    #[test]
    fn flowsketch_renders_all_seven_diagram_types_to_well_formed_svg() {
        let diagrams = vec![
            SmartDiagram {
                title: "Pipeline Flowchart".into(),
                width: 640.0,
                height: 320.0,
                kind: DiagramKind::Flowchart {
                    direction: FlowDirection::LeftRight,
                    nodes: vec![
                        FlowNode {
                            id: "start".into(),
                            label: "Start".into(),
                            shape: FlowNodeShape::Terminator,
                        },
                        FlowNode {
                            id: "qc".into(),
                            label: "QC Pass?".into(),
                            shape: FlowNodeShape::Decision,
                        },
                        FlowNode {
                            id: "db".into(),
                            label: "Store".into(),
                            shape: FlowNodeShape::Database,
                        },
                        FlowNode {
                            id: "io".into(),
                            label: "Export".into(),
                            shape: FlowNodeShape::Data,
                        },
                        FlowNode {
                            id: "run".into(),
                            label: "Score".into(),
                            shape: FlowNodeShape::Process,
                        },
                    ],
                    edges: vec![
                        FlowEdge {
                            from: "start".into(),
                            to: "qc".into(),
                            label: None,
                        },
                        FlowEdge {
                            from: "qc".into(),
                            to: "run".into(),
                            label: Some("Yes".into()),
                        },
                        FlowEdge {
                            from: "run".into(),
                            to: "db".into(),
                            label: None,
                        },
                        FlowEdge {
                            from: "db".into(),
                            to: "io".into(),
                            label: None,
                        },
                    ],
                },
            },
            SmartDiagram {
                title: "Execution DAG".into(),
                width: 640.0,
                height: 300.0,
                kind: DiagramKind::Dag {
                    nodes: vec![
                        DagNode {
                            id: "n1".into(),
                            label: "Ingest".into(),
                            stage: Some("Stage 1".into()),
                        },
                        DagNode {
                            id: "n2".into(),
                            label: "Caller A".into(),
                            stage: Some("Stage 2".into()),
                        },
                        DagNode {
                            id: "n3".into(),
                            label: "Caller B".into(),
                            stage: Some("Stage 2".into()),
                        },
                        DagNode {
                            id: "n4".into(),
                            label: "Merge".into(),
                            stage: Some("Stage 3".into()),
                        },
                    ],
                    edges: vec![
                        DagEdge {
                            from: "n1".into(),
                            to: "n2".into(),
                            label: None,
                        },
                        DagEdge {
                            from: "n1".into(),
                            to: "n3".into(),
                            label: None,
                        },
                        DagEdge {
                            from: "n2".into(),
                            to: "n4".into(),
                            label: Some("VCF".into()),
                        },
                        DagEdge {
                            from: "n3".into(),
                            to: "n4".into(),
                            label: Some("VCF".into()),
                        },
                    ],
                },
            },
            SmartDiagram {
                title: "Sequence Interaction".into(),
                width: 600.0,
                height: 280.0,
                kind: DiagramKind::Sequence {
                    participants: vec!["Client".into(), "DataLoom".into(), "StatLens".into()],
                    messages: vec![
                        SeqMessage {
                            from: "Client".into(),
                            to: "DataLoom".into(),
                            label: "Run ETL".into(),
                            dashed: false,
                        },
                        SeqMessage {
                            from: "DataLoom".into(),
                            to: "StatLens".into(),
                            label: "Cleaned Table".into(),
                            dashed: false,
                        },
                        SeqMessage {
                            from: "StatLens".into(),
                            to: "Client".into(),
                            label: "Report".into(),
                            dashed: true,
                        },
                    ],
                },
            },
            SmartDiagram {
                title: "Schema ER".into(),
                width: 640.0,
                height: 300.0,
                kind: DiagramKind::EntityRelationship {
                    entities: vec![
                        ErEntity {
                            name: "Cohort".into(),
                            attributes: vec!["PK cohort_id".into(), "name".into()],
                        },
                        ErEntity {
                            name: "Run".into(),
                            attributes: vec![
                                "PK run_id".into(),
                                "FK cohort_id".into(),
                                "f1_score".into(),
                            ],
                        },
                    ],
                    relations: vec![ErRelation {
                        from: "Cohort".into(),
                        to: "Run".into(),
                        cardinality: "1:N".into(),
                        label: "has".into(),
                    }],
                },
            },
            SmartDiagram {
                title: "Project Schedule".into(),
                width: 640.0,
                height: 280.0,
                kind: DiagramKind::Gantt {
                    time_unit: "wk".into(),
                    tasks: vec![
                        GanttBar {
                            id: "t1".into(),
                            section: "Dev".into(),
                            label: "Engine".into(),
                            start: 0.0,
                            end: 4.0,
                            progress: 1.0,
                            milestone: false,
                        },
                        GanttBar {
                            id: "t2".into(),
                            section: "QA".into(),
                            label: "Bench".into(),
                            start: 4.0,
                            end: 8.0,
                            progress: 0.5,
                            milestone: false,
                        },
                        GanttBar {
                            id: "m1".into(),
                            section: "QA".into(),
                            label: "Release".into(),
                            start: 8.0,
                            end: 8.0,
                            progress: 1.0,
                            milestone: true,
                        },
                    ],
                },
            },
            SmartDiagram {
                title: "Architecture MindMap".into(),
                width: 720.0,
                height: 360.0,
                kind: DiagramKind::MindMap {
                    root: MindMapNode {
                        label: "Hey-Ho Suite".into(),
                        children: vec![
                            MindMapNode {
                                label: "StatLens".into(),
                                children: vec![
                                    MindMapNode {
                                        label: "Hypothesis".into(),
                                        children: vec![],
                                    },
                                    MindMapNode {
                                        label: "Simplex LP".into(),
                                        children: vec![],
                                    },
                                ],
                            },
                            MindMapNode {
                                label: "DataLoom".into(),
                                children: vec![MindMapNode {
                                    label: "10-Step ETL".into(),
                                    children: vec![],
                                }],
                            },
                            MindMapNode {
                                label: "VectorPlot".into(),
                                children: vec![MindMapNode {
                                    label: "Multi-Panel".into(),
                                    children: vec![],
                                }],
                            },
                        ],
                    },
                },
            },
            SmartDiagram {
                title: "Release Timeline".into(),
                width: 680.0,
                height: 280.0,
                kind: DiagramKind::Timeline {
                    events: vec![
                        TimelineEvent {
                            date: "Q1".into(),
                            title: "Core".into(),
                            detail: "WAL + Vault".into(),
                            category: "Core".into(),
                        },
                        TimelineEvent {
                            date: "Q2".into(),
                            title: "Engines".into(),
                            detail: "StatLens + DataLoom".into(),
                            category: "Data".into(),
                        },
                        TimelineEvent {
                            date: "Q3".into(),
                            title: "Visuals".into(),
                            detail: "VectorPlot + FlowSketch".into(),
                            category: "Viz".into(),
                        },
                    ],
                },
            },
        ];

        assert_eq!(diagrams.len(), 7);
        for d in &diagrams {
            let svg = d.render_svg().expect("render diagram svg");
            validate_well_formed_xml(&svg).expect("valid diagram SVG XML");
            assert!(svg.contains(r##"data-engine="FlowSketch""##));
        }
    }

    #[test]
    fn metricboard_generates_offline_zero_cdn_interactive_dashboard_html() {
        let plot_fig = MultiPanelFigure {
            rows: 1,
            cols: 1,
            panel_width: 420.0,
            panel_height: 260.0,
            title: Some("Cohort F1".into()),
            short_caption: Some("F1 summary".into()),
            caption: None,
            panels: vec![PlotPanel::new(
                "F1 by Cohort",
                PanelChartKind::Bar {
                    categories: vec!["CohortA".into(), "CohortB".into()],
                    values: vec![0.92, 0.87],
                    errors: vec![0.02, 0.03],
                },
            )],
        };

        let dash = ReactiveDashboard {
            title: "Offline Analytics Dashboard".into(),
            subtitle: "Zero-CDN MetricBoard with cross-filtering".into(),
            kpis: vec![
                KpiCard {
                    id: "kpi-a".into(),
                    title: "CohortA F1".into(),
                    value: "0.920".into(),
                    delta: Some("+0.04 vs baseline".into()),
                    trend: KpiTrend::Up,
                    category: "CohortA".into(),
                    description: "Validation benchmark".into(),
                },
                KpiCard {
                    id: "kpi-b".into(),
                    title: "CohortB F1".into(),
                    value: "0.870".into(),
                    delta: Some("+0.02 vs baseline".into()),
                    trend: KpiTrend::Up,
                    category: "CohortB".into(),
                    description: "Replication benchmark".into(),
                },
            ],
            plots: vec![DashboardPlot {
                id: "plot-1".into(),
                title: "Benchmark Bars".into(),
                category: "CohortA".into(),
                figure: plot_fig,
            }],
            diagrams: vec![DashboardDiagram {
                id: "diag-1".into(),
                title: "Workflow".into(),
                category: "CohortA".into(),
                diagram: SmartDiagram {
                    title: "Mini Flow".into(),
                    width: 420.0,
                    height: 180.0,
                    kind: DiagramKind::Timeline {
                        events: vec![TimelineEvent {
                            date: "Step 1".into(),
                            title: "Ingest".into(),
                            detail: "CSV/JSON".into(),
                            category: "CohortA".into(),
                        }],
                    },
                },
            }],
            tables: vec![DashboardTable {
                id: "tbl-1".into(),
                title: "Cohort Metrics".into(),
                category_column: Some(0),
                table: PublicationTable::new(
                    vec!["Cohort".into(), "F1".into(), "AUC".into()],
                    vec![
                        vec!["CohortA".into(), "0.920".into(), "0.955".into()],
                        vec!["CohortB".into(), "0.870".into(), "0.912".into()],
                    ],
                ),
                spec: TableFormatSpec {
                    caption: "Sortable benchmark summary".into(),
                    ..TableFormatSpec::default()
                },
            }],
        };

        let html = dash.render_html().expect("render dashboard html");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("MetricBoard"));
        assert!(html.contains("mbSetCategory"));
        assert!(html.contains("mbSortTable"));
        assert!(html.contains("data-engine=\"VectorPlot\""));
        assert!(html.contains("data-engine=\"FlowSketch\""));
        assert!(html.contains("tabulapress-table"));
        // Strict zero-CDN check (no external scripts, stylesheets, or fetch calls).
        assert!(!html.contains("<script src="));
        assert!(!html.contains("<link rel=\"stylesheet\""));
        assert!(!html.contains("https://"));
    }
}
