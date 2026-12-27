// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **VectorPlot** — Colorblind-Safe Okabe-Ito Publication SVG Chart & Multi-Panel Compositor.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory SVG emission; strict `xml_escape` XSS sanitization on all labels; rejects non-finite/non-numeric CSV cells and out-of-range `[0, 1]` ROC/PR coordinates instead of fabricating data.
//! - **Key Public APIs:** `OKABE_ITO_PALETTE`, `Series`, `BoxSummary`, `ForestRow`, `VolcanoPoint`, `GanttTask`, `ChartKind`, `ChartSpec`, `ChartInputSpec`, `render_chart`, `render_multipanel`, `render_chart_input_spec`, `parse_chart_spec_json`, `parse_chart_spec_value`, `chart_from_csv`
//!
//! Renders standalone infinite-zoom SVGs for Bar, Grouped Bar, Stacked Bar, Line, Scatter, Box,
//! Forest, Volcano, ROC/PR, Heatmap, Gantt, and A/B/C/D multi-panel grids using the colorblind-safe
//! Okabe-Ito palette, supporting both CSV and JSON specification inputs.

use crate::data::CsvTable;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::xml::xml_escape;

/// Colorblind-safe Okabe-Ito publication palette.
pub const OKABE_ITO_PALETTE: [&str; 8] = [
    "#0072B2", // Blue
    "#E69F00", // Orange
    "#009E73", // Bluish Green
    "#D55E00", // Vermilion
    "#56B4E9", // Sky Blue
    "#CC79A7", // Reddish Purple
    "#F0E442", // Yellow
    "#000000", // Black
];

/// Data series for Bar / Line / Scatter / ROC-PR charts.
#[derive(Clone, Debug)]
pub struct Series {
    pub name: String,
    pub x: Vec<f64>,
    pub y: Vec<f64>,
    pub labels: Vec<String>,
}

/// Box-and-whisker summary stats for one category.
#[derive(Clone, Debug)]
pub struct BoxSummary {
    pub label: String,
    pub min: f64,
    pub q1: f64,
    pub median: f64,
    pub q3: f64,
    pub max: f64,
}

/// Forest plot study row (estimate + 95% confidence interval).
#[derive(Clone, Debug)]
pub struct ForestRow {
    pub label: String,
    pub estimate: f64,
    pub ci_low: f64,
    pub ci_high: f64,
}

/// Volcano plot point (`log2_fc` vs `-log10(p)`).
#[derive(Clone, Debug)]
pub struct VolcanoPoint {
    pub label: String,
    pub log2_fc: f64,
    pub neg_log10_p: f64,
}

/// Gantt task span.
#[derive(Clone, Debug)]
pub struct GanttTask {
    pub label: String,
    pub start: f64,
    pub end: f64,
}

/// Supported publication chart specifications.
#[derive(Clone, Debug)]
pub enum ChartKind {
    Bar {
        categories: Vec<String>,
        series: Vec<Series>,
    },
    StackedBar {
        categories: Vec<String>,
        series: Vec<Series>,
    },
    Line {
        series: Vec<Series>,
    },
    Scatter {
        series: Vec<Series>,
    },
    Box {
        boxes: Vec<BoxSummary>,
    },
    Forest {
        rows: Vec<ForestRow>,
        null_value: f64,
    },
    Volcano {
        points: Vec<VolcanoPoint>,
        fc_threshold: f64,
        p_threshold: f64,
    },
    RocPr {
        series: Vec<Series>,
        is_pr: bool,
    },
    Heatmap {
        row_labels: Vec<String>,
        col_labels: Vec<String>,
        values: Vec<Vec<f64>>,
    },
    Gantt {
        tasks: Vec<GanttTask>,
    },
}

/// Top-level chart specification.
#[derive(Clone, Debug)]
pub struct ChartSpec {
    pub title: String,
    pub x_label: String,
    pub y_label: String,
    pub width: f64,
    pub height: f64,
    pub kind: ChartKind,
}

/// Unified single-chart, multi-panel, or extended chart specification parsed from JSON.
#[derive(Clone, Debug)]
pub enum ChartInputSpec {
    Single(ChartSpec),
    MultiPanel {
        title: Option<String>,
        cols: usize,
        panels: Vec<ChartSpec>,
    },
    /// Extended scientific, 3D, geospatial, big-data, network, Circos, polar, ternary,
    /// broken-axis, dual-Y, or asymmetric multi-panel specification rendered by `charts_extended`.
    Extended(Box<JsonValue>),
}

/// Renders either a single [`ChartSpec`], a multi-panel grid, or an extended spec from [`ChartInputSpec`].
pub fn render_chart_input_spec(spec: &ChartInputSpec) -> Result<String> {
    match spec {
        ChartInputSpec::Single(single) => render_chart(single),
        ChartInputSpec::MultiPanel {
            title,
            cols,
            panels,
        } => render_multipanel_with_title(panels, *cols, title.as_deref()),
        ChartInputSpec::Extended(val) => crate::charts_extended::render_extended_chart_value(val),
    }
}

/// Parses a JSON string into a [`ChartInputSpec`] supporting ALL core + extended chart kinds
/// (`bar`, `grouped_bar`, `stacked_bar`, `horizontal_bar`, `line`, `area`, `stacked_area`,
/// `scatter`, `histogram`, `box`, `violin`, `box_jitter`, `raincloud`, `lollipop`, `dumbbell`,
/// `pie`, `donut`, `forest`, `kaplan_meier`, `bland_altman`, `volcano`, `roc`, `pr`, `upset`,
/// `sankey`, `manhattan`, `qq`, `waterfall`, `radar`, `treemap`, `candlestick`, `faceted`,
/// `heatmap`, `gantt`, `scatter3d`, `surface3d`, `wireframe3d`, `mesh3d`, `choropleth`,
/// `geo_scatter`, `geo_map`, `datashader`, `density2d`, `hexbin`, `network`, `polar`, `circos`,
/// `ternary`, and uniform/asymmetric `multipanel`).
pub fn parse_chart_spec_json(json_str: &str) -> Result<ChartInputSpec> {
    let val = parse_json(json_str)?;
    parse_chart_spec_value(&val)
}

/// Parses a [`JsonValue`] into a [`ChartInputSpec`].
pub fn parse_chart_spec_value(val: &JsonValue) -> Result<ChartInputSpec> {
    if crate::charts_extended::needs_extended_renderer(val) {
        return Ok(ChartInputSpec::Extended(Box::new(val.clone())));
    }
    let kind_str = val
        .get("kind")
        .or_else(|| val.get("type"))
        .and_then(JsonValue::as_str)
        .unwrap_or("bar")
        .trim()
        .to_ascii_lowercase();

    if kind_str == "multipanel" || kind_str == "multi_panel" || val.get("panels").is_some() {
        let panels_arr = val
            .get("panels")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat("multipanel JSON spec requires a 'panels' array".into())
            })?;
        if panels_arr.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "multipanel JSON spec 'panels' array cannot be empty".into(),
            ));
        }
        let cols = val
            .get("cols")
            .or_else(|| val.get("columns"))
            .and_then(JsonValue::as_u64)
            .map(|n| n as usize)
            .unwrap_or_else(|| if panels_arr.len() == 1 { 1 } else { 2 });
        if cols == 0 {
            return Err(HeyHoError::InvalidFormat(
                "multipanel 'cols' must be >= 1".into(),
            ));
        }
        let title = val
            .get("title")
            .and_then(JsonValue::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let mut panels = Vec::with_capacity(panels_arr.len());
        for p in panels_arr {
            panels.push(parse_single_chart_value(p)?);
        }
        return Ok(ChartInputSpec::MultiPanel {
            title,
            cols,
            panels,
        });
    }

    Ok(ChartInputSpec::Single(parse_single_chart_value(val)?))
}

fn json_finite_f64(val: &JsonValue, field: &str) -> Result<f64> {
    let n = val.as_f64().ok_or_else(|| {
        HeyHoError::InvalidFormat(format!(
            "chart spec field '{field}' must be a finite number"
        ))
    })?;
    if !n.is_finite() {
        return Err(HeyHoError::InvalidFormat(format!(
            "chart spec field '{field}' must be finite"
        )));
    }
    Ok(n)
}

fn json_f64_vec(val: &JsonValue, field: &str) -> Result<Vec<f64>> {
    let arr = val.as_array().ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("chart spec field '{field}' must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        out.push(json_finite_f64(item, field)?);
    }
    Ok(out)
}

fn json_string_vec(val: &JsonValue, field: &str) -> Result<Vec<String>> {
    let arr = val.as_array().ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("chart spec field '{field}' must be an array"))
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(s) = item.as_str() {
            out.push(s.to_string());
        } else if let Some(n) = item.as_f64() {
            out.push(format!("{n}"));
        } else {
            return Err(HeyHoError::InvalidFormat(format!(
                "chart spec field '{field}' contains a non-string entry"
            )));
        }
    }
    Ok(out)
}

fn parse_series_array(val: &JsonValue, require_x: bool, unit_bounds: bool) -> Result<Vec<Series>> {
    let arr = val
        .get("series")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("chart spec requires a non-empty 'series' array".into())
        })?;
    if arr.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "chart spec 'series' array cannot be empty".into(),
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, s) in arr.iter().enumerate() {
        let name = s
            .get("name")
            .or_else(|| s.get("label"))
            .and_then(JsonValue::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("Series {}", idx + 1));
        let y_val = s.get("y").or_else(|| s.get("values")).ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("series '{name}' missing 'y' or 'values' array"))
        })?;
        let y = json_f64_vec(y_val, "y")?;
        if y.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "series '{name}' cannot have an empty 'y' array"
            )));
        }
        let x = if let Some(xv) = s.get("x") {
            let parsed_x = json_f64_vec(xv, "x")?;
            if parsed_x.len() != y.len() {
                return Err(HeyHoError::InvalidFormat(format!(
                    "series '{name}' has mismatched x ({}) and y ({}) lengths",
                    parsed_x.len(),
                    y.len()
                )));
            }
            parsed_x
        } else if require_x {
            return Err(HeyHoError::InvalidFormat(format!(
                "series '{name}' requires an explicit 'x' array"
            )));
        } else {
            (0..y.len()).map(|i| i as f64).collect()
        };
        if unit_bounds {
            if x.len() < 2 {
                return Err(HeyHoError::InvalidFormat(format!(
                    "ROC/PR series '{name}' requires at least 2 points"
                )));
            }
            for (&xv, &yv) in x.iter().zip(y.iter()) {
                if !(0.0..=1.0).contains(&xv) || !(0.0..=1.0).contains(&yv) {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "ROC/PR series '{name}' coordinates ({xv}, {yv}) must lie within [0, 1]"
                    )));
                }
            }
        }
        let labels = match s.get("labels") {
            Some(lv) => json_string_vec(lv, "labels")?,
            None => Vec::new(),
        };
        out.push(Series { name, x, y, labels });
    }
    Ok(out)
}

fn parse_single_chart_value(val: &JsonValue) -> Result<ChartSpec> {
    let kind_str = val
        .get("kind")
        .or_else(|| val.get("type"))
        .and_then(JsonValue::as_str)
        .unwrap_or("bar")
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    let title = val
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let x_label = val
        .get("x_label")
        .or_else(|| val.get("xlabel"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let y_label = val
        .get("y_label")
        .or_else(|| val.get("ylabel"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let width = match val.get("width") {
        Some(v) => json_finite_f64(v, "width")?,
        None => 560.0,
    };
    let height = match val.get("height") {
        Some(v) => json_finite_f64(v, "height")?,
        None => 340.0,
    };

    let kind = match kind_str.as_str() {
        "bar" | "grouped_bar" | "groupedbar" | "stacked_bar" | "stackedbar" => {
            let categories = match val.get("categories").or_else(|| val.get("labels")) {
                Some(c) => json_string_vec(c, "categories")?,
                None => Vec::new(),
            };
            let series = if val.get("series").is_some() {
                parse_series_array(val, false, false)?
            } else if let Some(vals) = val.get("values") {
                let y = json_f64_vec(vals, "values")?;
                let x: Vec<f64> = (0..y.len()).map(|i| i as f64).collect();
                vec![Series {
                    name: val
                        .get("series_name")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("Value")
                        .to_string(),
                    x,
                    y,
                    labels: categories.clone(),
                }]
            } else {
                return Err(HeyHoError::InvalidFormat(
                    "bar chart JSON requires 'series' or 'values'".into(),
                ));
            };
            let cats = if categories.is_empty() {
                let n = series.first().map(|s| s.y.len()).unwrap_or(0);
                (1..=n).map(|i| format!("Cat {i}")).collect()
            } else {
                categories
            };
            if matches!(kind_str.as_str(), "stacked_bar" | "stackedbar") {
                ChartKind::StackedBar {
                    categories: cats,
                    series,
                }
            } else {
                ChartKind::Bar {
                    categories: cats,
                    series,
                }
            }
        }
        "line" => ChartKind::Line {
            series: parse_series_array(val, false, false)?,
        },
        "scatter" => ChartKind::Scatter {
            series: parse_series_array(val, true, false)?,
        },
        "roc" | "pr" | "rocpr" => {
            let is_pr = if kind_str == "pr" {
                true
            } else if kind_str == "roc" {
                false
            } else {
                val.get("is_pr").and_then(JsonValue::as_bool).unwrap_or(false)
            };
            ChartKind::RocPr {
                series: parse_series_array(val, true, true)?,
                is_pr,
            }
        }
        "box" | "boxplot" => {
            let arr = val
                .get("boxes")
                .or_else(|| val.get("groups"))
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("box chart JSON requires 'boxes' array".into())
                })?;
            if arr.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "box chart 'boxes' array cannot be empty".into(),
                ));
            }
            let mut boxes = Vec::with_capacity(arr.len());
            for b in arr {
                let label = b
                    .get("label")
                    .or_else(|| b.get("name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let min = json_finite_f64(
                    b.get("min").ok_or_else(|| HeyHoError::InvalidFormat("box missing 'min'".into()))?,
                    "min",
                )?;
                let q1 = json_finite_f64(
                    b.get("q1").ok_or_else(|| HeyHoError::InvalidFormat("box missing 'q1'".into()))?,
                    "q1",
                )?;
                let median = json_finite_f64(
                    b.get("median").ok_or_else(|| HeyHoError::InvalidFormat("box missing 'median'".into()))?,
                    "median",
                )?;
                let q3 = json_finite_f64(
                    b.get("q3").ok_or_else(|| HeyHoError::InvalidFormat("box missing 'q3'".into()))?,
                    "q3",
                )?;
                let max = json_finite_f64(
                    b.get("max").ok_or_else(|| HeyHoError::InvalidFormat("box missing 'max'".into()))?,
                    "max",
                )?;
                boxes.push(BoxSummary {
                    label,
                    min,
                    q1,
                    median,
                    q3,
                    max,
                });
            }
            ChartKind::Box { boxes }
        }
        "forest" | "forest_plot" => {
            let arr = val
                .get("rows")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("forest chart JSON requires 'rows' array".into())
                })?;
            if arr.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "forest chart 'rows' array cannot be empty".into(),
                ));
            }
            let null_value = match val.get("null_value") {
                Some(nv) => json_finite_f64(nv, "null_value")?,
                None => 1.0,
            };
            let mut rows = Vec::with_capacity(arr.len());
            for r in arr {
                let label = r
                    .get("label")
                    .or_else(|| r.get("name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let estimate = json_finite_f64(
                    r.get("estimate").ok_or_else(|| HeyHoError::InvalidFormat("forest row missing 'estimate'".into()))?,
                    "estimate",
                )?;
                let ci_low = json_finite_f64(
                    r.get("ci_low").ok_or_else(|| HeyHoError::InvalidFormat("forest row missing 'ci_low'".into()))?,
                    "ci_low",
                )?;
                let ci_high = json_finite_f64(
                    r.get("ci_high").ok_or_else(|| HeyHoError::InvalidFormat("forest row missing 'ci_high'".into()))?,
                    "ci_high",
                )?;
                rows.push(ForestRow {
                    label,
                    estimate,
                    ci_low,
                    ci_high,
                });
            }
            ChartKind::Forest { rows, null_value }
        }
        "volcano" => {
            let arr = val
                .get("points")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("volcano chart JSON requires 'points' array".into())
                })?;
            if arr.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "volcano chart 'points' array cannot be empty".into(),
                ));
            }
            let fc_threshold = match val.get("fc_threshold") {
                Some(v) => json_finite_f64(v, "fc_threshold")?,
                None => 1.0,
            };
            let p_threshold = match val.get("p_threshold") {
                Some(v) => json_finite_f64(v, "p_threshold")?,
                None => 1.3,
            };
            let mut points = Vec::with_capacity(arr.len());
            for p in arr {
                let label = p
                    .get("label")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let log2_fc = json_finite_f64(
                    p.get("log2_fc").ok_or_else(|| HeyHoError::InvalidFormat("volcano point missing 'log2_fc'".into()))?,
                    "log2_fc",
                )?;
                let neg_log10_p = json_finite_f64(
                    p.get("neg_log10_p").ok_or_else(|| HeyHoError::InvalidFormat("volcano point missing 'neg_log10_p'".into()))?,
                    "neg_log10_p",
                )?;
                points.push(VolcanoPoint {
                    label,
                    log2_fc,
                    neg_log10_p,
                });
            }
            ChartKind::Volcano {
                points,
                fc_threshold,
                p_threshold,
            }
        }
        "heatmap" => {
            let row_labels = match val.get("row_labels") {
                Some(v) => json_string_vec(v, "row_labels")?,
                None => Vec::new(),
            };
            let col_labels = match val.get("col_labels") {
                Some(v) => json_string_vec(v, "col_labels")?,
                None => Vec::new(),
            };
            let matrix_arr = val
                .get("values")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("heatmap JSON requires 2D 'values' array".into())
                })?;
            if matrix_arr.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "heatmap 'values' array cannot be empty".into(),
                ));
            }
            let mut values = Vec::with_capacity(matrix_arr.len());
            for row in matrix_arr {
                values.push(json_f64_vec(row, "values[]")?);
            }
            ChartKind::Heatmap {
                row_labels,
                col_labels,
                values,
            }
        }
        "gantt" => {
            let arr = val
                .get("tasks")
                .and_then(JsonValue::as_array)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("gantt chart JSON requires 'tasks' array".into())
                })?;
            if arr.is_empty() {
                return Err(HeyHoError::InvalidFormat(
                    "gantt chart 'tasks' array cannot be empty".into(),
                ));
            }
            let mut tasks = Vec::with_capacity(arr.len());
            for t in arr {
                let label = t
                    .get("label")
                    .or_else(|| t.get("name"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let start = json_finite_f64(
                    t.get("start").ok_or_else(|| HeyHoError::InvalidFormat("gantt task missing 'start'".into()))?,
                    "start",
                )?;
                let end = json_finite_f64(
                    t.get("end").ok_or_else(|| HeyHoError::InvalidFormat("gantt task missing 'end'".into()))?,
                    "end",
                )?;
                tasks.push(GanttTask { label, start, end });
            }
            ChartKind::Gantt { tasks }
        }
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported chart kind '{other}' (expected bar|grouped_bar|stacked_bar|line|scatter|box|forest|volcano|roc|pr|heatmap|gantt|multipanel)"
            )))
        }
    };

    Ok(ChartSpec {
        title,
        x_label,
        y_label,
        width,
        height,
        kind,
    })
}

/// Maximum permitted single-chart canvas dimension (pixels/viewBox units) to prevent OOM bombs.
const MAX_CHART_DIMENSION: f64 = 16_384.0;
/// Maximum permitted multi-panel composite canvas dimension.
const MAX_MULTIPANEL_DIMENSION: f64 = 32_768.0;
/// Maximum permitted panel count in a single multi-panel composite.
const MAX_MULTIPANEL_COUNT: usize = 64;

fn check_finite_coord(v: f64, label: &str) -> Result<()> {
    if !v.is_finite() || v.abs() > 1e150 {
        return Err(HeyHoError::InvalidFormat(format!(
            "chart coordinate '{label}' must be a finite number within safe numeric bounds"
        )));
    }
    Ok(())
}

fn validate_chart_spec_finite(spec: &ChartSpec) -> Result<()> {
    if !spec.width.is_finite()
        || !spec.height.is_finite()
        || spec.width <= 0.0
        || spec.height <= 0.0
        || spec.width > MAX_CHART_DIMENSION
        || spec.height > MAX_CHART_DIMENSION
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "chart width and height must be finite numbers in (0, {MAX_CHART_DIMENSION}]"
        )));
    }
    match &spec.kind {
        ChartKind::Bar { series, .. }
        | ChartKind::StackedBar { series, .. }
        | ChartKind::Line { series }
        | ChartKind::Scatter { series }
        | ChartKind::RocPr { series, .. } => {
            for s in series {
                for &x in &s.x {
                    check_finite_coord(x, "series.x")?;
                }
                for &y in &s.y {
                    check_finite_coord(y, "series.y")?;
                }
            }
        }
        ChartKind::Box { boxes } => {
            for b in boxes {
                check_finite_coord(b.min, "box.min")?;
                check_finite_coord(b.q1, "box.q1")?;
                check_finite_coord(b.median, "box.median")?;
                check_finite_coord(b.q3, "box.q3")?;
                check_finite_coord(b.max, "box.max")?;
            }
        }
        ChartKind::Forest { rows, null_value } => {
            check_finite_coord(*null_value, "forest.null_value")?;
            for r in rows {
                check_finite_coord(r.estimate, "forest.estimate")?;
                check_finite_coord(r.ci_low, "forest.ci_low")?;
                check_finite_coord(r.ci_high, "forest.ci_high")?;
            }
        }
        ChartKind::Volcano {
            points,
            fc_threshold,
            p_threshold,
        } => {
            check_finite_coord(*fc_threshold, "volcano.fc_threshold")?;
            check_finite_coord(*p_threshold, "volcano.p_threshold")?;
            for p in points {
                check_finite_coord(p.log2_fc, "volcano.log2_fc")?;
                check_finite_coord(p.neg_log10_p, "volcano.neg_log10_p")?;
            }
        }
        ChartKind::Heatmap { values, .. } => {
            for row in values {
                for &v in row {
                    check_finite_coord(v, "heatmap.value")?;
                }
            }
        }
        ChartKind::Gantt { tasks } => {
            for t in tasks {
                check_finite_coord(t.start, "gantt.start")?;
                check_finite_coord(t.end, "gantt.end")?;
            }
        }
    }
    Ok(())
}

/// Renders a single publication SVG chart.
pub fn render_chart(spec: &ChartSpec) -> Result<String> {
    validate_chart_spec_finite(spec)?;
    let inner = render_chart_inner(spec, 0.0, 0.0)?;
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">
  <rect width="{w}" height="{h}" fill="#ffffff"/>
{inner}</svg>
"##,
        w = spec.width.clamp(64.0, MAX_CHART_DIMENSION).round() as i32,
        h = spec.height.clamp(64.0, MAX_CHART_DIMENSION).round() as i32
    ))
}

// Bijective base-26 publication panel badge labels (`0 -> A`, `25 -> Z`, `26 -> AA`).
fn panel_letter(mut idx: usize) -> String {
    let mut chars = Vec::new();
    loop {
        chars.push((b'A' + (idx % 26) as u8) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    chars.into_iter().rev().collect()
}

/// Renders a Multi-Panel figure grid with bold publication panel letters (**A**, **B**, **C**, **D**, ...).
pub fn render_multipanel(panels: &[ChartSpec], cols: usize) -> Result<String> {
    render_multipanel_with_title(panels, cols, None)
}

/// Renders a Multi-Panel figure grid with an optional centered suptitle.
pub fn render_multipanel_with_title(
    panels: &[ChartSpec],
    cols: usize,
    suptitle: Option<&str>,
) -> Result<String> {
    if panels.is_empty() || cols == 0 || panels.len() > MAX_MULTIPANEL_COUNT {
        return Err(HeyHoError::InvalidFormat(format!(
            "multipanel requires 1..={MAX_MULTIPANEL_COUNT} panels and cols >= 1"
        )));
    }
    for p in panels {
        validate_chart_spec_finite(p)?;
    }
    let cell_w = panels.iter().map(|p| p.width).fold(420.0_f64, f64::max);
    let cell_h = panels.iter().map(|p| p.height).fold(300.0_f64, f64::max);
    let rows = panels.len().div_ceil(cols);
    let title_pad = if suptitle.is_some_and(|t| !t.trim().is_empty()) {
        34.0
    } else {
        0.0
    };
    let total_w = cell_w * cols as f64;
    let total_h = cell_h * rows as f64 + title_pad;
    if !total_w.is_finite()
        || !total_h.is_finite()
        || total_w > MAX_MULTIPANEL_DIMENSION
        || total_h > MAX_MULTIPANEL_DIMENSION
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "multipanel composite dimensions ({total_w}x{total_h}) exceed maximum {MAX_MULTIPANEL_DIMENSION}"
        )));
    }

    let mut body = String::new();
    if let Some(t) = suptitle.filter(|s| !s.trim().is_empty()) {
        body.push_str(&format!(
            r##"  <text x="{:.1}" y="24" text-anchor="middle" font-size="16" font-weight="700" fill="#1c2430">{}</text>"##,
            total_w / 2.0,
            xml_escape(t.trim())
        ));
        body.push('\n');
    }
    for (idx, panel) in panels.iter().enumerate() {
        let r = idx / cols;
        let c = idx % cols;
        let ox = c as f64 * cell_w;
        let oy = title_pad + r as f64 * cell_h;
        let letter = panel_letter(idx);
        let trimmed_title = panel.title.trim();
        let has_letter_prefix = trimmed_title.starts_with(&format!("{letter}."))
            || trimmed_title.starts_with(&format!("{letter})"))
            || trimmed_title.starts_with(&format!("{letter}:"))
            || trimmed_title.starts_with(&format!("{letter} "));
        body.push_str(&format!(r#"  <g transform="translate({ox:.1},{oy:.1})">"#));
        body.push('\n');
        body.push_str(&render_chart_inner(panel, 0.0, 0.0)?);
        if !has_letter_prefix {
            body.push_str(&format!(
                r##"  <text x="14" y="24" font-size="15" font-weight="800" fill="#1c2430">{letter}</text>"##
            ));
            body.push('\n');
        }
        body.push_str("  </g>\n");
    }

    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">
  <rect width="{w}" height="{h}" fill="#ffffff"/>
{body}</svg>
"##,
        w = total_w.clamp(64.0, 32768.0).round() as i32,
        h = total_h.clamp(64.0, 32768.0).round() as i32
    ))
}

fn parse_finite_cell(cell: &str, col_name: &str, row_idx: usize) -> Result<f64> {
    let trimmed = cell.trim();
    let v = trimmed.parse::<f64>().map_err(|_| {
        HeyHoError::InvalidFormat(format!(
            "non-numeric value '{}' in column '{}' at row {} (refusing to fabricate numeric data)",
            trimmed,
            col_name,
            row_idx + 1
        ))
    })?;
    if !v.is_finite() {
        return Err(HeyHoError::InvalidFormat(format!(
            "non-finite value '{}' in column '{}' at row {}",
            trimmed,
            col_name,
            row_idx + 1
        )));
    }
    Ok(v)
}

/// Convenience builder creating a [`ChartSpec`] directly from CSV text (`bar`, `line`, `scatter`, `roc`, `pr`).
///
/// Strictly grounded in caller input: never fabricates numeric values or ROC/PR curves.
pub fn chart_from_csv(csv: &str, kind: &str, title: &str) -> Result<ChartSpec> {
    let table = CsvTable::parse(csv, ',');
    let headers = table.headers;
    if headers.is_empty() {
        return Err(HeyHoError::InvalidFormat("empty CSV for chart".into()));
    }
    if headers.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "CSV requires at least 2 columns".into(),
        ));
    }
    if table.rows.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "CSV contains header only and zero data rows".into(),
        ));
    }

    let kind_lc = kind.trim().to_ascii_lowercase().replace('-', "_");
    if matches!(kind_lc.as_str(), "box" | "boxplot") {
        if headers.len() < 6 {
            return Err(HeyHoError::InvalidFormat(
                "box CSV requires 6 columns: label,min,q1,median,q3,max".into(),
            ));
        }
        let mut boxes = Vec::with_capacity(table.rows.len());
        for (row_idx, row) in table.rows.iter().enumerate() {
            boxes.push(BoxSummary {
                label: row.first().cloned().unwrap_or_default(),
                min: parse_finite_cell(
                    row.get(1).map(String::as_str).unwrap_or(""),
                    &headers[1],
                    row_idx,
                )?,
                q1: parse_finite_cell(
                    row.get(2).map(String::as_str).unwrap_or(""),
                    &headers[2],
                    row_idx,
                )?,
                median: parse_finite_cell(
                    row.get(3).map(String::as_str).unwrap_or(""),
                    &headers[3],
                    row_idx,
                )?,
                q3: parse_finite_cell(
                    row.get(4).map(String::as_str).unwrap_or(""),
                    &headers[4],
                    row_idx,
                )?,
                max: parse_finite_cell(
                    row.get(5).map(String::as_str).unwrap_or(""),
                    &headers[5],
                    row_idx,
                )?,
            });
        }
        return Ok(ChartSpec {
            title: title.to_string(),
            x_label: headers[0].clone(),
            y_label: "Value".to_string(),
            width: 560.0,
            height: 340.0,
            kind: ChartKind::Box { boxes },
        });
    }
    if matches!(kind_lc.as_str(), "forest" | "forest_plot") {
        if headers.len() < 4 {
            return Err(HeyHoError::InvalidFormat(
                "forest CSV requires 4 columns: label,estimate,ci_low,ci_high".into(),
            ));
        }
        let mut rows = Vec::with_capacity(table.rows.len());
        for (row_idx, row) in table.rows.iter().enumerate() {
            rows.push(ForestRow {
                label: row.first().cloned().unwrap_or_default(),
                estimate: parse_finite_cell(
                    row.get(1).map(String::as_str).unwrap_or(""),
                    &headers[1],
                    row_idx,
                )?,
                ci_low: parse_finite_cell(
                    row.get(2).map(String::as_str).unwrap_or(""),
                    &headers[2],
                    row_idx,
                )?,
                ci_high: parse_finite_cell(
                    row.get(3).map(String::as_str).unwrap_or(""),
                    &headers[3],
                    row_idx,
                )?,
            });
        }
        return Ok(ChartSpec {
            title: title.to_string(),
            x_label: headers[1].clone(),
            y_label: String::new(),
            width: 560.0,
            height: 340.0,
            kind: ChartKind::Forest {
                rows,
                null_value: 1.0,
            },
        });
    }
    if kind_lc == "volcano" {
        if headers.len() < 3 {
            return Err(HeyHoError::InvalidFormat(
                "volcano CSV requires 3 columns: label,log2_fc,neg_log10_p".into(),
            ));
        }
        let mut points = Vec::with_capacity(table.rows.len());
        for (row_idx, row) in table.rows.iter().enumerate() {
            points.push(VolcanoPoint {
                label: row.first().cloned().unwrap_or_default(),
                log2_fc: parse_finite_cell(
                    row.get(1).map(String::as_str).unwrap_or(""),
                    &headers[1],
                    row_idx,
                )?,
                neg_log10_p: parse_finite_cell(
                    row.get(2).map(String::as_str).unwrap_or(""),
                    &headers[2],
                    row_idx,
                )?,
            });
        }
        return Ok(ChartSpec {
            title: title.to_string(),
            x_label: headers[1].clone(),
            y_label: headers[2].clone(),
            width: 560.0,
            height: 340.0,
            kind: ChartKind::Volcano {
                points,
                fc_threshold: 1.0,
                p_threshold: 1.3,
            },
        });
    }
    if kind_lc == "heatmap" {
        let mut row_labels = Vec::with_capacity(table.rows.len());
        let mut values = Vec::with_capacity(table.rows.len());
        let col_labels = headers[1..].to_vec();
        for (row_idx, row) in table.rows.iter().enumerate() {
            row_labels.push(row.first().cloned().unwrap_or_default());
            let mut vals = Vec::with_capacity(col_labels.len());
            for (c, header) in headers.iter().enumerate().skip(1) {
                vals.push(parse_finite_cell(
                    row.get(c).map(String::as_str).unwrap_or(""),
                    header,
                    row_idx,
                )?);
            }
            values.push(vals);
        }
        return Ok(ChartSpec {
            title: title.to_string(),
            x_label: String::new(),
            y_label: String::new(),
            width: 560.0,
            height: 340.0,
            kind: ChartKind::Heatmap {
                row_labels,
                col_labels,
                values,
            },
        });
    }
    if kind_lc == "gantt" {
        if headers.len() < 3 {
            return Err(HeyHoError::InvalidFormat(
                "gantt CSV requires 3 columns: label,start,end".into(),
            ));
        }
        let mut tasks = Vec::with_capacity(table.rows.len());
        for (row_idx, row) in table.rows.iter().enumerate() {
            tasks.push(GanttTask {
                label: row.first().cloned().unwrap_or_default(),
                start: parse_finite_cell(
                    row.get(1).map(String::as_str).unwrap_or(""),
                    &headers[1],
                    row_idx,
                )?,
                end: parse_finite_cell(
                    row.get(2).map(String::as_str).unwrap_or(""),
                    &headers[2],
                    row_idx,
                )?,
            });
        }
        return Ok(ChartSpec {
            title: title.to_string(),
            x_label: "Timeline".to_string(),
            y_label: String::new(),
            width: 560.0,
            height: 340.0,
            kind: ChartKind::Gantt { tasks },
        });
    }
    if matches!(kind_lc.as_str(), "roc" | "rocpr" | "pr") {
        let is_pr = kind_lc == "pr";
        // Determine whether col 0 is numeric X (FPR/Recall) or a non-numeric label with X in col 1.
        let col0_numeric = table.rows.iter().all(|r| {
            r.first()
                .and_then(|s| s.trim().parse::<f64>().ok())
                .is_some_and(f64::is_finite)
        });
        let (x_col, y_start) = if col0_numeric {
            (0usize, 1usize)
        } else if headers.len() >= 3 {
            (1usize, 2usize)
        } else {
            return Err(HeyHoError::InvalidFormat(
                "ROC/PR chart requires numeric X and Y columns in [0, 1]".into(),
            ));
        };
        if table.rows.len() < 2 {
            return Err(HeyHoError::InvalidFormat(
                "ROC/PR chart requires at least 2 data points".into(),
            ));
        }

        let mut roc_series = Vec::new();
        for y_col in y_start..headers.len() {
            let mut pairs = Vec::with_capacity(table.rows.len());
            for (row_idx, row) in table.rows.iter().enumerate() {
                let x_val = parse_finite_cell(
                    row.get(x_col).map(String::as_str).unwrap_or(""),
                    &headers[x_col],
                    row_idx,
                )?;
                let y_val = parse_finite_cell(
                    row.get(y_col).map(String::as_str).unwrap_or(""),
                    &headers[y_col],
                    row_idx,
                )?;
                // Hard empirical integrity guard: ROC/PR coordinates must lie in `[0, 1]` and
                // originate strictly from finite caller data (never fabricated or extrapolated).
                if !(0.0..=1.0).contains(&x_val) || !(0.0..=1.0).contains(&y_val) {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "ROC/PR coordinates ({x_val}, {y_val}) at row {} must lie within [0, 1]",
                        row_idx + 1
                    )));
                }
                pairs.push((x_val, y_val));
            }
            pairs.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
            let (xs, ys): (Vec<f64>, Vec<f64>) = pairs.into_iter().unzip();
            roc_series.push(Series {
                name: headers[y_col].clone(),
                x: xs,
                y: ys,
                labels: Vec::new(),
            });
        }

        return Ok(ChartSpec {
            title: title.to_string(),
            x_label: headers[x_col].clone(),
            y_label: headers[y_start].clone(),
            width: 560.0,
            height: 340.0,
            kind: ChartKind::RocPr {
                series: roc_series,
                is_pr,
            },
        });
    }

    let mut categories = Vec::with_capacity(table.rows.len());
    let mut col_vals: Vec<Vec<f64>> = vec![Vec::with_capacity(table.rows.len()); headers.len() - 1];

    for (row_idx, row) in table.rows.iter().enumerate() {
        categories.push(row.first().cloned().unwrap_or_default());
        for c in 1..headers.len() {
            let cell = row.get(c).map(String::as_str).unwrap_or("");
            let v = parse_finite_cell(cell, &headers[c], row_idx)?;
            col_vals[c - 1].push(v);
        }
    }

    let col0_nums: Option<Vec<f64>> = table
        .rows
        .iter()
        .map(|r| {
            r.first()
                .and_then(|s| s.trim().parse::<f64>().ok())
                .filter(|v| v.is_finite())
        })
        .collect();

    if kind_lc == "scatter" && col0_nums.is_none() {
        return Err(HeyHoError::InvalidFormat(
            "scatter chart requires numeric values in the X column".into(),
        ));
    }

    let series: Vec<Series> = headers[1..]
        .iter()
        .enumerate()
        .map(|(i, h)| {
            let ys = col_vals[i].clone();
            let xs: Vec<f64> = if matches!(kind_lc.as_str(), "line" | "scatter") {
                col0_nums
                    .clone()
                    .unwrap_or_else(|| (0..ys.len()).map(|k| k as f64).collect())
            } else {
                (0..ys.len()).map(|k| k as f64).collect()
            };
            Series {
                name: h.clone(),
                x: xs,
                y: ys,
                labels: categories.clone(),
            }
        })
        .collect();

    let chart_kind = match kind_lc.as_str() {
        "line" => ChartKind::Line { series },
        "scatter" => ChartKind::Scatter { series },
        "stacked_bar" | "stackedbar" => ChartKind::StackedBar { categories, series },
        _ => ChartKind::Bar { categories, series },
    };

    Ok(ChartSpec {
        title: title.to_string(),
        x_label: headers[0].clone(),
        y_label: "Value".to_string(),
        width: 560.0,
        height: 340.0,
        kind: chart_kind,
    })
}

pub(crate) fn render_chart_inner_pub(spec: &ChartSpec, ox: f64, oy: f64) -> Result<String> {
    validate_chart_spec_finite(spec)?;
    render_chart_inner(spec, ox, oy)
}

fn render_chart_inner(spec: &ChartSpec, ox: f64, oy: f64) -> Result<String> {
    let max_left_label_chars: usize = match &spec.kind {
        ChartKind::Forest { rows, .. } => rows
            .iter()
            .map(|r| r.label.chars().count())
            .max()
            .unwrap_or(0),
        ChartKind::Heatmap { row_labels, .. } => row_labels
            .iter()
            .map(|r| r.chars().count())
            .max()
            .unwrap_or(0),
        ChartKind::Gantt { tasks } => tasks
            .iter()
            .map(|t| t.label.chars().count())
            .max()
            .unwrap_or(0),
        _ => 0,
    };
    let has_multi_legend = match &spec.kind {
        ChartKind::Bar { series, .. }
        | ChartKind::StackedBar { series, .. }
        | ChartKind::Line { series }
        | ChartKind::Scatter { series } => series.len() > 1,
        _ => false,
    };
    let cat_labels_opt: Option<&[String]> = match &spec.kind {
        ChartKind::Bar { categories, .. } | ChartKind::StackedBar { categories, .. } => {
            Some(categories.as_slice())
        }
        ChartKind::Heatmap { col_labels, .. } => Some(col_labels.as_slice()),
        _ => None,
    };
    let ml = if max_left_label_chars > 0 {
        (max_left_label_chars as f64 * 6.4 + 18.0).clamp(76.0, 178.0)
    } else {
        72.0
    };
    let mr = 24.0f64;
    let mt = if has_multi_legend { 62.0 } else { 42.0 };
    let est_pw = (spec.width - ml - mr).max(120.0);
    let rotate_cats = cat_labels_opt.is_some_and(|cats| {
        let total_chars: usize = cats.iter().map(|c| c.chars().count() + 2).sum();
        let max_cat = cats.iter().map(|c| c.chars().count()).max().unwrap_or(0);
        (total_chars as f64 * 6.0) > est_pw
            || (max_cat as f64 * 6.2) > (est_pw / cats.len().max(1) as f64)
    });
    let mb = if rotate_cats { 82.0 } else { 54.0 };
    let pw = est_pw;
    let ph = (spec.height - mt - mb).max(96.0);
    let x0 = ox + ml;
    let y0 = oy + mt;

    let mut out = String::new();
    let title_size = if (spec.title.chars().count() as f64 * 7.6) > (spec.width - 24.0) {
        11.5
    } else {
        13.0
    };
    out.push_str(&format!(
        r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="{title_size:.1}" font-weight="700" fill="#1c2430">{}</text>"##,
        ox + spec.width / 2.0,
        oy + 22.0,
        xml_escape(&spec.title)
    ));
    out.push('\n');

    match &spec.kind {
        ChartKind::Bar { categories, series } => {
            let raw_min = series
                .iter()
                .flat_map(|s| s.y.iter().copied())
                .filter(|v| v.is_finite())
                .fold(0.0_f64, f64::min);
            let raw_max = series
                .iter()
                .flat_map(|s| s.y.iter().copied())
                .filter(|v| v.is_finite())
                .fold(0.0_f64, f64::max);
            let raw_lo = if raw_min < 0.0 { raw_min } else { 0.0 };
            let raw_hi = if raw_max > 0.0 {
                raw_max
            } else if raw_min < 0.0 {
                0.0
            } else {
                1.0
            };
            let (min_y, max_y, y_step) = nice_bounds(raw_lo, raw_hi, 5);
            let span_y = (max_y - min_y).max(1e-6);
            draw_axes_nice(
                &mut out,
                x0,
                y0,
                pw,
                ph,
                &spec.x_label,
                &spec.y_label,
                min_y,
                max_y,
                y_step,
                rotate_cats,
            );
            let zero_y = y0 + ph - ((0.0 - min_y) / span_y) * ph;
            if min_y < 0.0 {
                out.push_str(&format!(
                    r##"  <line x1="{x0:.1}" y1="{zero_y:.1}" x2="{:.1}" y2="{zero_y:.1}" stroke="#475569" stroke-width="1.2"/>"##,
                    x0 + pw
                ));
                out.push('\n');
            }
            let n_cat = categories.len().max(1);
            let n_ser = series.len().max(1);
            let group_w = pw / n_cat as f64;
            let bar_w = (group_w * 0.72) / n_ser as f64;
            for (ci, cat) in categories.iter().enumerate() {
                let gx = x0 + ci as f64 * group_w + group_w * 0.14;
                for (si, ser) in series.iter().enumerate() {
                    let val = ser.y.get(ci).copied().unwrap_or(0.0);
                    if !val.is_finite() {
                        continue;
                    }
                    let val_y = y0 + ph - ((val - min_y) / span_y) * ph;
                    let by = val_y.min(zero_y);
                    let bh = (val_y - zero_y).abs();
                    let bx = gx + si as f64 * bar_w;
                    let col = OKABE_ITO_PALETTE[si % OKABE_ITO_PALETTE.len()];
                    out.push_str(&format!(
                        r#"  <rect x="{bx:.1}" y="{by:.1}" width="{:.1}" height="{bh:.1}" fill="{col}" rx="2"/>"#,
                        (bar_w - 1.5).max(2.0)
                    ));
                    out.push('\n');
                }
                let cx = x0 + (ci as f64 + 0.5) * group_w;
                if rotate_cats {
                    let ly = y0 + ph + 12.0;
                    out.push_str(&format!(
                        r##"  <text x="{cx:.1}" y="{ly:.1}" text-anchor="end" font-size="9.0" fill="#334155" transform="rotate(-28 {cx:.1} {ly:.1})">{}</text>"##,
                        xml_escape(cat)
                    ));
                } else {
                    out.push_str(&format!(
                        r##"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                        y0 + ph + 15.0,
                        xml_escape(cat)
                    ));
                }
                out.push('\n');
            }
            if series.len() > 1 {
                draw_horizontal_legend(&mut out, x0, pw, oy + 36.0, series);
            }
        }
        ChartKind::StackedBar { categories, series } => {
            let n_cat = categories.len().max(1);
            let mut pos_totals = vec![0.0_f64; n_cat];
            let mut neg_totals = vec![0.0_f64; n_cat];
            for ser in series {
                for ci in 0..n_cat {
                    let val = ser.y.get(ci).copied().unwrap_or(0.0);
                    if !val.is_finite() {
                        continue;
                    }
                    if val >= 0.0 {
                        pos_totals[ci] += val;
                    } else {
                        neg_totals[ci] += val;
                    }
                }
            }
            let raw_min = neg_totals.iter().copied().fold(0.0_f64, f64::min);
            let raw_max = pos_totals.iter().copied().fold(0.0_f64, f64::max);
            let raw_lo = if raw_min < 0.0 { raw_min } else { 0.0 };
            let raw_hi = if raw_max > 0.0 {
                raw_max
            } else if raw_min < 0.0 {
                0.0
            } else {
                1.0
            };
            let (min_y, max_y, y_step) = nice_bounds(raw_lo, raw_hi, 5);
            let span_y = (max_y - min_y).max(1e-6);
            draw_axes_nice(
                &mut out,
                x0,
                y0,
                pw,
                ph,
                &spec.x_label,
                &spec.y_label,
                min_y,
                max_y,
                y_step,
                rotate_cats,
            );
            let zero_y = y0 + ph - ((0.0 - min_y) / span_y) * ph;
            if min_y < 0.0 {
                out.push_str(&format!(
                    r##"  <line x1="{x0:.1}" y1="{zero_y:.1}" x2="{:.1}" y2="{zero_y:.1}" stroke="#475569" stroke-width="1.2"/>"##,
                    x0 + pw
                ));
                out.push('\n');
            }
            let group_w = pw / n_cat as f64;
            let bar_w = (group_w * 0.54).clamp(8.0, 96.0);
            for (ci, cat) in categories.iter().enumerate() {
                let bx = x0 + (ci as f64 + 0.5) * group_w - bar_w / 2.0;
                let mut pos_acc = 0.0_f64;
                let mut neg_acc = 0.0_f64;
                for (si, ser) in series.iter().enumerate() {
                    let val = ser.y.get(ci).copied().unwrap_or(0.0);
                    if !val.is_finite() || val.abs() < 1e-12 {
                        continue;
                    }
                    let (v0, v1) = if val >= 0.0 {
                        let start = pos_acc;
                        pos_acc += val;
                        (start, pos_acc)
                    } else {
                        let start = neg_acc;
                        neg_acc += val;
                        (neg_acc, start)
                    };
                    let y_top = y0 + ph - ((v1 - min_y) / span_y) * ph;
                    let y_bot = y0 + ph - ((v0 - min_y) / span_y) * ph;
                    let bh = (y_bot - y_top).abs();
                    let col = OKABE_ITO_PALETTE[si % OKABE_ITO_PALETTE.len()];
                    out.push_str(&format!(
                        r##"  <rect x="{bx:.1}" y="{y_top:.1}" width="{bar_w:.1}" height="{bh:.1}" fill="{col}" stroke="#ffffff" stroke-width="0.6"/>"##
                    ));
                    out.push('\n');
                }
                let cx = x0 + (ci as f64 + 0.5) * group_w;
                if rotate_cats {
                    let ly = y0 + ph + 12.0;
                    out.push_str(&format!(
                        r##"  <text x="{cx:.1}" y="{ly:.1}" text-anchor="end" font-size="9.0" fill="#334155" transform="rotate(-28 {cx:.1} {ly:.1})">{}</text>"##,
                        xml_escape(cat)
                    ));
                } else {
                    out.push_str(&format!(
                        r##"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#334155">{}</text>"##,
                        y0 + ph + 15.0,
                        xml_escape(cat)
                    ));
                }
                out.push('\n');
            }
            if series.len() > 1 {
                draw_horizontal_legend(&mut out, x0, pw, oy + 36.0, series);
            }
        }
        ChartKind::Line { series } | ChartKind::Scatter { series } => {
            let is_line = matches!(spec.kind, ChartKind::Line { .. });
            let (raw_xmin, raw_xmax, raw_ymin, raw_ymax) = series_bounds(series);
            let (xmin, xmax, x_step) = nice_bounds(raw_xmin, raw_xmax, 5);
            let (ymin, ymax, y_step) = nice_bounds(raw_ymin, raw_ymax, 5);
            draw_axes_nice(
                &mut out,
                x0,
                y0,
                pw,
                ph,
                "",
                &spec.y_label,
                ymin,
                ymax,
                y_step,
                false,
            );
            draw_x_axis_nice(&mut out, x0, y0 + ph, pw, &spec.x_label, xmin, xmax, x_step);
            for (si, ser) in series.iter().enumerate() {
                let col = OKABE_ITO_PALETTE[si % OKABE_ITO_PALETTE.len()];
                let mut pts = Vec::new();
                for (&xv, &yv) in ser.x.iter().zip(ser.y.iter()) {
                    if !xv.is_finite() || !yv.is_finite() {
                        continue;
                    }
                    let px = x0 + ((xv - xmin) / (xmax - xmin).max(1e-9)) * pw;
                    let py = y0 + ph - ((yv - ymin) / (ymax - ymin).max(1e-9)) * ph;
                    pts.push((px, py));
                }
                if is_line && pts.len() >= 2 {
                    let poly: Vec<String> =
                        pts.iter().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
                    out.push_str(&format!(
                        r#"  <polyline fill="none" stroke="{col}" stroke-width="2.2" points="{}"/>"#,
                        poly.join(" ")
                    ));
                    out.push('\n');
                }
                for (px, py) in pts {
                    out.push_str(&format!(
                        r##"  <circle cx="{px:.1}" cy="{py:.1}" r="3.8" fill="{col}" stroke="#ffffff" stroke-width="1"/>"##
                    ));
                    out.push('\n');
                }
            }
            if series.len() > 1 {
                draw_horizontal_legend(&mut out, x0, pw, oy + 36.0, series);
            }
        }
        ChartKind::Box { boxes } => {
            let ymin = boxes.iter().map(|b| b.min).fold(f64::INFINITY, f64::min);
            let ymax = boxes
                .iter()
                .map(|b| b.max)
                .fold(f64::NEG_INFINITY, f64::max);
            let (ymin, ymax) = safe_range(ymin, ymax);
            draw_axes(
                &mut out,
                x0,
                y0,
                pw,
                ph,
                &spec.x_label,
                &spec.y_label,
                ymin,
                ymax,
            );
            let step = pw / boxes.len().max(1) as f64;
            let map_y = |v: f64| y0 + ph - ((v - ymin) / (ymax - ymin)) * ph;
            for (i, b) in boxes.iter().enumerate() {
                let cx = x0 + (i as f64 + 0.5) * step;
                let bw = (step * 0.42).min(42.0);
                let col = OKABE_ITO_PALETTE[i % OKABE_ITO_PALETTE.len()];
                out.push_str(&format!(
                    r##"  <line x1="{cx:.1}" y1="{:.1}" x2="{cx:.1}" y2="{:.1}" stroke="#1c2430" stroke-width="1.4"/>"##,
                    map_y(b.max),
                    map_y(b.min)
                ));
                out.push('\n');
                let y_q3 = map_y(b.q3);
                let y_q1 = map_y(b.q1);
                out.push_str(&format!(
                    r##"  <rect x="{:.1}" y="{y_q3:.1}" width="{bw:.1}" height="{:.1}" fill="{col}" fill-opacity="0.7" stroke="#1c2430" stroke-width="1.4"/>"##,
                    cx - bw / 2.0,
                    (y_q1 - y_q3).abs().max(2.0)
                ));
                out.push('\n');
                out.push_str(&format!(
                    r##"  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#000000" stroke-width="2.2"/>"##,
                    cx - bw / 2.0,
                    map_y(b.median),
                    cx + bw / 2.0,
                    map_y(b.median)
                ));
                out.push('\n');
                out.push_str(&format!(
                    r##"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" fill="#334155">{}</text>"##,
                    y0 + ph + 16.0,
                    xml_escape(&b.label)
                ));
                out.push('\n');
            }
        }
        ChartKind::Forest { rows, null_value } => {
            let null_v = if null_value.is_finite() {
                *null_value
            } else {
                1.0
            };
            let xmin = rows
                .iter()
                .map(|r| r.ci_low)
                .filter(|v| v.is_finite())
                .fold(null_v, f64::min);
            let xmax = rows
                .iter()
                .map(|r| r.ci_high)
                .filter(|v| v.is_finite())
                .fold(null_v, f64::max);
            let (xmin, xmax) = safe_range(xmin, xmax);
            let map_x = |v: f64| x0 + ((v - xmin) / (xmax - xmin)) * pw;
            draw_x_axis(&mut out, x0, y0 + ph, pw, &spec.x_label, xmin, xmax);
            let null_x = map_x(null_v);
            out.push_str(&format!(
                r##"  <line x1="{null_x:.1}" y1="{y0:.1}" x2="{null_x:.1}" y2="{:.1}" stroke="#64748b" stroke-dasharray="4,4" stroke-width="1.5"/>"##,
                y0 + ph
            ));
            out.push('\n');
            let row_h = ph / rows.len().max(1) as f64;
            for (i, r) in rows.iter().enumerate() {
                if !r.ci_low.is_finite() || !r.ci_high.is_finite() || !r.estimate.is_finite() {
                    continue;
                }
                let cy = y0 + (i as f64 + 0.5) * row_h;
                let col = OKABE_ITO_PALETTE[0];
                out.push_str(&format!(
                    r#"  <line x1="{:.1}" y1="{cy:.1}" x2="{:.1}" y2="{cy:.1}" stroke="{col}" stroke-width="2"/>"#,
                    map_x(r.ci_low),
                    map_x(r.ci_high)
                ));
                out.push('\n');
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{:.1}" width="8" height="8" fill="{col}"/>"#,
                    map_x(r.estimate) - 4.0,
                    cy - 4.0
                ));
                out.push('\n');
                out.push_str(&format!(
                    r##"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="10.5" fill="#1c2430">{}</text>"##,
                    x0 - 8.0,
                    cy + 4.0,
                    xml_escape(&r.label)
                ));
                out.push('\n');
            }
        }
        ChartKind::Volcano {
            points,
            fc_threshold,
            p_threshold,
        } => {
            let p_thr = if p_threshold.is_finite() {
                *p_threshold
            } else {
                1.3
            };
            let fc_thr = if fc_threshold.is_finite() {
                *fc_threshold
            } else {
                1.0
            };
            let xmin = points
                .iter()
                .map(|p| p.log2_fc)
                .filter(|v| v.is_finite())
                .fold(-2.0, f64::min);
            let xmax = points
                .iter()
                .map(|p| p.log2_fc)
                .filter(|v| v.is_finite())
                .fold(2.0, f64::max);
            let ymax = points
                .iter()
                .map(|p| p.neg_log10_p)
                .filter(|v| v.is_finite())
                .fold(p_thr + 1.0, f64::max);
            let (xmin, xmax) = safe_range(xmin, xmax);
            draw_axes(
                &mut out,
                x0,
                y0,
                pw,
                ph,
                &spec.x_label,
                &spec.y_label,
                0.0,
                ymax,
            );
            let map_x = |v: f64| x0 + ((v - xmin) / (xmax - xmin)) * pw;
            let map_y = |v: f64| y0 + ph - (v / ymax.max(1e-6)) * ph;
            let py_thr = map_y(p_thr);
            out.push_str(&format!(
                r##"  <line x1="{x0:.1}" y1="{py_thr:.1}" x2="{:.1}" y2="{py_thr:.1}" stroke="#94a3b8" stroke-dasharray="4,3"/>"##,
                x0 + pw
            ));
            out.push('\n');
            for pt in points {
                if !pt.log2_fc.is_finite() || !pt.neg_log10_p.is_finite() {
                    continue;
                }
                let col = if pt.neg_log10_p >= p_thr && pt.log2_fc >= fc_thr {
                    OKABE_ITO_PALETTE[3]
                } else if pt.neg_log10_p >= p_thr && pt.log2_fc <= -fc_thr {
                    OKABE_ITO_PALETTE[0]
                } else {
                    "#94a3b8"
                };
                out.push_str(&format!(
                    r#"  <circle cx="{:.1}" cy="{:.1}" r="3.4" fill="{col}"/>"#,
                    map_x(pt.log2_fc),
                    map_y(pt.neg_log10_p)
                ));
                out.push('\n');
            }
        }
        ChartKind::RocPr { series, is_pr } => {
            draw_axes(
                &mut out,
                x0,
                y0,
                pw,
                ph,
                if *is_pr {
                    "Recall"
                } else {
                    "False Positive Rate"
                },
                if *is_pr {
                    "Precision"
                } else {
                    "True Positive Rate"
                },
                0.0,
                1.0,
            );
            if !is_pr {
                out.push_str(&format!(
                    r##"  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{y0:.1}" stroke="#94a3b8" stroke-dasharray="5,4"/>"##,
                    y0 + ph,
                    x0 + pw
                ));
                out.push('\n');
            }
            for (si, ser) in series.iter().enumerate() {
                let col = OKABE_ITO_PALETTE[si % OKABE_ITO_PALETTE.len()];
                let mut sorted_pts: Vec<(f64, f64)> = ser
                    .x
                    .iter()
                    .copied()
                    .zip(ser.y.iter().copied())
                    .filter(|(x, y)| x.is_finite() && y.is_finite())
                    .map(|(x, y)| (x.clamp(0.0, 1.0), y.clamp(0.0, 1.0)))
                    .collect();
                // Sort curve points monotonically by X (tie-breaking on Y) before exact
                // trapezoidal AUC integration so unordered CSV rows never produce negative area.
                sorted_pts.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1)));
                let mut auc = 0.0f64;
                let mut pts = Vec::with_capacity(sorted_pts.len());
                for k in 0..sorted_pts.len() {
                    let (xv, yv) = sorted_pts[k];
                    let px = x0 + xv * pw;
                    let py = y0 + ph - yv * ph;
                    pts.push(format!("{px:.1},{py:.1}"));
                    if k > 0 {
                        let (px0, py0) = sorted_pts[k - 1];
                        auc += (xv - px0) * (yv + py0) * 0.5;
                    }
                }
                out.push_str(&format!(
                    r#"  <polyline fill="none" stroke="{col}" stroke-width="2.4" points="{}"/>"#,
                    pts.join(" ")
                ));
                out.push('\n');
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="11" font-weight="600" fill="{col}">{} (AUC={auc:.3})</text>"#,
                    x0 + pw - 8.0,
                    y0 + ph - 12.0 - si as f64 * 16.0,
                    xml_escape(&ser.name)
                ));
                out.push('\n');
            }
        }
        ChartKind::Heatmap {
            row_labels,
            col_labels,
            values,
        } => {
            let nrows = values.len().max(1);
            let ncols = values.first().map(Vec::len).unwrap_or(1).max(1);
            let vmin = values
                .iter()
                .flat_map(|r| r.iter().copied())
                .fold(f64::INFINITY, f64::min);
            let vmax = values
                .iter()
                .flat_map(|r| r.iter().copied())
                .fold(f64::NEG_INFINITY, f64::max);
            let (vmin, vmax) = safe_range(vmin, vmax);
            let cw = pw / ncols as f64;
            let ch = ph / nrows as f64;
            for (r, row) in values.iter().enumerate() {
                for (c, &v) in row.iter().enumerate() {
                    let t = ((v - vmin) / (vmax - vmin)).clamp(0.0, 1.0);
                    let fill = viridis_hex(t);
                    let cx = x0 + c as f64 * cw;
                    let cy = y0 + r as f64 * ch;
                    out.push_str(&format!(
                        r##"  <rect x="{cx:.1}" y="{cy:.1}" width="{cw:.1}" height="{ch:.1}" fill="{fill}" stroke="#ffffff" stroke-width="0.8"/>"##
                    ));
                    out.push('\n');
                    let txt_col = if t > 0.55 { "#111827" } else { "#ffffff" };
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10" fill="{txt_col}">{v:.2}</text>"#,
                        cx + cw / 2.0,
                        cy + ch / 2.0 + 3.5
                    ));
                    out.push('\n');
                }
                if let Some(rl) = row_labels.get(r) {
                    out.push_str(&format!(
                        r##"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="10" fill="#1c2430">{}</text>"##,
                        x0 - 6.0,
                        y0 + (r as f64 + 0.5) * ch + 3.5,
                        xml_escape(rl)
                    ));
                    out.push('\n');
                }
            }
            for (c, cl) in col_labels.iter().enumerate() {
                out.push_str(&format!(
                    r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10" fill="#1c2430">{}</text>"##,
                    x0 + (c as f64 + 0.5) * cw,
                    y0 + ph + 15.0,
                    xml_escape(cl)
                ));
                out.push('\n');
            }
        }
        ChartKind::Gantt { tasks } => {
            let tmin = tasks
                .iter()
                .map(|t| t.start)
                .filter(|v| v.is_finite())
                .fold(f64::INFINITY, f64::min);
            let tmax = tasks
                .iter()
                .map(|t| t.end)
                .filter(|v| v.is_finite())
                .fold(f64::NEG_INFINITY, f64::max);
            let (tmin, tmax) = safe_range(tmin, tmax);
            draw_x_axis(&mut out, x0, y0 + ph, pw, &spec.x_label, tmin, tmax);
            let row_h = ph / tasks.len().max(1) as f64;
            for (i, task) in tasks.iter().enumerate() {
                if !task.start.is_finite() || !task.end.is_finite() {
                    continue;
                }
                let bx = x0 + ((task.start - tmin) / (tmax - tmin)) * pw;
                let bw = (((task.end - task.start).max(0.1)) / (tmax - tmin)) * pw;
                let by = y0 + i as f64 * row_h + row_h * 0.2;
                let bh = (row_h * 0.6).min(24.0);
                let col = OKABE_ITO_PALETTE[i % OKABE_ITO_PALETTE.len()];
                out.push_str(&format!(
                    r#"  <rect x="{bx:.1}" y="{by:.1}" width="{bw:.1}" height="{bh:.1}" rx="3" fill="{col}"/>"#
                ));
                out.push('\n');
                out.push_str(&format!(
                    r##"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="10.5" fill="#1c2430">{}</text>"##,
                    x0 - 8.0,
                    by + bh * 0.72,
                    xml_escape(&task.label)
                ));
                out.push('\n');
            }
        }
    }

    Ok(out)
}

fn nice_bounds(raw_lo: f64, raw_hi: f64, target_ticks: usize) -> (f64, f64, f64) {
    let (lo, hi) = safe_range(raw_lo, raw_hi);
    let range = (hi - lo).max(1e-9);
    let rough_step = range / (target_ticks.saturating_sub(1).max(2) as f64);
    let mag = 10.0_f64.powf(rough_step.log10().floor());
    let norm = rough_step / mag;
    let nice_norm = if norm <= 1.0 {
        1.0
    } else if norm <= 2.0 {
        2.0
    } else if norm <= 2.5 {
        2.5
    } else if norm <= 5.0 {
        5.0
    } else {
        10.0
    };
    let step = nice_norm * mag;
    let nice_lo = (lo / step).floor() * step;
    let nice_hi = (hi / step).ceil() * step;
    let nice_lo = if nice_lo.abs() < 1e-12 { 0.0 } else { nice_lo };
    let nice_hi = if (nice_hi - nice_lo).abs() < 1e-12 {
        nice_lo + step
    } else {
        nice_hi
    };
    (nice_lo, nice_hi, step)
}

fn format_nice_tick(val: f64, step: f64) -> String {
    let v = if val.abs() < 1e-10 { 0.0 } else { val };
    if step >= 1.0 && (v - v.round()).abs() < 1e-6 {
        format!("{:.0}", v.round())
    } else if step >= 0.1 && ((step * 10.0) - (step * 10.0).round()).abs() < 1e-4 {
        format!("{v:.1}")
    } else if step >= 0.01 {
        format!("{v:.2}")
    } else {
        format!("{v:.3}")
    }
}

fn draw_horizontal_legend(out: &mut String, x0: f64, pw: f64, top_y: f64, series: &[Series]) {
    let n = series.len().max(1);
    let mut item_widths: Vec<f64> = series
        .iter()
        .map(|s| 14.0 + (s.name.chars().count().min(28) as f64) * 5.2 + 10.0)
        .collect();
    let total_w: f64 = item_widths.iter().sum();
    let scale = if total_w > pw && total_w > 0.0 {
        pw / total_w
    } else {
        1.0
    };
    for w in &mut item_widths {
        *w *= scale;
    }
    let eff_total: f64 = item_widths.iter().sum();
    let mut cx = x0 + ((pw - eff_total) * 0.5).max(0.0);
    let fsize = if scale < 0.85 { 8.0 } else { 8.8 };
    for (si, ser) in series.iter().enumerate() {
        let col = OKABE_ITO_PALETTE[si % OKABE_ITO_PALETTE.len()];
        out.push_str(&format!(
            r#"  <rect x="{cx:.1}" y="{top_y:.1}" width="8" height="8" rx="1.5" fill="{col}"/>"#
        ));
        out.push('\n');
        let label = if ser.name.chars().count() > 28 && n > 2 {
            let mut s: String = ser.name.chars().take(26).collect();
            s.push('…');
            s
        } else {
            ser.name.clone()
        };
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{:.1}" text-anchor="start" font-size="{fsize:.1}" fill="#334155">{}</text>"##,
            cx + 11.0,
            top_y + 7.2,
            xml_escape(&label)
        ));
        out.push('\n');
        cx += item_widths[si];
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_x_axis_nice(
    out: &mut String,
    x0: f64,
    y_axis: f64,
    pw: f64,
    x_label: &str,
    xmin: f64,
    xmax: f64,
    step: f64,
) {
    out.push_str(&format!(
        r##"  <line x1="{x0:.1}" y1="{y_axis:.1}" x2="{:.1}" y2="{y_axis:.1}" stroke="#1c2430" stroke-width="1.4"/>"##,
        x0 + pw
    ));
    out.push('\n');
    let span = (xmax - xmin).max(1e-9);
    let n_ticks = ((span / step).round() as usize).clamp(1, 8);
    for k in 0..=n_ticks {
        let val = xmin + (k as f64) * step;
        if val > xmax + step * 0.05 {
            break;
        }
        let frac = ((val - xmin) / span).clamp(0.0, 1.0);
        let x = x0 + frac * pw;
        out.push_str(&format!(
            r##"  <text x="{x:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="#475569">{}</text>"##,
            y_axis + 14.0,
            format_nice_tick(val, step)
        ));
        out.push('\n');
    }
    if !x_label.is_empty() {
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11.0" font-weight="600" fill="#1c2430">{}</text>"##,
            x0 + pw / 2.0,
            y_axis + 36.0,
            xml_escape(x_label)
        ));
        out.push('\n');
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_axes_nice(
    out: &mut String,
    x0: f64,
    y0: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    ymin: f64,
    ymax: f64,
    step: f64,
    rotated_x: bool,
) {
    let span = (ymax - ymin).max(1e-9);
    let n_ticks = ((span / step).round() as usize).clamp(1, 8);
    for k in 0..=n_ticks {
        let val = ymin + (k as f64) * step;
        if val > ymax + step * 0.05 {
            break;
        }
        let frac = ((val - ymin) / span).clamp(0.0, 1.0);
        let y = y0 + ph - frac * ph;
        if k > 0 {
            out.push_str(&format!(
                r##"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="#e2e8f0" stroke-width="0.8" stroke-dasharray="3,3"/>"##,
                x0 + pw
            ));
            out.push('\n');
        }
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="#475569">{}</text>"##,
            x0 - 6.0,
            y + 3.5,
            format_nice_tick(val, step)
        ));
        out.push('\n');
    }
    out.push_str(&format!(
        r##"  <line x1="{x0:.1}" y1="{y0:.1}" x2="{x0:.1}" y2="{:.1}" stroke="#1c2430" stroke-width="1.4"/>"##,
        y0 + ph
    ));
    out.push('\n');
    out.push_str(&format!(
        r##"  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#1c2430" stroke-width="1.4"/>"##,
        y0 + ph,
        x0 + pw,
        y0 + ph
    ));
    out.push('\n');
    if !x_label.is_empty() {
        let x_lbl_y = if rotated_x {
            y0 + ph + 68.0
        } else {
            y0 + ph + 38.0
        };
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{x_lbl_y:.1}" text-anchor="middle" font-size="11.0" font-weight="600" fill="#1c2430">{}</text>"##,
            x0 + pw / 2.0,
            xml_escape(x_label)
        ));
        out.push('\n');
    }
    if !y_label.is_empty() {
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11.0" font-weight="600" fill="#1c2430" transform="rotate(-90 {:.1} {:.1})">{}</text>"##,
            x0 - 48.0,
            y0 + ph / 2.0,
            x0 - 48.0,
            y0 + ph / 2.0,
            xml_escape(y_label)
        ));
        out.push('\n');
    }
}

fn draw_x_axis(
    out: &mut String,
    x0: f64,
    y_axis: f64,
    pw: f64,
    x_label: &str,
    xmin: f64,
    xmax: f64,
) {
    let (nlo, nhi, step) = nice_bounds(xmin, xmax, 5);
    draw_x_axis_nice(out, x0, y_axis, pw, x_label, nlo, nhi, step);
}

#[allow(clippy::too_many_arguments)]
fn draw_axes(
    out: &mut String,
    x0: f64,
    y0: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    ymin: f64,
    ymax: f64,
) {
    let (nlo, nhi, step) = nice_bounds(ymin, ymax, 5);
    draw_axes_nice(out, x0, y0, pw, ph, x_label, y_label, nlo, nhi, step, false);
}

fn series_bounds(series: &[Series]) -> (f64, f64, f64, f64) {
    let xmin = series
        .iter()
        .flat_map(|s| s.x.iter().copied())
        .filter(|v| v.is_finite())
        .fold(f64::INFINITY, f64::min);
    let xmax = series
        .iter()
        .flat_map(|s| s.x.iter().copied())
        .filter(|v| v.is_finite())
        .fold(f64::NEG_INFINITY, f64::max);
    let ymin = series
        .iter()
        .flat_map(|s| s.y.iter().copied())
        .filter(|v| v.is_finite())
        .fold(f64::INFINITY, f64::min);
    let ymax = series
        .iter()
        .flat_map(|s| s.y.iter().copied())
        .filter(|v| v.is_finite())
        .fold(f64::NEG_INFINITY, f64::max);
    let (xmin, xmax) = safe_range(xmin, xmax);
    let (ymin, ymax) = safe_range(ymin, ymax);
    (xmin, xmax, ymin, ymax)
}

fn safe_range(lo: f64, hi: f64) -> (f64, f64) {
    if !lo.is_finite() || !hi.is_finite() {
        return (0.0, 1.0);
    }
    if (hi - lo).abs() < 1e-9 {
        (lo - 1.0, hi + 1.0)
    } else {
        (lo, hi)
    }
}

fn viridis_hex(t: f64) -> &'static str {
    const STOPS: [&str; 6] = [
        "#440154", "#414487", "#2a788e", "#22a884", "#7ad151", "#fde725",
    ];
    let idx = ((t.clamp(0.0, 1.0)) * (STOPS.len() - 1) as f64).round() as usize;
    STOPS[idx.min(STOPS.len() - 1)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn renders_all_chart_types_and_multipanel_grid() {
        let bar = chart_from_csv("Tool,F1\nA,0.85\nB,0.96\n", "bar", "Bar").unwrap();
        let forest = ChartSpec {
            title: "Forest".into(),
            x_label: "OR".into(),
            y_label: "".into(),
            width: 440.0,
            height: 280.0,
            kind: ChartKind::Forest {
                rows: vec![ForestRow {
                    label: "Cohort 1".into(),
                    estimate: 1.8,
                    ci_low: 1.2,
                    ci_high: 2.5,
                }],
                null_value: 1.0,
            },
        };
        let volcano = ChartSpec {
            title: "Volcano".into(),
            x_label: "log2FC".into(),
            y_label: "-log10(p)".into(),
            width: 440.0,
            height: 280.0,
            kind: ChartKind::Volcano {
                points: vec![VolcanoPoint {
                    label: "G1".into(),
                    log2_fc: 2.3,
                    neg_log10_p: 4.2,
                }],
                fc_threshold: 1.0,
                p_threshold: 1.3,
            },
        };
        let heatmap = ChartSpec {
            title: "Heatmap".into(),
            x_label: "X".into(),
            y_label: "Y".into(),
            width: 440.0,
            height: 280.0,
            kind: ChartKind::Heatmap {
                row_labels: vec!["R1".into(), "R2".into()],
                col_labels: vec!["C1".into(), "C2".into()],
                values: vec![vec![0.2, 0.9], vec![0.6, 0.4]],
            },
        };
        let grid = render_multipanel(&[bar, forest, volcano, heatmap], 2).unwrap();
        validate_well_formed_xml(&grid).unwrap();
        assert!(grid.contains(">A<"));
        assert!(grid.contains(">B<"));
        assert!(grid.contains(">C<"));
        assert!(grid.contains(">D<"));
    }

    #[test]
    fn renders_line_scatter_box_rocpr_and_gantt_charts() {
        let line = chart_from_csv("Epoch,Loss\n1,0.9\n2,0.4\n3,0.2\n", "line", "Line").unwrap();
        let scatter = chart_from_csv("X,Y\n1,2\n2,3.5\n3,4.2\n", "scatter", "Scatter").unwrap();
        let roc = chart_from_csv("X,Y\n0,0\n1,1\n", "roc", "ROC").unwrap();
        let bx = ChartSpec {
            title: "Box".into(),
            x_label: "Group".into(),
            y_label: "Score".into(),
            width: 440.0,
            height: 280.0,
            kind: ChartKind::Box {
                boxes: vec![BoxSummary {
                    label: "A".into(),
                    min: 0.5,
                    q1: 0.7,
                    median: 0.85,
                    q3: 0.92,
                    max: 0.98,
                }],
            },
        };
        let gantt = ChartSpec {
            title: "Schedule".into(),
            x_label: "Month".into(),
            y_label: "Task".into(),
            width: 440.0,
            height: 280.0,
            kind: ChartKind::Gantt {
                tasks: vec![GanttTask {
                    label: "Phase 1".into(),
                    start: 1.0,
                    end: 4.0,
                }],
            },
        };
        for spec in [&line, &scatter, &roc, &bx, &gantt] {
            let svg = render_chart(spec).unwrap();
            validate_well_formed_xml(&svg).unwrap();
        }
    }

    #[test]
    fn roc_uses_actual_csv_data_and_never_fabricates_values() {
        let roc_diag = chart_from_csv("FPR,TPR\n0.0,0.0\n1.0,1.0\n", "roc", "Diag").unwrap();
        let svg_diag = render_chart(&roc_diag).unwrap();
        assert!(svg_diag.contains("AUC=0.500"), "got {svg_diag}");
        assert!(!svg_diag.contains("AUC=0.875"));

        let roc_perfect =
            chart_from_csv("FPR,TPR\n0.0,0.0\n0.0,1.0\n1.0,1.0\n", "roc", "Perfect").unwrap();
        let svg_perf = render_chart(&roc_perfect).unwrap();
        assert!(svg_perf.contains("AUC=1.000"), "got {svg_perf}");

        // Insufficient ROC points or non-numeric cells must fail cleanly, never fabricate
        assert!(chart_from_csv("FPR,TPR\n0.0,0.0\n", "roc", "TooFew").is_err());
        assert!(chart_from_csv("Tool,F1\nA,NA\nB,0.9\n", "bar", "BadBar").is_err());
        assert!(chart_from_csv("FPR,TPR\n0.0,1.5\n1.0,1.0\n", "roc", "OutOfBounds").is_err());
    }

    #[test]
    fn parses_json_specs_across_all_chart_kinds_and_multipanel() {
        let specs = [
            r#"{"kind":"bar","title":"Bar","categories":["A","B"],"values":[0.8,0.95]}"#,
            r#"{"kind":"grouped_bar","title":"Grouped","categories":["DEL","DUP"],"series":[{"name":"S1","y":[0.9,0.85]},{"name":"S2","y":[0.95,0.91]}]}"#,
            r#"{"kind":"stacked_bar","title":"Stacked","categories":["C1","C2"],"series":[{"name":"TP","y":[40,55]},{"name":"FP","y":[5,3]}]}"#,
            r#"{"kind":"line","title":"Line","series":[{"name":"F1","x":[1,2,3],"y":[0.7,0.85,0.94]}]}"#,
            r#"{"kind":"scatter","title":"Scatter","series":[{"name":"Pts","x":[1.0,2.5,4.0],"y":[2.0,3.1,4.8]}]}"#,
            r#"{"kind":"box","title":"Box","boxes":[{"label":"Cohort","min":0.5,"q1":0.7,"median":0.85,"q3":0.92,"max":0.98}]}"#,
            r#"{"kind":"forest","title":"Forest","null_value":1.0,"rows":[{"label":"Study1","estimate":1.6,"ci_low":1.1,"ci_high":2.3}]}"#,
            r#"{"kind":"volcano","title":"Volcano","points":[{"label":"G1","log2_fc":2.1,"neg_log10_p":4.5}]}"#,
            r#"{"kind":"roc","title":"ROC","series":[{"name":"Model","x":[0.0,0.1,1.0],"y":[0.0,0.9,1.0]}]}"#,
            r#"{"kind":"pr","title":"PR","series":[{"name":"Model","x":[0.0,0.8,1.0],"y":[1.0,0.92,0.75]}]}"#,
            r#"{"kind":"heatmap","title":"Heat","row_labels":["R1","R2"],"col_labels":["C1","C2"],"values":[[0.1,0.9],[0.5,0.7]]}"#,
            r#"{"kind":"gantt","title":"Gantt","tasks":[{"label":"T1","start":0,"end":4}]}"#,
            r#"{"kind":"multipanel","title":"Figure 1","cols":2,"panels":[{"kind":"bar","title":"Left","categories":["A","B"],"values":[1,2]},{"kind":"stacked_bar","title":"Right","categories":["X","Y"],"series":[{"name":"A","y":[3,4]},{"name":"B","y":[1,2]}]}]}"#,
        ];
        for (i, raw) in specs.iter().enumerate() {
            let parsed =
                parse_chart_spec_json(raw).unwrap_or_else(|e| panic!("spec #{i} failed: {e}"));
            let svg = render_chart_input_spec(&parsed)
                .unwrap_or_else(|e| panic!("render #{i} failed: {e}"));
            validate_well_formed_xml(&svg).unwrap_or_else(|e| panic!("xml #{i} invalid: {e}"));
        }
        // Invalid ROC out-of-bounds must be rejected cleanly
        assert!(parse_chart_spec_json(
            r#"{"kind":"roc","series":[{"name":"Bad","x":[0,1],"y":[0,1.5]}]}"#
        )
        .is_err());
    }

    #[test]
    fn rt4_charts_rejects_huge_dims_nan_inf_and_escapes_xml_injection() {
        // 1. Huge dimensions (1e9 x 1e9 OOM bomb) rejected fail-closed
        let huge = ChartSpec {
            title: "Huge".into(),
            x_label: "X".into(),
            y_label: "Y".into(),
            width: 1e9,
            height: 1e9,
            kind: ChartKind::Bar {
                categories: vec!["A".into()],
                series: vec![Series {
                    name: "S".into(),
                    x: vec![0.0],
                    y: vec![1.0],
                    labels: vec!["A".into()],
                }],
            },
        };
        assert!(render_chart(&huge).is_err());

        // 2. NaN and Inf rejected across Box, Heatmap, Bar, Line, Forest, Volcano, Gantt
        let nan_box = ChartSpec {
            title: "NaN Box".into(),
            x_label: "G".into(),
            y_label: "V".into(),
            width: 400.0,
            height: 300.0,
            kind: ChartKind::Box {
                boxes: vec![BoxSummary {
                    label: "A".into(),
                    min: f64::NAN,
                    q1: 0.5,
                    median: 0.7,
                    q3: 0.8,
                    max: f64::INFINITY,
                }],
            },
        };
        assert!(render_chart(&nan_box).is_err());

        let inf_heat = ChartSpec {
            title: "Inf Heat".into(),
            x_label: "X".into(),
            y_label: "Y".into(),
            width: 400.0,
            height: 300.0,
            kind: ChartKind::Heatmap {
                row_labels: vec!["R1".into()],
                col_labels: vec!["C1".into()],
                values: vec![vec![f64::NEG_INFINITY]],
            },
        };
        assert!(render_chart(&inf_heat).is_err());

        assert!(chart_from_csv("A,B\nX,NaN\n", "bar", "T").is_err());
        assert!(chart_from_csv("A,B\nX,inf\n", "bar", "T").is_err());

        // 3. XML / SVG XSS injection in title, axes, categories, and series names is strictly escaped
        let xss = r##"</text><script>alert(1)</script><img src="x" onerror="alert(2)"/>"##;
        let xss_spec = ChartSpec {
            title: xss.into(),
            x_label: xss.into(),
            y_label: xss.into(),
            width: 480.0,
            height: 320.0,
            kind: ChartKind::Bar {
                categories: vec![xss.into()],
                series: vec![Series {
                    name: xss.into(),
                    x: vec![0.0],
                    y: vec![0.92],
                    labels: vec![xss.into()],
                }],
            },
        };
        let svg = render_chart(&xss_spec).unwrap();
        validate_well_formed_xml(&svg).unwrap();
        assert!(!svg.contains("<script>"));
        assert!(!svg.contains("<img "));
        assert!(svg.contains("&lt;script&gt;"));
    }
}
