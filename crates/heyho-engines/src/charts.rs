//! Pure-Rust Publication SVG Chart Engine using the colorblind-safe Okabe-Ito palette.
//!
//! Supports: Bar, Line, Scatter, Box, Forest, Volcano, ROC/PR, Heatmap, Gantt,
//! and Multi-Panel A/B/C/D grids.

use crate::data::CsvTable;
use heyho_core::error::{HeyHoError, Result};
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

/// Renders a single publication SVG chart.
pub fn render_chart(spec: &ChartSpec) -> Result<String> {
    if !spec.width.is_finite() || !spec.height.is_finite() || spec.width <= 0.0 || spec.height <= 0.0
    {
        return Err(HeyHoError::InvalidFormat(
            "chart width and height must be finite positive numbers".into(),
        ));
    }
    let inner = render_chart_inner(spec, 0.0, 0.0)?;
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">
  <rect width="{w}" height="{h}" fill="#ffffff"/>
{inner}</svg>
"##,
        w = spec.width.clamp(64.0, 16384.0).round() as i32,
        h = spec.height.clamp(64.0, 16384.0).round() as i32
    ))
}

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
    if panels.is_empty() || cols == 0 {
        return Err(HeyHoError::InvalidFormat(
            "multipanel requires at least 1 panel and cols >= 1".into(),
        ));
    }
    for p in panels {
        if !p.width.is_finite() || !p.height.is_finite() || p.width <= 0.0 || p.height <= 0.0 {
            return Err(HeyHoError::InvalidFormat(
                "every multipanel chart must have finite positive width and height".into(),
            ));
        }
    }
    let cell_w = panels
        .iter()
        .map(|p| p.width)
        .fold(420.0_f64, f64::max);
    let cell_h = panels
        .iter()
        .map(|p| p.height)
        .fold(300.0_f64, f64::max);
    let rows = panels.len().div_ceil(cols);
    let total_w = cell_w * cols as f64;
    let total_h = cell_h * rows as f64;

    let mut body = String::new();
    for (idx, panel) in panels.iter().enumerate() {
        let r = idx / cols;
        let c = idx % cols;
        let ox = c as f64 * cell_w;
        let oy = r as f64 * cell_h;
        let letter = panel_letter(idx);
        body.push_str(&format!(
            r#"  <g transform="translate({ox:.1},{oy:.1})">"#
        ));
        body.push('\n');
        body.push_str(&render_chart_inner(panel, 0.0, 0.0)?);
        body.push_str(&format!(
            r##"  <text x="14" y="24" font-size="16" font-weight="800" fill="#1c2430">{letter}</text>"##
        ));
        body.push_str("\n  </g>\n");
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

    let kind_lc = kind.to_ascii_lowercase();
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
                if !(0.0..=1.0).contains(&x_val) || !(0.0..=1.0).contains(&y_val) {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "ROC/PR coordinates ({x_val}, {y_val}) at row {} must lie within [0, 1]",
                        row_idx + 1
                    )));
                }
                pairs.push((x_val, y_val));
            }
            pairs.sort_by(|a, b| {
                a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1))
            });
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

fn render_chart_inner(spec: &ChartSpec, ox: f64, oy: f64) -> Result<String> {
    let ml = 68.0f64;
    let mr = 28.0f64;
    let mt = 44.0f64;
    let mb = 52.0f64;
    let pw = (spec.width - ml - mr).max(120.0);
    let ph = (spec.height - mt - mb).max(100.0);
    let x0 = ox + ml;
    let y0 = oy + mt;

    let mut out = String::new();
    out.push_str(&format!(
        r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="14" font-weight="700" fill="#1c2430">{}</text>"##,
        ox + spec.width / 2.0,
        oy + 24.0,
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
            let min_y = if raw_min < 0.0 { raw_min * 1.1 } else { 0.0 };
            let max_y = if raw_max > 0.0 {
                raw_max * 1.1
            } else if raw_min < 0.0 {
                0.0
            } else {
                1.0
            };
            let span_y = (max_y - min_y).max(1e-6);
            draw_axes(&mut out, x0, y0, pw, ph, &spec.x_label, &spec.y_label, min_y, max_y);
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
                        (bar_w - 2.0).max(2.0)
                    ));
                    out.push('\n');
                }
                out.push_str(&format!(
                    r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" fill="#334155">{}</text>"##,
                    x0 + (ci as f64 + 0.5) * group_w,
                    y0 + ph + 16.0,
                    xml_escape(cat)
                ));
                out.push('\n');
            }
        }
        ChartKind::Line { series } | ChartKind::Scatter { series } => {
            let is_line = matches!(spec.kind, ChartKind::Line { .. });
            let (xmin, xmax, ymin, ymax) = series_bounds(series);
            draw_axes(&mut out, x0, y0, pw, ph, &spec.x_label, &spec.y_label, ymin, ymax);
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
                    let poly: Vec<String> = pts.iter().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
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
        }
        ChartKind::Box { boxes } => {
            let ymin = boxes.iter().map(|b| b.min).fold(f64::INFINITY, f64::min);
            let ymax = boxes.iter().map(|b| b.max).fold(f64::NEG_INFINITY, f64::max);
            let (ymin, ymax) = safe_range(ymin, ymax);
            draw_axes(&mut out, x0, y0, pw, ph, &spec.x_label, &spec.y_label, ymin, ymax);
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
            let null_v = if null_value.is_finite() { *null_value } else { 1.0 };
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
            let p_thr = if p_threshold.is_finite() { *p_threshold } else { 1.3 };
            let fc_thr = if fc_threshold.is_finite() { *fc_threshold } else { 1.0 };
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
            draw_axes(&mut out, x0, y0, pw, ph, &spec.x_label, &spec.y_label, 0.0, ymax);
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
                if *is_pr { "Recall" } else { "False Positive Rate" },
                if *is_pr { "Precision" } else { "True Positive Rate" },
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
                sorted_pts.sort_by(|a, b| {
                    a.0.total_cmp(&b.0).then_with(|| a.1.total_cmp(&b.1))
                });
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

fn draw_x_axis(out: &mut String, x0: f64, y_axis: f64, pw: f64, x_label: &str, xmin: f64, xmax: f64) {
    out.push_str(&format!(
        r##"  <line x1="{x0:.1}" y1="{y_axis:.1}" x2="{:.1}" y2="{y_axis:.1}" stroke="#1c2430" stroke-width="1.4"/>"##,
        x0 + pw
    ));
    out.push('\n');
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let x = x0 + frac * pw;
        let val = xmin + frac * (xmax - xmin);
        out.push_str(&format!(
            r##"  <text x="{x:.1}" y="{:.1}" text-anchor="middle" font-size="10" fill="#475569">{val:.2}</text>"##,
            y_axis + 14.0
        ));
        out.push('\n');
    }
    if !x_label.is_empty() {
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#1c2430">{}</text>"##,
            x0 + pw / 2.0,
            y_axis + 36.0,
            xml_escape(x_label)
        ));
        out.push('\n');
    }
}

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
    for step in 0..=4 {
        let frac = step as f64 / 4.0;
        let y = y0 + ph - frac * ph;
        let val = ymin + frac * (ymax - ymin);
        out.push_str(&format!(
            r##"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="10" fill="#475569">{val:.2}</text>"##,
            x0 - 6.0,
            y + 3.5
        ));
        out.push('\n');
    }
    out.push_str(&format!(
        r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#1c2430">{}</text>"##,
        x0 + pw / 2.0,
        y0 + ph + 38.0,
        xml_escape(x_label)
    ));
    out.push('\n');
    out.push_str(&format!(
        r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#1c2430" transform="rotate(-90 {:.1} {:.1})">{}</text>"##,
        x0 - 46.0,
        y0 + ph / 2.0,
        x0 - 46.0,
        y0 + ph / 2.0,
        xml_escape(y_label)
    ));
    out.push('\n');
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
}
