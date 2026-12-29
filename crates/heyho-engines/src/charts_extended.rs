// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **VectorPlot Extended** — Full Publication Scientific Charts, 3D, Geospatial, Big-Data
//! Datashader/Hexbin, Force-Directed Networks, Genomic Circos, Polar, Ternary, Broken Axes,
//! Asymmetric Multi-Panel GridSpec, Inline Math-SVG, and LaTeX PGFPlots Export.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strict finite-number
//!   checks; bounded canvas & iteration caps; strict `xml_escape` XSS sanitization; zero network.

use crate::charts::{
    parse_chart_spec_value, render_chart_inner_pub, ChartInputSpec, OKABE_ITO_PALETTE,
};
use heyho_core::crc32::crc32;
use heyho_core::deflate::deflate_raw;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::xml::xml_escape;
use std::collections::{BTreeMap, HashMap};
use std::f64::consts::PI;

const MAX_DIM: f64 = 16_384.0;
const MAX_POINTS: usize = 2_000_000;

/// All extended chart kinds supported natively beyond the 12 core kinds in `charts.rs`.
pub const EXTENDED_CHART_KINDS: &[&str] = &[
    "horizontal_bar",
    "hbar",
    "area",
    "stacked_area",
    "histogram",
    "hist",
    "violin",
    "box_jitter",
    "raincloud",
    "lollipop",
    "dumbbell",
    "pie",
    "donut",
    "kaplan_meier",
    "km",
    "bland_altman",
    "upset",
    "sankey",
    "manhattan",
    "qq",
    "qq_plot",
    "waterfall",
    "radar",
    "spider",
    "treemap",
    "candlestick",
    "ohlc",
    "faceted",
    "scatter3d",
    "surface3d",
    "wireframe3d",
    "mesh3d",
    "choropleth",
    "geo_scatter",
    "geo_map",
    "datashader",
    "density2d",
    "hexbin",
    "network",
    "force_graph",
    "polar",
    "circos",
    "ternary",
    "range_bar",
    "kpi_cards",
    "schematic",
    "forest",
    "heatmap",
    "annotated_heatmap",
    "stacked_bar",
];

/// Returns true if a JSON chart spec should be handled by the extended renderer
/// (either an extended chart kind OR extended options like palette/theme/log/broken/dual-Y/
/// significance brackets/reference lines/annotations/asymmetric grid).
pub fn needs_extended_renderer(val: &JsonValue) -> bool {
    let kind = val
        .get("kind")
        .or_else(|| val.get("type"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    if EXTENDED_CHART_KINDS.contains(&kind.as_str()) {
        return true;
    }
    for opt_key in [
        "palette",
        "theme",
        "journal_preset",
        "log_x",
        "log_y",
        "x_scale",
        "y_scale",
        "x_tick_format",
        "y_tick_format",
        "linthresh",
        "xlim",
        "ylim",
        "broken_y",
        "secondary_y",
        "error_bars",
        "confidence_bands",
        "shaded_regions",
        "significance_brackets",
        "reference_lines",
        "trendlines",
        "trendline",
        "n_badges",
        "annotations",
        "legend_position",
        "hatch",
        "hatches",
        "linestyle",
        "marker",
        "inset_zoom",
        "subtitle",
        "caption",
        "footnote",
        "alt",
        "description",
        "transparent",
        "width_ratios",
        "height_ratios",
        "shared_legend",
        "colors",
        "value_labels",
        "right_y_label",
        "x_ticks",
        "y_ticks",
        "x_tick_rotation",
        "invert_y",
        "colormap",
        "frames",
    ] {
        if val.get(opt_key).is_some() {
            return true;
        }
    }
    if let Some(panels) = val.get("panels").and_then(JsonValue::as_array) {
        for p in panels {
            if needs_extended_renderer(p)
                || p.get("row").is_some()
                || p.get("col").is_some()
                || p.get("rowspan").is_some()
                || p.get("colspan").is_some()
            {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Debug)]
pub struct ThemeTokens {
    pub bg: &'static str,
    pub surface: &'static str,
    pub text: &'static str,
    pub muted: &'static str,
    pub spine: &'static str,
    pub grid: &'static str,
}

pub fn theme_tokens(name: &str) -> ThemeTokens {
    match name.trim().to_ascii_lowercase().as_str() {
        "dark" => ThemeTokens {
            bg: "#0F172A",
            surface: "#1E293B",
            text: "#F8FAFC",
            muted: "#CBD5E1",
            spine: "#94A3B8",
            grid: "#334155",
        },
        "sepia" => ThemeTokens {
            bg: "#FAF4E6",
            surface: "#FFFDF7",
            text: "#2F251B",
            muted: "#5C4D3C",
            spine: "#7C6A56",
            grid: "#E6DAC2",
        },
        _ => ThemeTokens {
            bg: "#FFFFFF",
            surface: "#F8FAFC",
            text: "#1C2430",
            muted: "#475569",
            spine: "#1C2430",
            grid: "#E2E8F0",
        },
    }
}

pub fn palette_colors(name: &str) -> &'static [&'static str] {
    match name.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "nature" => &[
            "#E64B35", "#4DBBD5", "#00A087", "#3C5488", "#F39B7F", "#8491B4", "#91D1C2", "#DC0000",
        ],
        "science" => &[
            "#3B4992", "#EE0000", "#008B45", "#631879", "#008280", "#BB0021", "#5F559B", "#A20056",
        ],
        "bioinformatics" => &[
            "#0072B2", "#D55E00", "#009E73", "#CC79A7", "#E69F00", "#56B4E9", "#3C5488", "#8491B4",
        ],
        "viridis" => &[
            "#440154", "#443983", "#31688E", "#21918C", "#35B779", "#90D743", "#FDE725", "#2A788E",
        ],
        "academic_navy" => &[
            "#1B365D", "#2B6CB0", "#0F766E", "#B45309", "#5B21B6", "#2C5282", "#9B2C2C", "#475569",
        ],
        "thesis" => &[
            "#0B3C5D", "#157A75", "#B82925", "#C99018", "#8B9EB3", "#7B32B3", "#3B7EA1", "#475569",
        ],
        "monochrome" => &[
            "#111827", "#374151", "#4B5563", "#6B7280", "#9CA3AF", "#1F2937", "#52525B", "#D1D5DB",
        ],
        _ => &OKABE_ITO_PALETTE,
    }
}

pub fn journal_preset_px(preset: &str) -> Option<(f64, f64)> {
    // Convert physical mm to 96-DPI SVG viewBox px (1 mm = 3.77952756 px)
    let mm_to_px: f64 = 96.0 / 25.4;
    let (w_mm, h_mm): (f64, f64) = match preset
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_")
        .as_str()
    {
        "nature_single" => (89.0, 68.0),
        "nature_double" => (183.0, 128.0),
        "bioinformatics_single" => (86.0, 66.0),
        "bioinformatics_double" => (178.0, 125.0),
        "ajhg_double" => (174.0, 125.0),
        "genome_medicine_double" => (170.0, 125.0),
        "single_column" => (85.0, 65.0),
        "double_column" => (170.0, 120.0),
        "full_page" => (180.0, 220.0),
        _ => return None,
    };
    Some(((w_mm * mm_to_px).round(), (h_mm * mm_to_px).round()))
}

/// Converts inline LaTeX math fragments (`$\log_2$`, `$\alpha$`, `$R^2$`, `$p < 10^{-5}$`) into
/// crisp SVG XML with Unicode Greek/math symbols and `<tspan baseline-shift="super|sub">` scripts.
pub fn format_math_svg(raw: &str) -> String {
    if !raw.contains('$') && !raw.contains('\\') {
        return xml_escape(raw);
    }
    // Replace common math macros outside or inside `$...$`
    let mut s = raw.to_string();
    let replacements = [
        ("\\alpha", "α"),
        ("\\beta", "β"),
        ("\\gamma", "γ"),
        ("\\delta", "δ"),
        ("\\Delta", "Δ"),
        ("\\epsilon", "ε"),
        ("\\theta", "θ"),
        ("\\lambda", "λ"),
        ("\\mu", "μ"),
        ("\\pi", "π"),
        ("\\rho", "ρ"),
        ("\\sigma", "σ"),
        ("\\tau", "τ"),
        ("\\phi", "φ"),
        ("\\chi", "χ"),
        ("\\omega", "ω"),
        ("\\Omega", "Ω"),
        ("\\pm", "±"),
        ("\\times", "×"),
        ("\\cdot", "·"),
        ("\\leq", "≤"),
        ("\\le", "≤"),
        ("\\geq", "≥"),
        ("\\ge", "≥"),
        ("\\neq", "≠"),
        ("\\approx", "≈"),
        ("\\infty", "∞"),
        ("\\sum", "Σ"),
        ("\\log", "log"),
        ("\\text{", "{"),
        ("\\mathrm{", "{"),
        ("\\mathbf{", "{"),
    ];
    for (pat, rep) in replacements {
        s = s.replace(pat, rep);
    }
    // Strip `$` delimiters while turning `^{...}` / `^x` / `_{...}` / `_x` inside math spans into tspans
    let mut out = String::with_capacity(s.len() + 32);
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0usize;
    let mut in_math = false;
    while i < chars.len() {
        if chars[i] == '$' {
            if in_math {
                in_math = false;
                i += 1;
                continue;
            }
            // Preserve currency literals (`$0.26`, `$2–10`) while still parsing paired `$...$` math
            let next_is_digit = chars.get(i + 1).is_some_and(char::is_ascii_digit);
            let has_closing = chars[i + 1..].contains(&'$');
            if has_closing && !next_is_digit {
                in_math = true;
                i += 1;
                continue;
            }
            out.push('$');
            i += 1;
            continue;
        }
        if in_math && (chars[i] == '^' || chars[i] == '_') && i + 1 < chars.len() {
            let shift = if chars[i] == '^' { "super" } else { "sub" };
            i += 1;
            let mut script = String::new();
            if chars[i] == '{' {
                i += 1;
                let mut depth = 1usize;
                while i < chars.len() && depth > 0 {
                    if chars[i] == '{' {
                        depth += 1;
                    } else if chars[i] == '}' {
                        depth -= 1;
                        if depth == 0 {
                            i += 1;
                            break;
                        }
                    }
                    script.push(chars[i]);
                    i += 1;
                }
            } else {
                script.push(chars[i]);
                i += 1;
            }
            out.push_str(&format!(
                r#"<tspan baseline-shift="{shift}" font-size="74%">{}</tspan>"#,
                xml_escape(&script)
            ));
            continue;
        }
        if in_math && (chars[i] == '{' || chars[i] == '}') {
            i += 1;
            continue;
        }
        out.push_str(&xml_escape(&chars[i].to_string()));
        i += 1;
    }
    out
}

fn viridis_rgb(t: f64) -> (u8, u8, u8) {
    let stops: [(f64, (f64, f64, f64)); 6] = [
        (0.0, (68.0, 1.0, 84.0)),
        (0.2, (65.0, 68.0, 135.0)),
        (0.4, (42.0, 120.0, 142.0)),
        (0.6, (34.0, 168.0, 132.0)),
        (0.8, (122.0, 209.0, 81.0)),
        (1.0, (253.0, 231.0, 37.0)),
    ];
    let c = t.clamp(0.0, 1.0);
    for w in stops.windows(2) {
        if c >= w[0].0 && c <= w[1].0 {
            let f = (c - w[0].0) / (w[1].0 - w[0].0).max(1e-9);
            let r = w[0].1 .0 + (w[1].1 .0 - w[0].1 .0) * f;
            let g = w[0].1 .1 + (w[1].1 .1 - w[0].1 .1) * f;
            let b = w[0].1 .2 + (w[1].1 .2 - w[0].1 .2) * f;
            return (r.round() as u8, g.round() as u8, b.round() as u8);
        }
    }
    (253, 231, 37)
}

fn viridis_hex(t: f64) -> String {
    let (r, g, b) = viridis_rgb(t);
    format!("#{r:02x}{g:02x}{b:02x}")
}

fn j_str(v: &JsonValue, key: &str) -> String {
    v.get(key)
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string()
}

fn j_f64(v: &JsonValue, key: &str, default: f64) -> Result<f64> {
    match v.get(key) {
        None => Ok(default),
        Some(n) => {
            let x = n.as_f64().ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("chart field '{key}' must be numeric"))
            })?;
            if !x.is_finite() {
                return Err(HeyHoError::InvalidFormat(format!(
                    "chart field '{key}' must be finite"
                )));
            }
            Ok(x)
        }
    }
}

fn j_f64_vec(v: &JsonValue, key: &str) -> Result<Vec<f64>> {
    let arr = v.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("chart field '{key}' must be an array"))
    })?;
    if arr.len() > MAX_POINTS {
        return Err(HeyHoError::SecurityViolation(format!(
            "chart field '{key}' exceeds max point limit ({MAX_POINTS})"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let x = item.as_f64().ok_or_else(|| {
            HeyHoError::InvalidFormat(format!("chart field '{key}' contains non-numeric entry"))
        })?;
        if !x.is_finite() {
            return Err(HeyHoError::InvalidFormat(format!(
                "chart field '{key}' contains non-finite value"
            )));
        }
        out.push(x);
    }
    Ok(out)
}

fn j_str_vec(v: &JsonValue, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .map(|x| {
                    if let Some(s) = x.as_str() {
                        s.to_string()
                    } else if let Some(n) = x.as_f64() {
                        format!("{n}")
                    } else {
                        String::new()
                    }
                })
                .collect()
        })
        .unwrap_or_default()
}

fn nice_range(lo_raw: f64, hi_raw: f64, ticks: usize) -> (f64, f64, f64) {
    let (mut lo, mut hi) = if lo_raw <= hi_raw {
        (lo_raw, hi_raw)
    } else {
        (hi_raw, lo_raw)
    };
    if (hi - lo).abs() < 1e-12 {
        lo -= 1.0;
        hi += 1.0;
    }
    let range = (hi - lo).max(1e-9);
    let rough = range / (ticks.saturating_sub(1).max(2) as f64);
    let mag = 10.0_f64.powf(rough.log10().floor());
    let norm = rough / mag;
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
    let nlo = (lo / step).floor() * step;
    let nhi = (hi / step).ceil() * step;
    (
        if nlo.abs() < 1e-12 { 0.0 } else { nlo },
        if (nhi - nlo).abs() < 1e-12 {
            nlo + step
        } else {
            nhi
        },
        step,
    )
}

fn nice_tick_step(lo: f64, hi: f64, target_ticks: usize) -> f64 {
    let range = (hi - lo).abs().max(1e-9);
    let rough = range / (target_ticks.max(2) as f64);
    let mag = 10.0_f64.powf(rough.log10().floor());
    let norm = rough / mag;
    let nice_norm = if norm <= 1.2 {
        1.0
    } else if norm <= 2.45 {
        2.0
    } else if norm <= 3.0 {
        2.5
    } else if norm <= 6.0 {
        5.0
    } else {
        10.0
    };
    (nice_norm * mag).max(1e-9)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum AxisScale {
    Linear,
    Log10,
    Log2,
    Symlog(f64),
    Logit,
    Datetime,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum TickFmt {
    Auto,
    Si,
    Sci,
    Percent,
    Fixed(usize),
    Date,
}

fn parse_axis_scale(val: &JsonValue, key: &str, legacy_log: bool) -> AxisScale {
    let raw = j_str(val, key).trim().to_ascii_lowercase();
    let lt = j_f64(val, "linthresh", 1.0).unwrap_or(1.0).max(1e-9);
    match raw.as_str() {
        "log" | "log10" => AxisScale::Log10,
        "log2" => AxisScale::Log2,
        "symlog" => AxisScale::Symlog(lt),
        "logit" => AxisScale::Logit,
        "datetime" | "date" | "time" => AxisScale::Datetime,
        "linear" => AxisScale::Linear,
        _ if legacy_log => AxisScale::Log10,
        _ => AxisScale::Linear,
    }
}

fn parse_tick_fmt(val: &JsonValue, key: &str, scale: AxisScale) -> TickFmt {
    let raw = j_str(val, key).trim().to_ascii_lowercase();
    if let Some(rest) = raw.strip_prefix("fixed:") {
        if let Ok(n) = rest.parse::<usize>() {
            return TickFmt::Fixed(n.min(6));
        }
    }
    match raw.as_str() {
        "si" => TickFmt::Si,
        "sci" | "scientific" => TickFmt::Sci,
        "percent" | "%" | "pct" => TickFmt::Percent,
        "date" | "datetime" => TickFmt::Date,
        _ if scale == AxisScale::Datetime => TickFmt::Date,
        _ => TickFmt::Auto,
    }
}

/// Parses ISO-8601 date strings (`YYYY-MM-DD` or `YYYY-MM`) to days since 1970-01-01 (Hinnant algorithm).
fn parse_iso_date_days(s: &str) -> Option<f64> {
    let parts: Vec<&str> = s.trim().split(['-', '/']).collect();
    if parts.len() < 2 {
        return None;
    }
    let y: i64 = parts[0].parse().ok()?;
    let m: i64 = parts[1].parse().ok()?;
    let d: i64 = parts
        .get(2)
        .and_then(|p| p.get(..2).unwrap_or(p).parse().ok())
        .unwrap_or(1);
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y_adj = y - i64::from(m <= 2);
    let era = y_adj.div_euclid(400);
    let yoe = (y_adj - era * 400) as u64;
    let mp = (m + if m > 2 { -3 } else { 9 }) as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    Some(days as f64)
}

/// Formats days since 1970-01-01 back to `YYYY-MM-DD` (inverse Hinnant algorithm).
fn format_days_iso(days_f: f64) -> String {
    let z = days_f.round() as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + i64::from(m <= 2);
    format!("{yr:04}-{m:02}-{d:02}")
}

/// Parses an X array supporting numeric values OR ISO-8601 date strings.
fn j_x_vec_flexible(v: &JsonValue, key: &str) -> Result<(Vec<f64>, bool)> {
    let arr = v.get(key).and_then(JsonValue::as_array).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!("chart field '{key}' must be an array"))
    })?;
    if arr.len() > MAX_POINTS {
        return Err(HeyHoError::SecurityViolation(format!(
            "chart field '{key}' exceeds max point limit ({MAX_POINTS})"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut saw_date = false;
    for item in arr {
        if let Some(x) = item.as_f64() {
            if !x.is_finite() {
                return Err(HeyHoError::InvalidFormat(format!(
                    "chart field '{key}' contains non-finite value"
                )));
            }
            out.push(x);
        } else if let Some(s) = item.as_str() {
            if let Some(days) = parse_iso_date_days(s) {
                saw_date = true;
                out.push(days);
            } else {
                return Err(HeyHoError::InvalidFormat(format!(
                    "chart field '{key}' invalid entry '{s}'"
                )));
            }
        } else {
            return Err(HeyHoError::InvalidFormat(format!(
                "chart field '{key}' contains non-numeric entry"
            )));
        }
    }
    Ok((out, saw_date))
}

fn scale_fwd(v: f64, scale: AxisScale) -> f64 {
    match scale {
        AxisScale::Linear | AxisScale::Datetime => v,
        AxisScale::Log10 => v.max(1e-12).log10(),
        AxisScale::Log2 => v.max(1e-12).log2(),
        AxisScale::Symlog(lt) => v.signum() * (1.0 + v.abs() / lt.max(1e-9)).ln(),
        AxisScale::Logit => {
            let p = v.clamp(1e-5, 1.0 - 1e-5);
            (p / (1.0 - p)).ln()
        }
    }
}

fn map_val_scaled(v: f64, lo: f64, hi: f64, scale: AxisScale) -> f64 {
    let tv = scale_fwd(v, scale);
    let tlo = scale_fwd(lo, scale);
    let thi = scale_fwd(hi, scale);
    ((tv - tlo) / (thi - tlo).max(1e-9)).clamp(0.0, 1.0)
}

fn fmt_tick_with(val: f64, step: f64, fmt: TickFmt) -> String {
    let v = if val.abs() < 1e-10 { 0.0 } else { val };
    match fmt {
        TickFmt::Date => format_days_iso(v),
        TickFmt::Fixed(n) => format!("{v:.n$}"),
        TickFmt::Percent => {
            let p = if step <= 0.5 && v.abs() <= 2.5 {
                v * 100.0
            } else {
                v
            };
            if (p - p.round()).abs() < 1e-4 {
                format!("{:.0}%", p.round())
            } else {
                format!("{p:.1}%")
            }
        }
        TickFmt::Si => {
            let av = v.abs();
            if av >= 1e9 {
                format!("{:.1}G", v / 1e9)
            } else if av >= 1e6 {
                format!("{:.1}M", v / 1e6)
            } else if av >= 1e3 {
                format!("{:.1}k", v / 1e3)
            } else if av > 0.0 && av < 1e-2 {
                format!("{:.1}m", v * 1e3)
            } else {
                fmt_tick(v, step)
            }
        }
        TickFmt::Sci => {
            if v == 0.0 {
                "0".into()
            } else {
                let exp = v.abs().log10().floor() as i32;
                let mant = v / 10.0_f64.powi(exp);
                format!(
                    r#"{mant:.1}×10<tspan baseline-shift="super" font-size="72%">{exp}</tspan>"#
                )
            }
        }
        TickFmt::Auto => fmt_tick(v, step),
    }
}

fn linestyle_dasharray(s: &str) -> &'static str {
    match s.trim().to_ascii_lowercase().as_str() {
        "dashed" | "--" | "dash" => "6,4",
        "dotted" | ":" | "dot" => "2,3",
        "dashdot" | "-." => "7,3,2,3",
        _ => "",
    }
}

fn hatch_pattern_id(h: &str) -> Option<&'static str> {
    match h.trim() {
        "/" | "//" | "///" | "slash" => Some("hh-hatch-slash"),
        "\\" | "\\\\" | "backslash" => Some("hh-hatch-bslash"),
        "x" | "xx" | "X" | "XX" | "cross" => Some("hh-hatch-cross"),
        "." | ".." | "dots" => Some("hh-hatch-dots"),
        "-" | "--" | "horiz" => Some("hh-hatch-horiz"),
        _ => None,
    }
}

fn draw_rect_hatch_overlay(out: &mut String, x: f64, y: f64, w: f64, h: f64, pid: &str) {
    if w <= 1.0 || h <= 1.0 {
        return;
    }
    let step = 8.0_f64;
    let x2 = x + w;
    let y2 = y + h;
    out.push_str(&format!(r#"  <g data-hatch="{pid}" opacity="0.65">"#));
    out.push('\n');
    let clip_diag_up = |out: &mut String, c: f64| {
        // Line x + y = c clipped to [x, x2] x [y, y2]
        let mut pts: Vec<(f64, f64)> = Vec::new();
        let yl = c - x;
        if yl >= y - 1e-6 && yl <= y2 + 1e-6 {
            pts.push((x, yl.clamp(y, y2)));
        }
        let yr = c - x2;
        if yr >= y - 1e-6 && yr <= y2 + 1e-6 {
            pts.push((x2, yr.clamp(y, y2)));
        }
        let xt = c - y;
        if xt > x + 1e-6 && xt < x2 - 1e-6 {
            pts.push((xt, y));
        }
        let xb = c - y2;
        if xb > x + 1e-6 && xb < x2 - 1e-6 {
            pts.push((xb, y2));
        }
        if pts.len() >= 2 {
            out.push_str(&format!(
                r##"    <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#FFFFFF" stroke-width="1.2"/>"##,
                pts[0].0, pts[0].1, pts[1].0, pts[1].1
            ));
            out.push('\n');
        }
    };
    let clip_diag_dn = |out: &mut String, d: f64| {
        // Line y - x = d clipped to [x, x2] x [y, y2]
        let mut pts: Vec<(f64, f64)> = Vec::new();
        let yl = x + d;
        if yl >= y - 1e-6 && yl <= y2 + 1e-6 {
            pts.push((x, yl.clamp(y, y2)));
        }
        let yr = x2 + d;
        if yr >= y - 1e-6 && yr <= y2 + 1e-6 {
            pts.push((x2, yr.clamp(y, y2)));
        }
        let xt = y - d;
        if xt > x + 1e-6 && xt < x2 - 1e-6 {
            pts.push((xt, y));
        }
        let xb = y2 - d;
        if xb > x + 1e-6 && xb < x2 - 1e-6 {
            pts.push((xb, y2));
        }
        if pts.len() >= 2 {
            out.push_str(&format!(
                r##"    <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="#FFFFFF" stroke-width="1.2"/>"##,
                pts[0].0, pts[0].1, pts[1].0, pts[1].1
            ));
            out.push('\n');
        }
    };
    match pid {
        "hh-hatch-slash" => {
            let mut c = (x + y) + step * 0.5;
            while c < x2 + y2 {
                clip_diag_up(out, c);
                c += step;
            }
        }
        "hh-hatch-bslash" => {
            let mut d = (y - x2) + step * 0.5;
            while d < y2 - x {
                clip_diag_dn(out, d);
                d += step;
            }
        }
        "hh-hatch-cross" => {
            let mut c = (x + y) + step * 0.5;
            while c < x2 + y2 {
                clip_diag_up(out, c);
                c += step;
            }
            let mut d = (y - x2) + step * 0.5;
            while d < y2 - x {
                clip_diag_dn(out, d);
                d += step;
            }
        }
        "hh-hatch-horiz" => {
            let mut cy = y + step * 0.5;
            while cy < y2 {
                out.push_str(&format!(
                    r##"    <line x1="{x:.1}" y1="{cy:.1}" x2="{x2:.1}" y2="{cy:.1}" stroke="#FFFFFF" stroke-width="1.2"/>"##
                ));
                out.push('\n');
                cy += step;
            }
        }
        "hh-hatch-dots" => {
            let mut cy = y + step * 0.5;
            while cy < y2 - 1.5 {
                let mut cx = x + step * 0.5;
                while cx < x2 - 1.5 {
                    out.push_str(&format!(
                        r##"    <circle cx="{cx:.1}" cy="{cy:.1}" r="1.4" fill="#FFFFFF"/>"##
                    ));
                    out.push('\n');
                    cx += step;
                }
                cy += step;
            }
        }
        _ => {}
    }
    out.push_str("  </g>\n");
}

fn emit_hatch_defs(out: &mut String) {
    out.push_str(
        r##"  <defs>
    <pattern id="hh-hatch-slash" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="7" stroke="#FFFFFF" stroke-opacity="0.55" stroke-width="1.6"/></pattern>
    <pattern id="hh-hatch-bslash" width="7" height="7" patternUnits="userSpaceOnUse" patternTransform="rotate(-45)"><line x1="0" y1="0" x2="0" y2="7" stroke="#FFFFFF" stroke-opacity="0.55" stroke-width="1.6"/></pattern>
    <pattern id="hh-hatch-cross" width="7" height="7" patternUnits="userSpaceOnUse"><path d="M0 0 L7 7 M7 0 L0 7" stroke="#FFFFFF" stroke-opacity="0.5" stroke-width="1.2"/></pattern>
    <pattern id="hh-hatch-dots" width="6" height="6" patternUnits="userSpaceOnUse"><circle cx="3" cy="3" r="1.2" fill="#FFFFFF" fill-opacity="0.6"/></pattern>
    <pattern id="hh-hatch-horiz" width="6" height="6" patternUnits="userSpaceOnUse"><line x1="0" y1="3" x2="6" y2="3" stroke="#FFFFFF" stroke-opacity="0.55" stroke-width="1.4"/></pattern>
  </defs>
"##,
    );
}

fn draw_marker_svg(
    out: &mut String,
    shape: &str,
    cx: f64,
    cy: f64,
    r: f64,
    fill: &str,
    stroke: &str,
) {
    match shape.trim().to_ascii_lowercase().as_str() {
        "none" => {}
        "s" | "square" => {
            out.push_str(&format!(
                r#"  <rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="{fill}" fill-opacity="0.9" stroke="{stroke}" stroke-width="0.7"/>"#,
                cx - r, cy - r, r * 2.0, r * 2.0
            ));
            out.push('\n');
        }
        "^" | "triangle" => {
            out.push_str(&format!(
                r#"  <polygon points="{cx:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="{fill}" fill-opacity="0.9" stroke="{stroke}" stroke-width="0.7"/>"#,
                cy - r * 1.15, cx - r * 1.1, cy + r * 0.95, cx + r * 1.1, cy + r * 0.95
            ));
            out.push('\n');
        }
        "d" | "diamond" => {
            out.push_str(&format!(
                r#"  <polygon points="{cx:.1},{:.1} {:.1},{cy:.1} {cx:.1},{:.1} {:.1},{cy:.1}" fill="{fill}" fill-opacity="0.9" stroke="{stroke}" stroke-width="0.7"/>"#,
                cy - r * 1.2, cx + r * 1.2, cy + r * 1.2, cx - r * 1.2
            ));
            out.push('\n');
        }
        "v" => {
            out.push_str(&format!(
                r#"  <polygon points="{cx:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="{fill}" fill-opacity="0.9" stroke="{stroke}" stroke-width="0.7"/>"#,
                cy + r * 1.15, cx - r * 1.1, cy - r * 0.95, cx + r * 1.1, cy - r * 0.95
            ));
            out.push('\n');
        }
        "*" | "star" => {
            let mut pts = Vec::with_capacity(10);
            for k in 0..10 {
                let ang = -PI * 0.5 + (k as f64) * PI / 5.0;
                let rk = if k % 2 == 0 { r * 1.45 } else { r * 0.62 };
                pts.push(format!(
                    "{:.1},{:.1}",
                    cx + rk * ang.cos(),
                    cy + rk * ang.sin()
                ));
            }
            out.push_str(&format!(
                r#"  <polygon points="{}" fill="{fill}" fill-opacity="0.95" stroke="{stroke}" stroke-width="0.7"/>"#,
                pts.join(" ")
            ));
            out.push('\n');
        }
        "+" | "p" | "plus" => {
            out.push_str(&format!(
                r#"  <path d="M{:.1} {cy:.1} L{:.1} {cy:.1} M{cx:.1} {:.1} L{cx:.1} {:.1}" stroke="{fill}" stroke-width="2.4"/>"#,
                cx - r * 1.15, cx + r * 1.15, cy - r * 1.15, cy + r * 1.15
            ));
            out.push('\n');
        }
        "x" | "cross" => {
            out.push_str(&format!(
                r#"  <path d="M{:.1} {:.1} L{:.1} {:.1} M{:.1} {:.1} L{:.1} {:.1}" stroke="{fill}" stroke-width="1.7"/>"#,
                cx - r, cy - r, cx + r, cy + r, cx + r, cy - r, cx - r, cy + r
            ));
            out.push('\n');
        }
        _ => {
            out.push_str(&format!(
                r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.1}" fill="{fill}" fill-opacity="0.88" stroke="{stroke}" stroke-width="0.6"/>"#
            ));
            out.push('\n');
        }
    }
}

fn fmt_tick(val: f64, step: f64) -> String {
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

fn map_val(v: f64, lo: f64, hi: f64, is_log: bool) -> f64 {
    if is_log {
        let lv = v.max(1e-12).log10();
        let llo = lo.max(1e-12).log10();
        let lhi = hi.max(llo + 1e-6).log10();
        ((lv - llo) / (lhi - llo).max(1e-9)).clamp(0.0, 1.0)
    } else {
        ((v - lo) / (hi - lo).max(1e-9)).clamp(0.0, 1.0)
    }
}

/// Maps a Y value into pixel Y inside `[y0, y0 + ph]`, honoring `AxisScale` and optional `broken_y`.
fn map_y_px_scaled(
    v: f64,
    ymin: f64,
    ymax: f64,
    y0: f64,
    ph: f64,
    y_scale: AxisScale,
    broken_y: Option<(f64, f64)>,
) -> f64 {
    if let Some((b_lo, b_hi)) = broken_y {
        if b_lo > ymin && b_hi < ymax && b_hi > b_lo {
            let gap = 10.0;
            let bot_h = (ph - gap) * 0.56;
            let top_h = (ph - gap) * 0.44;
            return if v <= b_lo {
                let f = ((v - ymin) / (b_lo - ymin).max(1e-9)).clamp(0.0, 1.0);
                y0 + ph - f * bot_h
            } else if v >= b_hi {
                let f = ((v - b_hi) / (ymax - b_hi).max(1e-9)).clamp(0.0, 1.0);
                y0 + top_h - f * top_h
            } else {
                y0 + top_h + gap * 0.5
            };
        }
    }
    let f = map_val_scaled(v, ymin, ymax, y_scale);
    y0 + ph - f * ph
}

fn map_y_px(
    v: f64,
    ymin: f64,
    ymax: f64,
    y0: f64,
    ph: f64,
    log_y: bool,
    broken_y: Option<(f64, f64)>,
) -> f64 {
    map_y_px_scaled(
        v,
        ymin,
        ymax,
        y0,
        ph,
        if log_y {
            AxisScale::Log10
        } else {
            AxisScale::Linear
        },
        broken_y,
    )
}

#[allow(clippy::too_many_arguments)]
fn draw_std_axes_scaled(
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
    y_scale: AxisScale,
    y_fmt: TickFmt,
    broken_y: Option<(f64, f64)>,
    theme: &ThemeTokens,
    rotated_x: bool,
) {
    if matches!(
        y_scale,
        AxisScale::Symlog(_) | AxisScale::Logit | AxisScale::Log2
    ) && broken_y.is_none()
    {
        let ticks: Vec<f64> = match y_scale {
            AxisScale::Logit => [0.01, 0.05, 0.2, 0.5, 0.8, 0.95, 0.99]
                .into_iter()
                .filter(|&v| v >= ymin - 1e-6 && v <= ymax + 1e-6)
                .collect(),
            AxisScale::Log2 => {
                let e_lo = ymin.max(1e-9).log2().floor() as i32;
                let e_hi = ymax.max(1e-8).log2().ceil() as i32;
                (e_lo..=e_hi.min(e_lo + 10))
                    .map(|e| 2.0_f64.powi(e))
                    .collect()
            }
            AxisScale::Symlog(lt) => {
                let mut ts = vec![0.0];
                let mut p = lt;
                for _ in 0..8 {
                    if p <= ymax * 1.05 {
                        ts.push(p);
                    }
                    if -p >= ymin * 1.05 {
                        ts.push(-p);
                    }
                    p *= 10.0;
                }
                ts.retain(|&v| v >= ymin - 1e-9 && v <= ymax + 1e-9);
                ts.sort_by(|a, b| a.total_cmp(b));
                ts
            }
            _ => Vec::new(),
        };
        for v in ticks {
            let y = map_y_px_scaled(v, ymin, ymax, y0, ph, y_scale, None);
            out.push_str(&format!(
                r#"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{}" stroke-width="0.8" stroke-dasharray="3,3"/>"#,
                x0 + pw, theme.grid
            ));
            out.push('\n');
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="{}">{}</text>"#,
                x0 - 6.0, y + 3.5, theme.muted, fmt_tick_with(v, step, y_fmt)
            ));
            out.push('\n');
        }
        out.push_str(&format!(
            r#"  <line x1="{x0:.1}" y1="{y0:.1}" x2="{x0:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
"#,
            y0 + ph, theme.spine, y0 + ph, x0 + pw, y0 + ph, theme.spine
        ));
        if !x_label.is_empty() {
            let x_lbl_y = if rotated_x {
                y0 + ph + 56.0
            } else {
                y0 + ph + 36.0
            };
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{x_lbl_y:.1}" text-anchor="middle" font-size="11" font-weight="600" fill="{}">{}</text>"#,
                x0 + pw / 2.0, theme.text, format_math_svg(x_label)
            ));
            out.push('\n');
        }
        if !y_label.is_empty() {
            draw_rotated_y_label(out, x0, y0, ph, y_label, theme);
        }
        return;
    }
    if y_fmt != TickFmt::Auto && broken_y.is_none() && y_scale == AxisScale::Linear {
        let span = (ymax - ymin).max(1e-9);
        let n_ticks = ((span / step).round() as usize).clamp(1, 8);
        for k in 0..=n_ticks {
            let v = ymin + k as f64 * step;
            if v > ymax + step * 0.05 {
                break;
            }
            let y = y0 + ph - ((v - ymin) / span).clamp(0.0, 1.0) * ph;
            if k > 0 {
                out.push_str(&format!(
                    r#"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{}" stroke-width="0.8" stroke-dasharray="3,3"/>"#,
                    x0 + pw, theme.grid
                ));
                out.push('\n');
            }
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="{}">{}</text>"#,
                x0 - 6.0, y + 3.5, theme.muted, fmt_tick_with(v, step, y_fmt)
            ));
            out.push('\n');
        }
        out.push_str(&format!(
            r#"  <line x1="{x0:.1}" y1="{y0:.1}" x2="{x0:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
"#,
            y0 + ph, theme.spine, y0 + ph, x0 + pw, y0 + ph, theme.spine
        ));
        if !x_label.is_empty() {
            let x_lbl_y = if rotated_x {
                y0 + ph + 56.0
            } else {
                y0 + ph + 36.0
            };
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{x_lbl_y:.1}" text-anchor="middle" font-size="11" font-weight="600" fill="{}">{}</text>"#,
                x0 + pw / 2.0, theme.text, format_math_svg(x_label)
            ));
            out.push('\n');
        }
        if !y_label.is_empty() {
            draw_rotated_y_label(out, x0, y0, ph, y_label, theme);
        }
        return;
    }
    draw_std_axes(
        out,
        x0,
        y0,
        pw,
        ph,
        x_label,
        y_label,
        ymin,
        ymax,
        step,
        y_scale == AxisScale::Log10,
        broken_y,
        theme,
        rotated_x,
    );
}

#[allow(clippy::too_many_arguments)]
fn draw_x_ticks_scaled(
    out: &mut String,
    x0: f64,
    y_axis: f64,
    pw: f64,
    xmin: f64,
    xmax: f64,
    step: f64,
    x_scale: AxisScale,
    x_fmt: TickFmt,
    theme: &ThemeTokens,
) {
    if x_scale == AxisScale::Log10 && x_fmt == TickFmt::Auto {
        draw_x_ticks(out, x0, y_axis, pw, xmin, xmax, step, true, theme);
        return;
    }
    if matches!(
        x_scale,
        AxisScale::Symlog(_) | AxisScale::Logit | AxisScale::Log2
    ) {
        let ticks: Vec<f64> = match x_scale {
            AxisScale::Logit => [0.01, 0.1, 0.5, 0.9, 0.99]
                .into_iter()
                .filter(|&v| v >= xmin - 1e-6 && v <= xmax + 1e-6)
                .collect(),
            AxisScale::Log2 => {
                let e_lo = xmin.max(1e-9).log2().floor() as i32;
                let e_hi = xmax.max(1e-8).log2().ceil() as i32;
                (e_lo..=e_hi.min(e_lo + 8))
                    .map(|e| 2.0_f64.powi(e))
                    .collect()
            }
            AxisScale::Symlog(lt) => {
                let mut ts = vec![0.0];
                let mut p = lt;
                for _ in 0..7 {
                    if p <= xmax * 1.05 {
                        ts.push(p);
                    }
                    if -p >= xmin * 1.05 {
                        ts.push(-p);
                    }
                    p *= 10.0;
                }
                ts.retain(|&v| v >= xmin - 1e-9 && v <= xmax + 1e-9);
                ts.sort_by(|a, b| a.total_cmp(b));
                ts
            }
            _ => Vec::new(),
        };
        for v in ticks {
            let x = x0 + map_val_scaled(v, xmin, xmax, x_scale) * pw;
            out.push_str(&format!(
                r#"  <text x="{x:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="{}">{}</text>"#,
                y_axis + 14.0, theme.muted, fmt_tick_with(v, step, x_fmt)
            ));
            out.push('\n');
        }
        return;
    }
    let span = (xmax - xmin).max(1e-9);
    let n_ticks = if x_fmt == TickFmt::Date {
        4usize
    } else {
        ((span / step).round() as usize).clamp(1, 8)
    };
    let eff_step = if x_fmt == TickFmt::Date {
        span / n_ticks as f64
    } else {
        step
    };
    for k in 0..=n_ticks {
        let v = xmin + k as f64 * eff_step;
        if v > xmax + eff_step * 0.05 {
            break;
        }
        let x = x0 + ((v - xmin) / span).clamp(0.0, 1.0) * pw;
        out.push_str(&format!(
            r#"  <text x="{x:.1}" y="{:.1}" text-anchor="middle" font-size="9.0" fill="{}">{}</text>"#,
            y_axis + 14.0, theme.muted, fmt_tick_with(v, eff_step, x_fmt)
        ));
        out.push('\n');
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_std_axes(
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
    log_y: bool,
    broken_y: Option<(f64, f64)>,
    theme: &ThemeTokens,
    rotated_x: bool,
) {
    if let Some((b_lo, b_hi)) = broken_y {
        if b_lo > ymin && b_hi < ymax && b_hi > b_lo {
            let gap = 10.0;
            let top_h = (ph - gap) * 0.44;
            // Lower ticks
            let (llo, _lhi, lstep) = nice_range(ymin, b_lo, 4);
            for k in 0..=4 {
                let v = llo + k as f64 * lstep;
                if v > b_lo + lstep * 0.05 {
                    break;
                }
                let y = map_y_px(v, ymin, ymax, y0, ph, false, broken_y);
                out.push_str(&format!(
                    r#"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{}" stroke-width="0.8" stroke-dasharray="3,3"/>"#,
                    x0 + pw, theme.grid
                ));
                out.push('\n');
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="{}">{}</text>"#,
                    x0 - 6.0, y + 3.5, theme.muted, fmt_tick(v, lstep)
                ));
                out.push('\n');
            }
            // Upper ticks
            let (ulo, _uhi, ustep) = nice_range(b_hi, ymax, 3);
            for k in 0..=3 {
                let v = ulo + k as f64 * ustep;
                if v > ymax + ustep * 0.05 {
                    break;
                }
                let y = map_y_px(v, ymin, ymax, y0, ph, false, broken_y);
                out.push_str(&format!(
                    r#"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{}" stroke-width="0.8" stroke-dasharray="3,3"/>"#,
                    x0 + pw, theme.grid
                ));
                out.push('\n');
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="{}">{}</text>"#,
                    x0 - 6.0, y + 3.5, theme.muted, fmt_tick(v, ustep)
                ));
                out.push('\n');
            }
            // Diagonal axis break marks `//`
            let by_top = y0 + top_h;
            let by_bot = y0 + top_h + gap;
            out.push_str(&format!(
                r#"  <line x1="{x0:.1}" y1="{y0:.1}" x2="{x0:.1}" y2="{by_top:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{x0:.1}" y1="{by_bot:.1}" x2="{x0:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.6"/>
  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.6"/>
  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
"#,
                theme.spine,
                y0 + ph, theme.spine,
                x0 - 5.0, by_top + 3.0, x0 + 5.0, by_top - 3.0, theme.spine,
                x0 - 5.0, by_bot + 3.0, x0 + 5.0, by_bot - 3.0, theme.spine,
                y0 + ph, x0 + pw, y0 + ph, theme.spine,
            ));
        } else {
            draw_std_axes(
                out, x0, y0, pw, ph, x_label, y_label, ymin, ymax, step, log_y, None, theme,
                rotated_x,
            );
            return;
        }
    } else if log_y {
        let e_lo = ymin.max(1e-12).log10().floor() as i32;
        let e_hi = ymax.max(1e-11).log10().ceil() as i32;
        for exp in e_lo..=e_hi.min(e_lo + 10) {
            let v = 10.0_f64.powi(exp);
            let y = map_y_px(
                v,
                10.0_f64.powi(e_lo),
                10.0_f64.powi(e_hi),
                y0,
                ph,
                true,
                None,
            );
            out.push_str(&format!(
                r#"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{}" stroke-width="0.8" stroke-dasharray="3,3"/>"#,
                x0 + pw, theme.grid
            ));
            out.push('\n');
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.0" fill="{}">10{}</text>"#,
                x0 - 6.0, y + 3.5, theme.muted, to_unicode_sup_i32(exp)
            ));
            out.push('\n');
        }
        out.push_str(&format!(
            r#"  <line x1="{x0:.1}" y1="{y0:.1}" x2="{x0:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
"#,
            y0 + ph, theme.spine, y0 + ph, x0 + pw, y0 + ph, theme.spine
        ));
    } else {
        let span = (ymax - ymin).max(1e-9);
        let t0 = ((ymin - step * 1e-6) / step).ceil() * step;
        let mut k = 0usize;
        loop {
            let mut v = t0 + k as f64 * step;
            if v.abs() < step * 1e-6 {
                v = 0.0;
            }
            if v > ymax + step * 1e-4 || k > 12 {
                break;
            }
            let y = y0 + ph - ((v - ymin) / span).clamp(0.0, 1.0) * ph;
            if (y - (y0 + ph)).abs() > 1.5 {
                out.push_str(&format!(
                    r#"  <line x1="{x0:.1}" y1="{y:.1}" x2="{:.1}" y2="{y:.1}" stroke="{}" stroke-width="0.8" stroke-dasharray="3,3"/>"#,
                    x0 + pw, theme.grid
                ));
                out.push('\n');
            }
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="{}">{}</text>"#,
                x0 - 6.0, y + 3.5, theme.muted, fmt_tick(v, step)
            ));
            out.push('\n');
            k += 1;
        }
        out.push_str(&format!(
            r#"  <line x1="{x0:.1}" y1="{y0:.1}" x2="{x0:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{x0:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
"#,
            y0 + ph, theme.spine, y0 + ph, x0 + pw, y0 + ph, theme.spine
        ));
    }

    if !x_label.is_empty() {
        let x_lbl_y = if rotated_x {
            y0 + ph + 56.0
        } else {
            y0 + ph + 36.0
        };
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{x_lbl_y:.1}" text-anchor="middle" font-size="11" font-weight="600" fill="{}">{}</text>"#,
            x0 + pw / 2.0, theme.text, format_math_svg(x_label)
        ));
        out.push('\n');
    }
    if !y_label.is_empty() {
        draw_rotated_y_label(out, x0, y0, ph, y_label, theme);
    }
}

fn draw_rotated_y_label(
    out: &mut String,
    x0: f64,
    y0: f64,
    ph: f64,
    y_label: &str,
    theme: &ThemeTokens,
) {
    let lines: Vec<&str> = y_label.split('\n').collect();
    let cy = y0 + ph / 2.0;
    if lines.len() <= 1 {
        let lx = x0 - 46.0;
        out.push_str(&format!(
            r#"  <text x="{lx:.1}" y="{cy:.1}" text-anchor="middle" font-size="10.5" font-weight="600" fill="{}" transform="rotate(-90 {lx:.1} {cy:.1})">{}</text>"#,
            theme.text,
            format_math_svg(y_label)
        ));
        out.push('\n');
    } else {
        let step = 12.0;
        let base_x = (x0 - 46.0) - (lines.len() as f64 - 1.0) * step * 0.5;
        for (li, ln) in lines.iter().enumerate() {
            let lx = (base_x + li as f64 * step).max(11.0);
            out.push_str(&format!(
                r#"  <text x="{lx:.1}" y="{cy:.1}" text-anchor="middle" font-size="9.6" font-weight="600" fill="{}" transform="rotate(-90 {lx:.1} {cy:.1})">{}</text>"#,
                theme.text,
                format_math_svg(ln)
            ));
            out.push('\n');
        }
    }
}

fn to_unicode_sup_i32(exp: i32) -> String {
    let s = exp.to_string();
    let mut out = String::with_capacity(s.len() * 3);
    for ch in s.chars() {
        out.push(match ch {
            '-' => '⁻',
            '+' => '⁺',
            '0' => '⁰',
            '1' => '¹',
            '2' => '²',
            '3' => '³',
            '4' => '⁴',
            '5' => '⁵',
            '6' => '⁶',
            '7' => '⁷',
            '8' => '⁸',
            '9' => '⁹',
            other => other,
        });
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn draw_x_ticks(
    out: &mut String,
    x0: f64,
    y_axis: f64,
    pw: f64,
    xmin: f64,
    xmax: f64,
    step: f64,
    log_x: bool,
    theme: &ThemeTokens,
) {
    if log_x {
        let e_lo = xmin.max(1e-12).log10().floor() as i32;
        let e_hi = xmax.max(1e-11).log10().ceil() as i32;
        for exp in e_lo..=e_hi.min(e_lo + 10) {
            let v = 10.0_f64.powi(exp);
            let f = map_val(v, 10.0_f64.powi(e_lo), 10.0_f64.powi(e_hi), true);
            let x = x0 + f * pw;
            out.push_str(&format!(
                r#"  <text x="{x:.1}" y="{:.1}" text-anchor="middle" font-size="9.0" fill="{}">10{}</text>"#,
                y_axis + 14.0, theme.muted, to_unicode_sup_i32(exp)
            ));
            out.push('\n');
        }
        return;
    }
    let span = (xmax - xmin).max(1e-9);
    let t0 = ((xmin - step * 1e-6) / step).ceil() * step;
    let mut k = 0usize;
    loop {
        let mut v = t0 + k as f64 * step;
        if v.abs() < step * 1e-6 {
            v = 0.0;
        }
        if v > xmax + step * 1e-4 || k > 12 {
            break;
        }
        let x = x0 + ((v - xmin) / span).clamp(0.0, 1.0) * pw;
        out.push_str(&format!(
            r#"  <text x="{x:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="{}">{}</text>"#,
            y_axis + 14.0, theme.muted, fmt_tick(v, step)
        ));
        out.push('\n');
        k += 1;
    }
}

/// Applies universal composable scientific overlays on ANY 2D Cartesian chart:
/// shaded regions, confidence bands, symmetric/asymmetric error bars, OLS trendlines (+ R²/eq),
/// secondary Y-axis, horizontal/vertical/diagonal reference lines, significance brackets,
/// `n=` sample-size badges, auto-repelled annotations with leader lines, and `inset_zoom` boxes.
#[allow(clippy::too_many_arguments)]
fn draw_shaded_regions_background(
    out: &mut String,
    val: &JsonValue,
    x0: f64,
    y0: f64,
    pw: f64,
    ph: f64,
    xmin: f64,
    xmax: f64,
    ymin: f64,
    ymax: f64,
    log_x: bool,
    log_y: bool,
    broken_y: Option<(f64, f64)>,
) {
    let x_scale = parse_axis_scale(val, "x_scale", log_x);
    let y_scale = parse_axis_scale(val, "y_scale", log_y);
    let map_x = |v: f64| x0 + map_val_scaled(v, xmin, xmax, x_scale) * pw;
    let map_y = |v: f64| map_y_px_scaled(v, ymin, ymax, y0, ph, y_scale, broken_y);
    if let Some(regs) = val.get("shaded_regions").and_then(JsonValue::as_array) {
        for r in regs {
            let axis = j_str(r, "axis").to_ascii_lowercase();
            let lo = j_f64(r, "min", f64::NAN).unwrap_or(f64::NAN);
            let hi = j_f64(r, "max", f64::NAN).unwrap_or(f64::NAN);
            if !lo.is_finite() || !hi.is_finite() {
                continue;
            }
            let col = r
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#10B981");
            let alpha = j_f64(r, "alpha", 0.12).unwrap_or(0.12).clamp(0.03, 0.35);
            if axis == "x" {
                let px1 = map_x(lo).min(map_x(hi));
                let px2 = map_x(lo).max(map_x(hi));
                out.push_str(&format!(
                    r#"  <rect x="{px1:.1}" y="{y0:.1}" width="{:.1}" height="{ph:.1}" fill="{col}" fill-opacity="{alpha:.2}"/>"#,
                    (px2 - px1).max(1.0)
                ));
                out.push('\n');
            } else {
                let py1 = map_y(hi).min(map_y(lo));
                let py2 = map_y(hi).max(map_y(lo));
                out.push_str(&format!(
                    r#"  <rect x="{x0:.1}" y="{py1:.1}" width="{pw:.1}" height="{:.1}" fill="{col}" fill-opacity="{alpha:.2}"/>"#,
                    (py2 - py1).max(1.0)
                ));
                out.push('\n');
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_overlays(
    out: &mut String,
    val: &JsonValue,
    x0: f64,
    y0: f64,
    pw: f64,
    ph: f64,
    xmin: f64,
    xmax: f64,
    ymin: f64,
    ymax: f64,
    log_x: bool,
    log_y: bool,
    broken_y: Option<(f64, f64)>,
    theme: &ThemeTokens,
    pal: &[&str],
) {
    let x_scale = parse_axis_scale(val, "x_scale", log_x);
    let y_scale = parse_axis_scale(val, "y_scale", log_y);
    let map_x = |v: f64| x0 + map_val_scaled(v, xmin, xmax, x_scale) * pw;
    let map_y = |v: f64| map_y_px_scaled(v, ymin, ymax, y0, ph, y_scale, broken_y);

    // 0a. Optional text labels for shaded regions (rectangles are drawn behind data via draw_shaded_regions_background)
    if let Some(regs) = val.get("shaded_regions").and_then(JsonValue::as_array) {
        for r in regs {
            let lbl = j_str(r, "label");
            if lbl.is_empty() {
                continue;
            }
            let axis = j_str(r, "axis").to_ascii_lowercase();
            let lo = j_f64(r, "min", f64::NAN).unwrap_or(f64::NAN);
            let hi = j_f64(r, "max", f64::NAN).unwrap_or(f64::NAN);
            if !lo.is_finite() || !hi.is_finite() {
                continue;
            }
            let col = if let Some(lc) = r.get("label_color").and_then(JsonValue::as_str) {
                lc
            } else {
                let raw = r
                    .get("color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#10B981");
                // Guard against near-white pastel fill colors being reused as invisible text
                let is_pale = raw.len() == 7
                    && raw.starts_with('#')
                    && u8::from_str_radix(&raw[1..3], 16).unwrap_or(0) > 205
                    && u8::from_str_radix(&raw[3..5], 16).unwrap_or(0) > 205
                    && u8::from_str_radix(&raw[5..7], 16).unwrap_or(0) > 205;
                if is_pale {
                    "#334155"
                } else {
                    raw
                }
            };
            if axis == "x" {
                let px1 = map_x(lo).min(map_x(hi));
                let px2 = map_x(lo).max(map_x(hi));
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" font-weight="600" fill="{col}">{}</text>"#,
                    (px1 + px2) * 0.5, y0 + 12.0, format_math_svg(&lbl)
                ));
                out.push('\n');
            } else {
                let py1 = map_y(hi).min(map_y(lo));
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.5" font-weight="600" fill="{col}">{}</text>"#,
                    x0 + pw - 5.0, py1 + 11.0, format_math_svg(&lbl)
                ));
                out.push('\n');
            }
        }
    }

    // 0b. Confidence bands (`confidence_bands: [{ x, y_low, y_high, color?, alpha? }]`)
    if let Some(bands) = val.get("confidence_bands").and_then(JsonValue::as_array) {
        for (bi, b) in bands.iter().enumerate() {
            let ylo = match j_f64_vec(b, "y_low").or_else(|_| j_f64_vec(b, "low")) {
                Ok(v) if !v.is_empty() => v,
                _ => continue,
            };
            let yhi = match j_f64_vec(b, "y_high").or_else(|_| j_f64_vec(b, "high")) {
                Ok(v) if v.len() == ylo.len() => v,
                _ => continue,
            };
            let xs = j_x_vec_flexible(b, "x")
                .map(|(v, _)| v)
                .ok()
                .filter(|v| v.len() == ylo.len())
                .unwrap_or_else(|| (0..ylo.len()).map(|i| i as f64).collect());
            let col = b
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or(pal[bi % pal.len()]);
            let alpha = j_f64(b, "alpha", 0.20).unwrap_or(0.20).clamp(0.04, 0.7);
            let mut poly: Vec<String> = xs
                .iter()
                .zip(yhi.iter())
                .map(|(&xv, &yv)| format!("{:.1},{:.1}", map_x(xv), map_y(yv)))
                .collect();
            for (&xv, &yv) in xs.iter().zip(ylo.iter()).rev() {
                poly.push(format!("{:.1},{:.1}", map_x(xv), map_y(yv)));
            }
            out.push_str(&format!(
                r#"  <polygon points="{}" fill="{col}" fill-opacity="{alpha:.2}" stroke="none"/>"#,
                poly.join(" ")
            ));
            out.push('\n');
        }
    }

    // 0c. Standalone asymmetric/symmetric error bars (`error_bars: [{ x, y, yerr?, yerr_low?, yerr_high?, xerr?, color? }]`)
    if let Some(ebs) = val.get("error_bars").and_then(JsonValue::as_array) {
        for eb in ebs {
            if eb.as_object().is_none() {
                continue;
            }
            let xv = j_f64(eb, "x", f64::NAN).unwrap_or(f64::NAN);
            let yv = j_f64(eb, "y", f64::NAN).unwrap_or(f64::NAN);
            if !xv.is_finite() || !yv.is_finite() {
                continue;
            }
            let col = eb
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or(theme.text);
            let ysym = j_f64(eb, "yerr", 0.0).unwrap_or(0.0).abs();
            let ylo = j_f64(eb, "yerr_low", ysym).unwrap_or(ysym).abs();
            let yhi = j_f64(eb, "yerr_high", ysym).unwrap_or(ysym).abs();
            let xsym = j_f64(eb, "xerr", 0.0).unwrap_or(0.0).abs();
            let xlo = j_f64(eb, "xerr_low", xsym).unwrap_or(xsym).abs();
            let xhi = j_f64(eb, "xerr_high", xsym).unwrap_or(xsym).abs();
            let px = map_x(xv);
            let py = map_y(yv);
            if ylo > 0.0 || yhi > 0.0 {
                let yt = map_y(yv + yhi);
                let yb = map_y(yv - ylo);
                out.push_str(&format!(
                    r#"  <line x1="{px:.1}" y1="{yt:.1}" x2="{px:.1}" y2="{yb:.1}" stroke="{col}" stroke-width="1.2"/>
  <line x1="{:.1}" y1="{yt:.1}" x2="{:.1}" y2="{yt:.1}" stroke="{col}" stroke-width="1.2"/>
  <line x1="{:.1}" y1="{yb:.1}" x2="{:.1}" y2="{yb:.1}" stroke="{col}" stroke-width="1.2"/>
"#,
                    px - 3.5, px + 3.5, px - 3.5, px + 3.5
                ));
            }
            if xlo > 0.0 || xhi > 0.0 {
                let xl = map_x(xv - xlo);
                let xr = map_x(xv + xhi);
                out.push_str(&format!(
                    r#"  <line x1="{xl:.1}" y1="{py:.1}" x2="{xr:.1}" y2="{py:.1}" stroke="{col}" stroke-width="1.2"/>
  <line x1="{xl:.1}" y1="{:.1}" x2="{xl:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.2"/>
  <line x1="{xr:.1}" y1="{:.1}" x2="{xr:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.2"/>
"#,
                    py - 3.0, py + 3.0, py - 3.0, py + 3.0
                ));
            }
        }
    }

    // 0d. OLS Trendlines (`trendlines: [{ x?, y?, series_index?, color?, show_eq?, show_r2? }]` or `"trendline": true`)
    type TrendItem = (Vec<f64>, Vec<f64>, String, bool, bool);
    let mut trend_items: Vec<TrendItem> = Vec::new();
    if let Some(trs) = val.get("trendlines").and_then(JsonValue::as_array) {
        let s_arr = val.get("series").and_then(JsonValue::as_array);
        for (ti, t) in trs.iter().enumerate() {
            let resolved =
                if let (Ok((tx, _)), Ok(ty)) = (j_x_vec_flexible(t, "x"), j_f64_vec(t, "y")) {
                    Some((tx, ty))
                } else if let Some(arr) = s_arr {
                    let sidx = t
                        .get("series_index")
                        .and_then(JsonValue::as_f64)
                        .map(|v| v.max(0.0) as usize)
                        .unwrap_or(0);
                    arr.get(sidx).and_then(|s| {
                        let ty = j_f64_vec(s, "y").or_else(|_| j_f64_vec(s, "values")).ok()?;
                        let tx = j_x_vec_flexible(s, "x")
                            .map(|(v, _)| v)
                            .ok()
                            .filter(|v| v.len() == ty.len())
                            .unwrap_or_else(|| (0..ty.len()).map(|i| i as f64).collect());
                        Some((tx, ty))
                    })
                } else {
                    None
                };
            if let Some((tx, ty)) = resolved {
                if tx.len() >= 2 && tx.len() == ty.len() {
                    let col = t
                        .get("color")
                        .and_then(JsonValue::as_str)
                        .unwrap_or(pal[(ti + 1) % pal.len()])
                        .to_string();
                    let show_eq = t
                        .get("show_eq")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true);
                    let show_r2 = t
                        .get("show_r2")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true);
                    trend_items.push((tx, ty, col, show_eq, show_r2));
                }
            }
        }
    } else if val
        .get("trendline")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
    {
        if let Some(s0) = val
            .get("series")
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
        {
            if let Ok(ty) = j_f64_vec(s0, "y").or_else(|_| j_f64_vec(s0, "values")) {
                let tx = j_x_vec_flexible(s0, "x")
                    .map(|(v, _)| v)
                    .ok()
                    .filter(|v| v.len() == ty.len())
                    .unwrap_or_else(|| (0..ty.len()).map(|i| i as f64).collect());
                if tx.len() >= 2 {
                    trend_items.push((tx, ty, "#D55E00".into(), true, true));
                }
            }
        }
    }
    for (ti, (tx, ty, col, show_eq, show_r2)) in trend_items.iter().enumerate() {
        let n = tx.len() as f64;
        let mx = tx.iter().sum::<f64>() / n;
        let my = ty.iter().sum::<f64>() / n;
        let sxx: f64 = tx.iter().map(|&x| (x - mx).powi(2)).sum();
        let syy: f64 = ty.iter().map(|&y| (y - my).powi(2)).sum();
        let sxy: f64 = tx
            .iter()
            .zip(ty.iter())
            .map(|(&x, &y)| (x - mx) * (y - my))
            .sum();
        if sxx > 1e-12 {
            let slope = sxy / sxx;
            let intercept = my - slope * mx;
            let r2 = if syy > 1e-12 {
                (sxy * sxy) / (sxx * syy)
            } else {
                1.0
            };
            let x_a = tx.iter().copied().fold(f64::INFINITY, f64::min);
            let x_b = tx.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let px1 = map_x(x_a);
            let py1 = map_y(slope * x_a + intercept);
            let px2 = map_x(x_b);
            let py2 = map_y(slope * x_b + intercept);
            out.push_str(&format!(
                r#"  <line x1="{px1:.1}" y1="{py1:.1}" x2="{px2:.1}" y2="{py2:.1}" stroke="{col}" stroke-width="1.8" stroke-dasharray="6,3"/>"#
            ));
            out.push('\n');
            if *show_eq || *show_r2 {
                let eq = if *show_eq && *show_r2 {
                    format!("y = {slope:.2}x + {intercept:.2} (R² = {r2:.3})")
                } else if *show_r2 {
                    format!("R² = {r2:.3}")
                } else {
                    format!("y = {slope:.2}x + {intercept:.2}")
                };
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="start" font-size="9" font-weight="600" fill="{col}">{}</text>"#,
                    x0 + 8.0, y0 + 14.0 + ti as f64 * 13.0, xml_escape(&eq)
                ));
                out.push('\n');
            }
        }
    }

    // 1. Secondary Y-axis overlay (`secondary_y: { name, x?, y/values, color? }`)
    if let Some(sec) = val.get("secondary_y") {
        if let Ok(sy) = j_f64_vec(sec, "y").or_else(|_| j_f64_vec(sec, "values")) {
            if !sy.is_empty() {
                let sx = j_f64_vec(sec, "x")
                    .ok()
                    .filter(|v| v.len() == sy.len())
                    .unwrap_or_else(|| (0..sy.len()).map(|i| i as f64).collect());
                let (slo, shi, sstep) = nice_range(
                    sy.iter().copied().fold(f64::INFINITY, f64::min),
                    sy.iter().copied().fold(f64::NEG_INFINITY, f64::max),
                    5,
                );
                let col = sec
                    .get("color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(pal[3 % pal.len()]);
                let rx = x0 + pw;
                out.push_str(&format!(
                    r#"  <line x1="{rx:.1}" y1="{y0:.1}" x2="{rx:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.3"/>"#,
                    y0 + ph
                ));
                out.push('\n');
                let sspan = (shi - slo).max(1e-9);
                let n_t = ((sspan / sstep).round() as usize).clamp(1, 6);
                for k in 0..=n_t {
                    let v = slo + k as f64 * sstep;
                    let y = y0 + ph - ((v - slo) / sspan).clamp(0.0, 1.0) * ph;
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" text-anchor="start" font-size="9" fill="{col}">{}</text>"#,
                        rx + 5.0, y + 3.2, fmt_tick(v, sstep)
                    ));
                    out.push('\n');
                }
                let sec_lbl = j_str(val, "secondary_y_label");
                if !sec_lbl.is_empty() {
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" font-weight="600" fill="{col}" transform="rotate(90 {:.1} {:.1})">{}</text>"#,
                        rx + 38.0, y0 + ph / 2.0, rx + 38.0, y0 + ph / 2.0, format_math_svg(&sec_lbl)
                    ));
                    out.push('\n');
                }
                let mut pts = Vec::with_capacity(sy.len());
                let sxmin = sx.iter().copied().fold(f64::INFINITY, f64::min);
                let sxmax = sx.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                for (&xv, &yv) in sx.iter().zip(sy.iter()) {
                    let fx = if (sxmax - sxmin).abs() < 1e-9 {
                        0.5
                    } else {
                        ((xv - sxmin) / (sxmax - sxmin)).clamp(0.0, 1.0)
                    };
                    let fy = ((yv - slo) / sspan).clamp(0.0, 1.0);
                    let px = x0 + fx * pw;
                    let py = y0 + ph - fy * ph;
                    pts.push(format!("{px:.1},{py:.1}"));
                    out.push_str(&format!(
                        r#"  <circle cx="{px:.1}" cy="{py:.1}" r="3.2" fill="{col}" stroke="{}" stroke-width="0.9"/>"#,
                        theme.bg
                    ));
                    out.push('\n');
                }
                if pts.len() >= 2 {
                    out.push_str(&format!(
                        r#"  <polyline fill="none" stroke="{col}" stroke-width="2" stroke-dasharray="5,3" points="{}"/>"#,
                        pts.join(" ")
                    ));
                    out.push('\n');
                }
            }
        }
    }

    // 2. Reference lines (`reference_lines: [{ axis: "x"|"y"|"diag", value?, slope?, intercept?, linestyle?, label?, color? }]`)
    if let Some(refs) = val.get("reference_lines").and_then(JsonValue::as_array) {
        for r in refs {
            let axis = j_str(r, "axis").to_ascii_lowercase();
            let col = r
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#DC2626");
            let dash = {
                let ls = j_str(r, "linestyle");
                if ls.is_empty() {
                    "5,4"
                } else {
                    linestyle_dasharray(&ls)
                }
            };
            let dash_attr = if dash.is_empty() {
                String::new()
            } else {
                format!(r#" stroke-dasharray="{dash}""#)
            };
            let lbl = j_str(r, "label");
            if axis == "diag" || axis == "diagonal" || axis == "identity" {
                let slope = j_f64(r, "slope", 1.0).unwrap_or(1.0);
                let intercept = j_f64(r, "intercept", 0.0).unwrap_or(0.0);
                let px1 = map_x(xmin);
                let py1 = map_y((slope * xmin + intercept).clamp(ymin, ymax));
                let px2 = map_x(xmax);
                let py2 = map_y((slope * xmax + intercept).clamp(ymin, ymax));
                out.push_str(&format!(
                    r#"  <line x1="{px1:.1}" y1="{py1:.1}" x2="{px2:.1}" y2="{py2:.1}" stroke="{col}" stroke-width="1.3"{dash_attr}/>"#
                ));
                out.push('\n');
                if !lbl.is_empty() {
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9" font-weight="600" fill="{col}">{}</text>"#,
                        px2 - 4.0, py2 + 11.0, format_math_svg(&lbl)
                    ));
                    out.push('\n');
                }
                continue;
            }
            let rv = match j_f64(r, "value", f64::NAN) {
                Ok(v) if v.is_finite() => v,
                _ => continue,
            };
            if axis == "x" {
                let px = map_x(rv);
                out.push_str(&format!(
                    r#"  <line x1="{px:.1}" y1="{y0:.1}" x2="{px:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.3"{dash_attr}/>"#,
                    y0 + ph
                ));
                out.push('\n');
                if !lbl.is_empty() {
                    let lw_est = lbl.chars().count() as f64 * 5.2 + 8.0;
                    let lx = (px + 4.0).min(x0 + pw - lw_est - 2.0);
                    let ly = y0 + 13.0;
                    out.push_str(&format!(
                        r#"  <rect x="{:.1}" y="{:.1}" width="{lw_est:.1}" height="13.0" rx="2.5" fill="{}" fill-opacity="0.90"/>"#,
                        lx - 3.0, ly - 10.0, theme.bg
                    ));
                    out.push('\n');
                    out.push_str(&format!(
                        r#"  <text x="{lx:.1}" y="{ly:.1}" font-size="8.8" font-weight="600" fill="{col}">{}</text>"#,
                        format_math_svg(&lbl)
                    ));
                    out.push('\n');
                }
            } else {
                let py = map_y(rv);
                out.push_str(&format!(
                    r#"  <line x1="{x0:.1}" y1="{py:.1}" x2="{:.1}" y2="{py:.1}" stroke="{col}" stroke-width="1.3"{dash_attr}/>"#,
                    x0 + pw
                ));
                out.push('\n');
                if !lbl.is_empty() {
                    let lw_est = lbl.chars().count() as f64 * 5.2 + 8.0;
                    let rx = x0 + pw - 4.0;
                    let ly = (py - 4.0).max(y0 + 12.0);
                    out.push_str(&format!(
                        r#"  <rect x="{:.1}" y="{:.1}" width="{lw_est:.1}" height="13.0" rx="2.5" fill="{}" fill-opacity="0.90"/>"#,
                        rx - lw_est + 3.0, ly - 10.0, theme.bg
                    ));
                    out.push('\n');
                    out.push_str(&format!(
                        r#"  <text x="{rx:.1}" y="{ly:.1}" text-anchor="end" font-size="8.8" font-weight="600" fill="{col}">{}</text>"#,
                        format_math_svg(&lbl)
                    ));
                    out.push('\n');
                }
            }
        }
    }

    // 3. Significance brackets (`significance_brackets: [{ x1, x2, y, label }]`)
    if let Some(brs) = val
        .get("significance_brackets")
        .and_then(JsonValue::as_array)
    {
        for (bi, b) in brs.iter().enumerate() {
            let x1v = j_f64(b, "x1", 0.0).unwrap_or(0.0);
            let x2v = j_f64(b, "x2", 1.0).unwrap_or(1.0);
            let yv = j_f64(b, "y", ymax * 0.92).unwrap_or(ymax * 0.92);
            let lbl = j_str(b, "label");
            let px1 = map_x(x1v);
            let px2 = map_x(x2v);
            let py = (map_y(yv) - bi as f64 * 12.0).max(y0 + 8.0);
            let tick = 5.0;
            out.push_str(&format!(
                r#"  <path d="M {px1:.1} {:.1} L {px1:.1} {py:.1} L {px2:.1} {py:.1} L {px2:.1} {:.1}" fill="none" stroke="{}" stroke-width="1.2"/>"#,
                py + tick, py + tick, theme.text
            ));
            out.push('\n');
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="700" fill="{}">{}</text>"#,
                (px1 + px2) * 0.5, py - 3.0, theme.text, format_math_svg(&lbl)
            ));
            out.push('\n');
        }
    }

    // 3b. Sample-size `n=` badges (`n_badges: [{ x, y?, n|label }]` or `["n=90", "n=505"]`)
    if let Some(badges) = val.get("n_badges").and_then(JsonValue::as_array) {
        let nb = badges.len().max(1);
        for (bi, b) in badges.iter().enumerate() {
            let (px, py, txt) = if let Some(s) = b.as_str() {
                let cx = x0 + (bi as f64 + 0.5) * (pw / nb as f64);
                (cx, y0 + ph - 6.0, s.to_string())
            } else {
                let xv = j_f64(b, "x", bi as f64).unwrap_or(bi as f64);
                let yv = j_f64(b, "y", ymin).unwrap_or(ymin);
                let lbl = j_str(b, "label").if_empty_then(|| {
                    b.get("n")
                        .and_then(JsonValue::as_u64)
                        .map(|n| format!("n={n}"))
                        .unwrap_or_default()
                });
                (
                    map_x(xv),
                    (map_y(yv) - 6.0).clamp(y0 + 10.0, y0 + ph - 4.0),
                    lbl,
                )
            };
            if txt.is_empty() {
                continue;
            }
            let bw = (txt.chars().count() as f64 * 5.2 + 8.0).max(26.0);
            out.push_str(&format!(
                r#"  <rect x="{:.1}" y="{:.1}" width="{bw:.1}" height="13" rx="3" fill="{}" fill-opacity="0.88" stroke="{}" stroke-width="0.6"/>
  <text x="{px:.1}" y="{:.1}" text-anchor="middle" font-size="8.2" font-weight="600" fill="{}">{}</text>
"#,
                px - bw * 0.5, py - 10.0, theme.surface, theme.grid, py - 1.0, theme.muted, xml_escape(&txt)
            ));
        }
    }

    // 4. Text annotations: explicit positioned/boxed callouts + auto-repelled leader annotations
    if let Some(anns) = val.get("annotations").and_then(JsonValue::as_array) {
        let mut nodes: Vec<(f64, f64, f64, f64, f64, String)> = Vec::new();
        for a in anns {
            let txt = j_str(a, "text");
            if txt.is_empty() {
                continue;
            }
            let is_explicit = a.get("xytext").is_some()
                || a.get("box").is_some()
                || a.get("arrow").and_then(JsonValue::as_bool) == Some(false)
                || j_str(a, "xycoords") == "axes";
            if !is_explicit {
                let xv = j_f64(a, "x", (xmin + xmax) * 0.5).unwrap_or((xmin + xmax) * 0.5);
                let yv = j_f64(a, "y", (ymin + ymax) * 0.5).unwrap_or((ymin + ymax) * 0.5);
                let ax = map_x(xv);
                let ay = map_y(yv);
                let bw = (txt.chars().count() as f64 * 5.6 + 8.0).clamp(24.0, pw * 0.45);
                let lx = (ax + 10.0).clamp(x0 + 4.0, (x0 + pw - bw).max(x0 + 4.0));
                let ly = (ay - 12.0).clamp(y0 + 12.0, y0 + ph - 6.0);
                nodes.push((ax, ay, lx, ly, bw, txt));
                continue;
            }
            let fs = j_f64(a, "fontsize", 8.2).unwrap_or(8.2);
            let tcol = a
                .get("text_color")
                .or_else(|| a.get("color"))
                .and_then(JsonValue::as_str)
                .unwrap_or(theme.text);
            let want_box = a.get("box").and_then(JsonValue::as_bool).unwrap_or(false);
            let bg_col = a
                .get("bg_color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#F8FAFC");
            let bd_col = a
                .get("border_color")
                .and_then(JsonValue::as_str)
                .unwrap_or(tcol);
            let ha = j_str(a, "ha").if_empty_then(|| "left".into());
            let anchor = match ha.as_str() {
                "center" => "middle",
                "right" => "end",
                _ => "start",
            };
            let has_target = a.get("x").and_then(JsonValue::as_f64).is_some()
                && a.get("y").and_then(JsonValue::as_f64).is_some();
            let xy_data = has_target.then(|| {
                let xv = j_f64(a, "x", 0.0).unwrap_or(0.0);
                let yv = j_f64(a, "y", 0.0).unwrap_or(0.0);
                if j_str(a, "xycoords") == "axes" {
                    (x0 + xv * pw, y0 + (1.0 - yv) * ph)
                } else {
                    (map_x(xv), map_y(yv))
                }
            });
            let (tx, ty) = if let Some(arr) = a.get("xytext").and_then(JsonValue::as_array) {
                if arr.len() == 2 {
                    let fx = arr[0].as_f64().unwrap_or(0.5);
                    let fy = arr[1].as_f64().unwrap_or(0.5);
                    if a.get("xytext_data")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false)
                    {
                        (map_x(fx), map_y(fy))
                    } else {
                        (x0 + fx * pw, y0 + (1.0 - fy) * ph)
                    }
                } else {
                    xy_data.unwrap_or((x0 + pw * 0.5, y0 + ph * 0.5))
                }
            } else {
                xy_data.unwrap_or((x0 + pw * 0.5, y0 + ph * 0.5))
            };
            let lines_a: Vec<&str> = txt.split('\n').collect();
            let max_ch = lines_a.iter().map(|l| l.chars().count()).max().unwrap_or(1);
            let lh = fs * 1.28;
            let bw = (max_ch as f64 * fs * 0.56 + 12.0).max(24.0);
            let bh = lines_a.len() as f64 * lh + 8.0;
            let raw_bx = match anchor {
                "middle" => tx - bw * 0.5,
                "end" => tx - bw,
                _ => tx,
            };
            let max_bx = (x0 + pw + 18.0 - bw).max(4.0);
            let bx = raw_bx.clamp(4.0, max_bx);
            let by = (ty - bh * 0.5).clamp(4.0, (y0 + ph + 10.0 - bh).max(4.0));
            let want_arrow = a
                .get("arrow")
                .and_then(JsonValue::as_bool)
                .unwrap_or(has_target && a.get("xytext").is_some());
            if want_arrow {
                if let Some((ax, ay)) = xy_data {
                    let cx_box = (bx + bw * 0.5).clamp(bx, bx + bw);
                    let sx = if ax < bx {
                        bx
                    } else if ax > bx + bw {
                        bx + bw
                    } else {
                        cx_box
                    };
                    let sy = if ay < by {
                        by
                    } else if ay > by + bh {
                        by + bh
                    } else {
                        by + bh * 0.5
                    };
                    let acol = a
                        .get("arrow_color")
                        .and_then(JsonValue::as_str)
                        .unwrap_or(bd_col);
                    out.push_str(&format!(
                        r#"  <line x1="{sx:.1}" y1="{sy:.1}" x2="{ax:.1}" y2="{ay:.1}" stroke="{acol}" stroke-width="1.25"/>
  <circle cx="{ax:.1}" cy="{ay:.1}" r="2.4" fill="{acol}"/>
"#
                    ));
                }
            }
            if want_box {
                out.push_str(&format!(
                    r#"  <rect x="{bx:.1}" y="{by:.1}" width="{bw:.1}" height="{bh:.1}" rx="3.5" fill="{bg_col}" fill-opacity="0.94" stroke="{bd_col}" stroke-width="1.1"/>
"#
                ));
            }
            let text_x = match anchor {
                "middle" => bx + bw * 0.5,
                "end" => bx + bw - 5.0,
                _ => bx + 6.0,
            };
            let fw = if a.get("bold").and_then(JsonValue::as_bool).unwrap_or(true) {
                "700"
            } else {
                "400"
            };
            let fst = if a
                .get("italic")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" font-style="italic""#
            } else {
                ""
            };
            for (li, ln) in lines_a.iter().enumerate() {
                let ly = by + 4.0 + (li as f64 + 0.78) * lh;
                out.push_str(&format!(
                    r#"  <text x="{text_x:.1}" y="{ly:.1}" text-anchor="{anchor}" font-size="{fs:.1}" font-weight="{fw}"{fst} fill="{tcol}">{}</text>
"#,
                    format_math_svg(ln)
                ));
            }
        }
        // 25 deterministic pairwise bounding-box repulsion passes so overlapping auto labels separate cleanly
        let bh = 15.0;
        for _ in 0..25 {
            for i in 0..nodes.len() {
                for j in (i + 1)..nodes.len() {
                    let (xi, yi, wi) = (nodes[i].2, nodes[i].3, nodes[i].4);
                    let (xj, yj, wj) = (nodes[j].2, nodes[j].3, nodes[j].4);
                    let ox = (xi + wi).min(xj + wj) - xi.max(xj);
                    let oy = (yi + bh).min(yj + bh) - yi.max(yj);
                    if ox > 0.0 && oy > 0.0 {
                        let push = (oy * 0.55 + 1.5).min(8.0);
                        if yi <= yj {
                            nodes[i].3 = (nodes[i].3 - push).clamp(y0 + 12.0, y0 + ph - 6.0);
                            nodes[j].3 = (nodes[j].3 + push).clamp(y0 + 12.0, y0 + ph - 6.0);
                        } else {
                            nodes[i].3 = (nodes[i].3 + push).clamp(y0 + 12.0, y0 + ph - 6.0);
                            nodes[j].3 = (nodes[j].3 - push).clamp(y0 + 12.0, y0 + ph - 6.0);
                        }
                    }
                }
            }
        }
        for (ax, ay, lx, ly, _bw, txt) in nodes {
            out.push_str(&format!(
                r#"  <line x1="{ax:.1}" y1="{ay:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="0.9" stroke-opacity="0.75"/>
  <circle cx="{ax:.1}" cy="{ay:.1}" r="2.8" fill="{}"/>
  <text x="{lx:.1}" y="{ly:.1}" font-size="9.2" font-weight="600" fill="{}">{}</text>
"#,
                lx - 2.0, ly - 2.0, theme.muted, pal[0], theme.text, format_math_svg(&txt)
            ));
        }
    }

    // 5. Inset zoom magnifier box (`inset_zoom: { x_range/x_min..x_max, y_range/y_min..y_max, box?, position?, title? }`)
    if let Some(iz) = val.get("inset_zoom").and_then(JsonValue::as_object) {
        let xr_pair = iz
            .get("x_range")
            .and_then(JsonValue::as_array)
            .filter(|a| a.len() == 2)
            .and_then(|a| Some((a[0].as_f64()?, a[1].as_f64()?)))
            .or_else(|| {
                let x0v = iz
                    .get("x_min")
                    .or_else(|| iz.get("xmin"))
                    .and_then(JsonValue::as_f64)?;
                let x1v = iz
                    .get("x_max")
                    .or_else(|| iz.get("xmax"))
                    .and_then(JsonValue::as_f64)?;
                Some((x0v, x1v))
            });
        let yr_pair = iz
            .get("y_range")
            .and_then(JsonValue::as_array)
            .filter(|a| a.len() == 2)
            .and_then(|a| Some((a[0].as_f64()?, a[1].as_f64()?)))
            .or_else(|| {
                let y0v = iz
                    .get("y_min")
                    .or_else(|| iz.get("ymin"))
                    .and_then(JsonValue::as_f64)?;
                let y1v = iz
                    .get("y_max")
                    .or_else(|| iz.get("ymax"))
                    .and_then(JsonValue::as_f64)?;
                Some((y0v, y1v))
            });
        if let (Some((zx0, zx1)), Some((zy0, zy1))) = (xr_pair, yr_pair) {
            {
                {
                    let (zxmin, zxmax) = (zx0.min(zx1), zx0.max(zx1));
                    let (zymin, zymax) = (zy0.min(zy1), zy0.max(zy1));
                    let bx_arr = iz.get("box").and_then(JsonValue::as_array);
                    let pos_default =
                        match iz.get("position").and_then(JsonValue::as_str).unwrap_or("") {
                            "bottom_right" | "lower_right" => (0.56, 0.54, 0.40, 0.40),
                            "bottom_left" | "lower_left" => (0.04, 0.54, 0.40, 0.40),
                            "top_left" | "upper_left" => (0.04, 0.06, 0.40, 0.40),
                            _ => (0.56, 0.06, 0.40, 0.40),
                        };
                    let (bfx, bfy, bfw, bfh) = bx_arr
                        .filter(|a| a.len() == 4)
                        .and_then(|a| {
                            Some((
                                a[0].as_f64()?,
                                a[1].as_f64()?,
                                a[2].as_f64()?,
                                a[3].as_f64()?,
                            ))
                        })
                        .unwrap_or(pos_default);
                    let ix = x0 + bfx.clamp(0.02, 0.75) * pw;
                    let iy = y0 + bfy.clamp(0.02, 0.70) * ph;
                    let iw = (bfw.clamp(0.18, 0.55) * pw).max(52.0);
                    let ih = (bfh.clamp(0.18, 0.55) * ph).max(40.0);

                    // Dashed highlight box on main plot + connector lines
                    let hx1 = map_x(zxmin);
                    let hx2 = map_x(zxmax);
                    let hy1 = map_y(zymax);
                    let hy2 = map_y(zymin);
                    out.push_str(&format!(
                        r#"  <rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" fill="none" stroke="{}" stroke-width="1.0" stroke-dasharray="3,2"/>
  <line x1="{:.1}" y1="{:.1}" x2="{ix:.1}" y2="{iy:.1}" stroke="{}" stroke-width="0.7" stroke-dasharray="2,2"/>
  <line x1="{:.1}" y1="{:.1}" x2="{ix:.1}" y2="{:.1}" stroke="{}" stroke-width="0.7" stroke-dasharray="2,2"/>
  <rect x="{ix:.1}" y="{iy:.1}" width="{iw:.1}" height="{ih:.1}" rx="3" fill="{}" stroke="{}" stroke-width="1.1"/>
"#,
                        hx1.min(hx2), hy1.min(hy2), (hx2 - hx1).abs().max(2.0), (hy2 - hy1).abs().max(2.0), theme.spine,
                        hx2, hy1.min(hy2), theme.muted,
                        hx2, hy1.max(hy2), iy + ih, theme.muted,
                        theme.bg, theme.spine
                    ));
                    let iz_title = iz
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("Zoom");
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="8" font-weight="700" fill="{}">{}</text>"#,
                        ix + iw * 0.5, iy + 10.0, theme.text, format_math_svg(iz_title)
                    ));
                    out.push('\n');
                    // Re-plot series points inside inset zoom rectangle
                    let pad_x = 12.0;
                    let pad_t = 14.0;
                    let pad_b = 12.0;
                    let ipw = (iw - pad_x * 2.0).max(20.0);
                    let iph = (ih - pad_t - pad_b).max(16.0);
                    if let Some(s_arr) = val.get("series").and_then(JsonValue::as_array) {
                        for (si, s) in s_arr.iter().enumerate() {
                            if let Ok(sy) = j_f64_vec(s, "y").or_else(|_| j_f64_vec(s, "values")) {
                                let sx = j_x_vec_flexible(s, "x")
                                    .map(|(v, _)| v)
                                    .ok()
                                    .filter(|v| v.len() == sy.len())
                                    .unwrap_or_else(|| (0..sy.len()).map(|k| k as f64).collect());
                                let col = pal[si % pal.len()];
                                let mut zpts = Vec::new();
                                for (&xv, &yv) in sx.iter().zip(sy.iter()) {
                                    if xv >= zxmin && xv <= zxmax && yv >= zymin && yv <= zymax {
                                        let px = ix
                                            + pad_x
                                            + ((xv - zxmin) / (zxmax - zxmin).max(1e-9)) * ipw;
                                        let py = iy + pad_t + iph
                                            - ((yv - zymin) / (zymax - zymin).max(1e-9)) * iph;
                                        zpts.push(format!("{px:.1},{py:.1}"));
                                        out.push_str(&format!(
                                            r#"  <circle cx="{px:.1}" cy="{py:.1}" r="2.2" fill="{col}"/>"#
                                        ));
                                        out.push('\n');
                                    }
                                }
                                if zpts.len() >= 2 {
                                    out.push_str(&format!(
                                        r#"  <polyline fill="none" stroke="{col}" stroke-width="1.3" points="{}"/>"#,
                                        zpts.join(" ")
                                    ));
                                    out.push('\n');
                                }
                            }
                        }
                    }
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" font-size="7" fill="{}">{:.1}</text>
  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="7" fill="{}">{:.1}</text>
"#,
                        ix + pad_x,
                        iy + ih - 2.0,
                        theme.muted,
                        zxmin,
                        ix + iw - pad_x,
                        iy + ih - 2.0,
                        theme.muted,
                        zxmax
                    ));
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_universal_legend(
    out: &mut String,
    items: &[(String, &str, &str, &str)],
    pos: &str,
    w: f64,
    h: f64,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    theme: &ThemeTokens,
) {
    if items.is_empty() || pos.eq_ignore_ascii_case("none") {
        return;
    }
    let p = pos.trim().to_ascii_lowercase();
    if p == "top" || p == "bottom" {
        let item_ws: Vec<f64> = items
            .iter()
            .map(|(n, _, _, _)| (n.chars().count() as f64 * 5.4 + 28.0).max(58.0))
            .collect();
        let max_row_w = (w - 24.0).max(200.0);
        let mut rows: Vec<Vec<usize>> = Vec::new();
        let mut cur_row: Vec<usize> = Vec::new();
        let mut cur_w = 0.0_f64;
        for (i, &iw) in item_ws.iter().enumerate() {
            if !cur_row.is_empty() && cur_w + iw > max_row_w {
                rows.push(cur_row);
                cur_row = vec![i];
                cur_w = iw;
            } else {
                cur_row.push(i);
                cur_w += iw;
            }
        }
        if !cur_row.is_empty() {
            rows.push(cur_row);
        }
        let n_rows = rows.len();
        for (ri, r_idxs) in rows.iter().enumerate() {
            let row_w: f64 = r_idxs.iter().map(|&idx| item_ws[idx]).sum();
            let ly = if p == "top" {
                let bottom_leg_y = (mt - 10.0).max(28.0);
                bottom_leg_y - ((n_rows - 1 - ri) as f64) * 14.5
            } else {
                (h - 20.0).max(mt + ph + 30.0) + ri as f64 * 14.0
            };
            let mut x = ((w - row_w) * 0.5).max(12.0);
            for &idx in r_idxs {
                let (name, col, ls, mk) = &items[idx];
                let dash = linestyle_dasharray(ls);
                if !dash.is_empty() {
                    out.push_str(&format!(
                        r#"  <line x1="{x:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{col}" stroke-width="2.2" stroke-dasharray="{dash}"/>"#,
                        ly - 2.0, x + 13.0, ly - 2.0
                    ));
                    if !mk.is_empty() && !mk.eq_ignore_ascii_case("none") {
                        draw_marker_svg(out, mk, x + 6.5, ly - 2.0, 3.2, col, theme.bg);
                    }
                } else if !mk.is_empty() && !mk.eq_ignore_ascii_case("none") {
                    draw_marker_svg(out, mk, x + 6.0, ly - 2.0, 3.8, col, theme.bg);
                } else {
                    out.push_str(&format!(
                        r#"  <rect x="{x:.1}" y="{:.1}" width="10" height="8" rx="1.5" fill="{col}"/>"#,
                        ly - 6.0
                    ));
                }
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" font-size="8.6" fill="{}">{}</text>"#,
                    x + 16.0,
                    ly + 1.0,
                    theme.text,
                    format_math_svg(name)
                ));
                out.push('\n');
                x += item_ws[idx];
            }
        }
    } else {
        let max_ch = items
            .iter()
            .map(|(n, _, _, _)| n.chars().count())
            .max()
            .unwrap_or(8);
        let box_w = ((max_ch as f64) * 5.0 + 26.0).clamp(84.0, pw * 0.58);
        let box_h = items.len() as f64 * 14.5 + 8.0;
        let lx = if p == "left" || p == "upper_left" || p == "lower_left" {
            ml + 8.0
        } else if p == "right" {
            (ml + pw + 10.0).min(w - box_w - 4.0)
        } else {
            (ml + pw - box_w - 6.0).max(ml + 8.0)
        };
        let ly0 = if p == "lower_left" || p == "lower_right" {
            (mt + ph - box_h - 6.0).max(mt + 6.0)
        } else {
            mt + 8.0
        };
        out.push_str(&format!(
            r#"  <rect x="{:.1}" y="{:.1}" width="{box_w:.1}" height="{box_h:.1}" rx="3" fill="{}" fill-opacity="0.92" stroke="{}" stroke-width="0.7"/>
"#,
            lx - 4.0, ly0 - 4.0, theme.bg, theme.grid
        ));
        for (i, (name, col, ls, mk)) in items.iter().enumerate() {
            let ly = ly0 + 8.0 + i as f64 * 14.5;
            let dash = linestyle_dasharray(ls);
            if !dash.is_empty() {
                out.push_str(&format!(
                    r#"  <line x1="{lx:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{col}" stroke-width="2.2" stroke-dasharray="{dash}"/>"#,
                    ly - 2.0, lx + 12.0, ly - 2.0
                ));
                if !mk.is_empty() && !mk.eq_ignore_ascii_case("none") {
                    draw_marker_svg(out, mk, lx + 6.0, ly - 2.0, 3.0, col, theme.bg);
                }
            } else if !mk.is_empty() && !mk.eq_ignore_ascii_case("none") {
                draw_marker_svg(out, mk, lx + 6.0, ly - 2.0, 3.6, col, theme.bg);
            } else {
                out.push_str(&format!(
                    r#"  <rect x="{lx:.1}" y="{:.1}" width="10" height="8" rx="1.5" fill="{col}"/>"#,
                    ly - 6.0
                ));
            }
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" font-size="8.4" fill="{}">{}</text>"#,
                lx + 15.0,
                ly + 1.0,
                theme.text,
                format_math_svg(name)
            ));
            out.push('\n');
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_colorbar(
    out: &mut String,
    x: f64,
    y0: f64,
    h: f64,
    vmin: f64,
    vmax: f64,
    label: &str,
    theme: &ThemeTokens,
) {
    let steps = 24usize;
    let cw = 12.0;
    let sh = h / steps as f64;
    for s in 0..steps {
        let t = 1.0 - (s as f64 / (steps - 1).max(1) as f64);
        let col = viridis_hex(t);
        out.push_str(&format!(
            r#"  <rect x="{x:.1}" y="{:.1}" width="{cw:.1}" height="{:.2}" fill="{col}"/>"#,
            y0 + s as f64 * sh,
            sh + 0.5
        ));
        out.push('\n');
    }
    out.push_str(&format!(
        r#"  <rect x="{x:.1}" y="{y0:.1}" width="{cw:.1}" height="{h:.1}" fill="none" stroke="{}" stroke-width="0.9"/>"#,
        theme.spine
    ));
    out.push('\n');
    for k in 0..=4 {
        let frac = k as f64 / 4.0;
        let v = vmin + (vmax - vmin) * (1.0 - frac);
        let y = y0 + frac * h;
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" font-size="8.5" fill="{}">{:.2}</text>"#,
            x + cw + 4.0,
            y + 3.0,
            theme.muted,
            v
        ));
        out.push('\n');
    }
    if !label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="{}" transform="rotate(90 {:.1} {:.1})">{}</text>"#,
            x + cw + 32.0, y0 + h / 2.0, theme.text, x + cw + 32.0, y0 + h / 2.0, format_math_svg(label)
        ));
        out.push('\n');
    }
}

/// Encodes an RGB pixel buffer (`w * h * 3`) to a lossless PNG byte vector and base64 string (0 external deps).
fn encode_rgb_png_base64(rgb: &[u8], w: usize, h: usize) -> String {
    let stride = w * 3;
    let mut raw = Vec::with_capacity((stride + 1) * h);
    for row in 0..h {
        raw.push(0u8);
        raw.extend_from_slice(&rgb[row * stride..(row + 1) * stride]);
    }
    let deflated = deflate_raw(&raw);
    let mut zlib = Vec::with_capacity(deflated.len() + 6);
    zlib.push(0x78);
    zlib.push(0x01);
    zlib.extend_from_slice(&deflated);
    // Adler-32
    let (mut s1, mut s2) = (1u32, 0u32);
    for &b in &raw {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    zlib.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 96);
    png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let push_chunk = |buf: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let start = buf.len();
        buf.extend_from_slice(tag);
        buf.extend_from_slice(data);
        buf.extend_from_slice(&crc32(&buf[start..]).to_be_bytes());
    };
    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&(w as u32).to_be_bytes());
    ihdr[4..8].copy_from_slice(&(h as u32).to_be_bytes());
    ihdr[8] = 8;
    ihdr[9] = 2;
    push_chunk(&mut png, b"IHDR", &ihdr);
    push_chunk(&mut png, b"IDAT", &zlib);
    push_chunk(&mut png, b"IEND", &[]);
    base64_encode(&png)
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn gaussian_kde(values: &[f64], grid: &[f64]) -> Vec<f64> {
    if values.len() < 2 {
        return vec![0.0; grid.len()];
    }
    let n = values.len() as f64;
    let mean = values.iter().sum::<f64>() / n;
    let var = values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0);
    let sd = var.sqrt().max(1e-6);
    let bw = (1.06 * sd * n.powf(-0.2)).max(1e-6);
    let inv = 1.0 / (n * bw * (2.0 * PI).sqrt());
    grid.iter()
        .map(|&gx| {
            let s: f64 = values
                .iter()
                .map(|&v| {
                    let z = (gx - v) / bw;
                    (-0.5 * z * z).exp()
                })
                .sum();
            s * inv
        })
        .collect()
}

fn quantiles_5(raw: &[f64]) -> (f64, f64, f64, f64, f64) {
    let mut s = raw.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let q = |p: f64| -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let idx = p * (s.len() - 1) as f64;
        let lo = idx.floor() as usize;
        let hi = idx.ceil() as usize;
        s[lo] + (s[hi] - s[lo]) * (idx - lo as f64)
    };
    (q(0.0), q(0.25), q(0.5), q(0.75), q(1.0))
}

/// Top-level entry point rendering ANY extended single-panel or asymmetric multi-panel JSON spec to SVG.
pub fn render_extended_chart_value(val: &JsonValue) -> Result<String> {
    let kind_top = j_str(val, "kind")
        .if_empty_then(|| j_str(val, "type"))
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    let theme_name = j_str(val, "theme");
    let theme = theme_tokens(&theme_name);

    if kind_top == "multipanel" || kind_top == "multi_panel" || val.get("panels").is_some() {
        return render_asymmetric_multipanel(val, &theme);
    }

    let (def_w, def_h) = val
        .get("journal_preset")
        .and_then(JsonValue::as_str)
        .and_then(journal_preset_px)
        .unwrap_or((620.0, 380.0));
    let w = j_f64(val, "width", def_w)?;
    let h = j_f64(val, "height", def_h)?;
    if w <= 0.0 || h <= 0.0 || w > MAX_DIM || h > MAX_DIM {
        return Err(HeyHoError::InvalidFormat(format!(
            "chart dimensions ({w}x{h}) out of safe bounds (0, {MAX_DIM}]"
        )));
    }
    let inner = render_extended_panel_inner(val, w, h, &theme)?;
    let transparent = val
        .get("transparent")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let a11y_title = j_str(val, "title").if_empty_then(|| format!("VectorPlot {kind_top} figure"));
    let a11y_desc = j_str(val, "alt")
        .if_empty_then(|| j_str(val, "description"))
        .if_empty_then(|| j_str(val, "subtitle"))
        .if_empty_then(|| format!("Publication scientific {kind_top} visualisation: {a11y_title}"));
    let bg_rect = if transparent {
        String::new()
    } else {
        format!(
            r#"  <rect width="{wi}" height="{hi}" fill="{bg}"/>"#,
            wi = w.round() as i32,
            hi = h.round() as i32,
            bg = theme.bg
        )
    };
    let mut defs = String::new();
    if inner.contains("url(#hh-hatch-") || inner.contains("data-hatch=\"hh-hatch-") {
        emit_hatch_defs(&mut defs);
    }
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="vp-title vp-desc" width="{wi}" height="{hi}" viewBox="0 0 {wi} {hi}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">
  <title id="vp-title">{at}</title>
  <desc id="vp-desc">{ad}</desc>
{defs}{bg_rect}
{inner}</svg>
"##,
        wi = w.round() as i32,
        hi = h.round() as i32,
        at = xml_escape(&a11y_title),
        ad = xml_escape(&a11y_desc),
    ))
}

trait StrFallback {
    fn if_empty_then<F: FnOnce() -> String>(self, f: F) -> String;
}
impl StrFallback for String {
    fn if_empty_then<F: FnOnce() -> String>(self, f: F) -> String {
        if self.trim().is_empty() {
            f()
        } else {
            self
        }
    }
}

fn render_asymmetric_multipanel(val: &JsonValue, theme: &ThemeTokens) -> Result<String> {
    let panels_arr = val
        .get("panels")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("multipanel requires 'panels' array".into()))?;
    if panels_arr.is_empty() || panels_arr.len() > 64 {
        return Err(HeyHoError::InvalidFormat(
            "multipanel requires 1..=64 panels".into(),
        ));
    }
    let cols = val
        .get("cols")
        .or_else(|| val.get("columns"))
        .and_then(JsonValue::as_u64)
        .map(|n| n as usize)
        .unwrap_or_else(|| if panels_arr.len() == 1 { 1 } else { 2 })
        .max(1);

    // Compute (row, col, rowspan, colspan) placements
    let mut occupied: Vec<Vec<bool>> = Vec::new();
    let mut placements: Vec<(usize, usize, usize, usize)> = Vec::with_capacity(panels_arr.len());
    for p in panels_arr {
        let rs = p
            .get("rowspan")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1)
            .max(1) as usize;
        let cs = p
            .get("colspan")
            .and_then(JsonValue::as_u64)
            .unwrap_or(1)
            .max(1)
            .min(cols as u64) as usize;
        let (r0, c0) = if let (Some(r), Some(c)) = (
            p.get("row").and_then(JsonValue::as_u64),
            p.get("col").and_then(JsonValue::as_u64),
        ) {
            (r as usize, (c as usize).min(cols.saturating_sub(cs)))
        } else {
            let mut found = (0, 0);
            'outer: for r in 0..128 {
                while occupied.len() < r + rs {
                    occupied.push(vec![false; cols]);
                }
                for c in 0..=cols.saturating_sub(cs) {
                    let ok = (r..r + rs).all(|rr| (c..c + cs).all(|cc| !occupied[rr][cc]));
                    if ok {
                        found = (r, c);
                        break 'outer;
                    }
                }
            }
            found
        };
        while occupied.len() < r0 + rs {
            occupied.push(vec![false; cols]);
        }
        for row in occupied.iter_mut().skip(r0).take(rs) {
            for cell in row.iter_mut().skip(c0).take(cs) {
                *cell = true;
            }
        }
        placements.push((r0, c0, rs, cs));
    }
    let nrows = placements
        .iter()
        .map(|(r, _, rs, _)| r + rs)
        .max()
        .unwrap_or(1);

    let width_ratios: Vec<f64> = val
        .get("width_ratios")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_f64)
                .map(|x| x.max(0.2))
                .collect()
        })
        .filter(|v: &Vec<f64>| !v.is_empty())
        .unwrap_or_else(|| vec![1.0; cols]);
    let height_ratios: Vec<f64> = val
        .get("height_ratios")
        .and_then(JsonValue::as_array)
        .map(|a| {
            a.iter()
                .filter_map(JsonValue::as_f64)
                .map(|x| x.max(0.2))
                .collect()
        })
        .filter(|v: &Vec<f64>| !v.is_empty())
        .unwrap_or_else(|| vec![1.0; nrows]);

    let w_rats: Vec<f64> = (0..cols)
        .map(|i| *width_ratios.get(i).unwrap_or(&1.0))
        .collect();
    let h_rats: Vec<f64> = (0..nrows)
        .map(|i| *height_ratios.get(i).unwrap_or(&1.0))
        .collect();
    let w_sum: f64 = w_rats.iter().sum();
    let h_sum: f64 = h_rats.iter().sum();

    let (def_w, def_h) = val
        .get("journal_preset")
        .and_then(JsonValue::as_str)
        .and_then(journal_preset_px)
        .unwrap_or((540.0 * cols as f64, 340.0 * nrows as f64));
    let total_w = j_f64(val, "width", def_w)?.clamp(200.0, 32_768.0);
    let title = j_str(val, "title");
    let footnote = j_str(val, "footnote").if_empty_then(|| j_str(val, "caption"));
    let shared_leg = val.get("shared_legend").and_then(JsonValue::as_array);
    let sleg_pos = j_str(val, "shared_legend_pos").if_empty_then(|| "top".into());
    let has_sleg = shared_leg.map(|a| !a.is_empty()).unwrap_or(false);
    let title_pad = if title.trim().is_empty() { 0.0 } else { 32.0 };
    let top_leg_pad = if has_sleg && !sleg_pos.eq_ignore_ascii_case("bottom") {
        26.0
    } else {
        0.0
    };
    let bot_leg_pad = if has_sleg && sleg_pos.eq_ignore_ascii_case("bottom") {
        32.0
    } else {
        0.0
    };
    let foot_lines: Vec<&str> = if footnote.trim().is_empty() {
        Vec::new()
    } else {
        footnote.trim().split('\n').collect()
    };
    let foot_pad = if foot_lines.is_empty() {
        0.0
    } else {
        12.0 + (foot_lines.len() as f64) * 11.5
    };
    let grid_top = title_pad + top_leg_pad;
    let grid_h = j_f64(val, "height", def_h)?.clamp(160.0, 32_768.0);
    let total_h = grid_top + grid_h + bot_leg_pad + foot_pad;

    let mut col_x = vec![0.0; cols + 1];
    for c in 0..cols {
        col_x[c + 1] = col_x[c] + total_w * (w_rats[c] / w_sum);
    }
    let mut row_y = vec![grid_top; nrows + 1];
    for r in 0..nrows {
        row_y[r + 1] = row_y[r] + grid_h * (h_rats[r] / h_sum);
    }

    let mut body = String::new();
    if !title.trim().is_empty() {
        body.push_str(&format!(
            r#"  <text x="{:.1}" y="22" text-anchor="middle" font-size="15.5" font-weight="700" fill="{}">{}</text>"#,
            total_w / 2.0,
            theme.text,
            format_math_svg(title.trim())
        ));
        body.push('\n');
    }
    if let Some(sleg) = shared_leg {
        if !sleg.is_empty() {
            let ly = if sleg_pos.eq_ignore_ascii_case("bottom") {
                grid_top + grid_h + 16.0
            } else {
                title_pad + 14.0
            };
            let item_w = ((total_w - 60.0) / sleg.len().max(1) as f64).clamp(110.0, 260.0);
            let total_lw = item_w * sleg.len() as f64;
            let sx0 = ((total_w - total_lw) * 0.5).max(20.0);
            body.push_str(&format!(
                r#"  <rect x="{:.1}" y="{:.1}" width="{:.1}" height="20" rx="4" fill="{}" stroke="{}" stroke-width="0.8"/>
"#,
                sx0 - 10.0, ly - 12.0, total_lw + 20.0, theme.bg, theme.grid
            ));
            for (si, item) in sleg.iter().enumerate() {
                let x = sx0 + si as f64 * item_w;
                let col = item
                    .get("color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#0B3C5D");
                let nm = j_str(item, "name");
                let ls = j_str(item, "linestyle");
                if !ls.is_empty() {
                    let dash = linestyle_dasharray(&ls);
                    let da = if dash.is_empty() {
                        String::new()
                    } else {
                        format!(r#" stroke-dasharray="{dash}""#)
                    };
                    body.push_str(&format!(
                        r#"  <line x1="{x:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{col}" stroke-width="2.4"{da}/>"#,
                        ly - 2.0, x + 16.0, ly - 2.0
                    ));
                } else {
                    body.push_str(&format!(
                        r#"  <rect x="{x:.1}" y="{:.1}" width="14" height="9" rx="1.5" fill="{col}"/>"#,
                        ly - 6.5
                    ));
                }
                body.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" font-size="9.0" fill="{}">{}</text>
"#,
                    x + 20.0,
                    ly + 1.0,
                    theme.text,
                    format_math_svg(&nm)
                ));
            }
        }
    }

    let parent_pal = palette_colors(&j_str(val, "palette"));
    let mut letter_idx = 0usize;
    for (p, &(r0, c0, rs, cs)) in panels_arr.iter().zip(placements.iter()) {
        let px = col_x[c0];
        let py = row_y[r0];
        let pw = col_x[c0 + cs] - px;
        let ph = row_y[r0 + rs] - py;
        body.push_str(&format!(r#"  <g transform="translate({px:.1},{py:.1})">"#));
        body.push('\n');
        body.push_str(&render_extended_panel_inner_with_pal(
            p,
            pw,
            ph,
            theme,
            Some(parent_pal),
        )?);
        let explicit_lbl = p.get("panel_label").and_then(JsonValue::as_str);
        let plbl = if let Some(el) = explicit_lbl {
            el.trim().to_string()
        } else {
            let letter = ((b'A' + (letter_idx % 26) as u8) as char).to_string();
            letter_idx += 1;
            let p_title = j_str(p, "title");
            if p_title.trim().starts_with(&format!("{letter} "))
                || p_title.trim().starts_with(&format!("{letter}."))
                || p_title.trim().starts_with(&format!("{letter}:"))
            {
                String::new()
            } else {
                letter
            }
        };
        if !plbl.is_empty() {
            body.push_str(&format!(
                r#"  <text x="14" y="22" font-size="14" font-weight="800" fill="{}">{}</text>"#,
                theme.text,
                xml_escape(&plbl)
            ));
            body.push('\n');
        }
        body.push_str("  </g>\n");
    }
    if !foot_lines.is_empty() {
        let max_fl = foot_lines
            .iter()
            .map(|l| l.chars().count())
            .max()
            .unwrap_or(0);
        let f_fs = if (max_fl as f64) * 4.4 > (total_w - 32.0) {
            7.2
        } else {
            8.2
        };
        let y_start = total_h - 6.0 - ((foot_lines.len().saturating_sub(1)) as f64) * 11.5;
        for (fi, fln) in foot_lines.iter().enumerate() {
            body.push_str(&format!(
                r#"  <text x="16" y="{:.1}" font-size="{f_fs:.1}" font-style="italic" fill="{}">{}</text>
"#,
                y_start + (fi as f64) * 11.5,
                theme.muted,
                format_math_svg(fln)
            ));
        }
    }

    let transparent = val
        .get("transparent")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let a11y_title = title
        .clone()
        .if_empty_then(|| "VectorPlot multi-panel figure".into());
    let a11y_desc = j_str(val, "alt")
        .if_empty_then(|| j_str(val, "description"))
        .if_empty_then(|| j_str(val, "subtitle"))
        .if_empty_then(|| {
            format!(
                "Multi-panel scientific figure ({} panels): {a11y_title}",
                panels_arr.len()
            )
        });
    let bg_rect = if transparent {
        String::new()
    } else {
        format!(
            r#"  <rect width="{wi}" height="{hi}" fill="{bg}"/>"#,
            wi = total_w.round() as i32,
            hi = total_h.round() as i32,
            bg = theme.bg
        )
    };
    let mut defs = String::new();
    if body.contains("url(#hh-hatch-") || body.contains("data-hatch=\"hh-hatch-") {
        emit_hatch_defs(&mut defs);
    }
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-labelledby="vp-title vp-desc" width="{wi}" height="{hi}" viewBox="0 0 {wi} {hi}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">
  <title id="vp-title">{at}</title>
  <desc id="vp-desc">{ad}</desc>
{defs}{bg_rect}
{body}</svg>
"##,
        wi = total_w.round() as i32,
        hi = total_h.round() as i32,
        at = xml_escape(&a11y_title),
        ad = xml_escape(&a11y_desc),
    ))
}

fn render_extended_panel_inner(
    val: &JsonValue,
    w: f64,
    h: f64,
    parent_theme: &ThemeTokens,
) -> Result<String> {
    render_extended_panel_inner_with_pal(val, w, h, parent_theme, None)
}

fn render_extended_panel_inner_with_pal(
    val: &JsonValue,
    w: f64,
    h: f64,
    parent_theme: &ThemeTokens,
    parent_pal: Option<&'static [&'static str]>,
) -> Result<String> {
    let kind = j_str(val, "kind")
        .if_empty_then(|| j_str(val, "type"))
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    let theme = if val.get("theme").is_some() {
        theme_tokens(&j_str(val, "theme"))
    } else {
        parent_theme.clone()
    };
    let pal = if val.get("palette").is_some() {
        palette_colors(&j_str(val, "palette"))
    } else {
        parent_pal.unwrap_or_else(|| palette_colors(""))
    };
    if kind == "schematic" {
        let mut out = String::new();
        render_schematic(&mut out, val, w, h)?;
        return Ok(out);
    }
    if kind == "kpi_cards" {
        let mut out = String::new();
        render_kpi_cards(&mut out, val, w, h, &theme, pal);
        return Ok(out);
    }
    let title = j_str(val, "title");
    let subtitle = j_str(val, "subtitle");
    let footnote = j_str(val, "footnote").if_empty_then(|| j_str(val, "caption"));
    let legend_pos = j_str(val, "legend_position").if_empty_then(|| "auto".into());
    let x_label = j_str(val, "x_label").if_empty_then(|| j_str(val, "xlabel"));
    let y_label = j_str(val, "y_label").if_empty_then(|| j_str(val, "ylabel"));
    let log_x = val
        .get("log_x")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let log_y = val
        .get("log_y")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let broken_y = val
        .get("broken_y")
        .and_then(JsonValue::as_array)
        .and_then(|a| {
            if a.len() == 2 {
                Some((a[0].as_f64()?, a[1].as_f64()?))
            } else {
                None
            }
        });
    let xlim = val.get("xlim").and_then(JsonValue::as_array).and_then(|a| {
        if a.len() == 2 {
            Some((a[0].as_f64()?, a[1].as_f64()?))
        } else {
            None
        }
    });
    let ylim = val.get("ylim").and_then(JsonValue::as_array).and_then(|a| {
        if a.len() == 2 {
            Some((a[0].as_f64()?, a[1].as_f64()?))
        } else {
            None
        }
    });

    let mut out = String::new();
    let title_lines: Vec<&str> = if title.is_empty() {
        Vec::new()
    } else {
        title.split('\n').collect()
    };
    for (ti, tline) in title_lines.iter().enumerate() {
        let base_fs = if ti == 0 { 12.5 } else { 9.8 };
        let fit_fs = if tline.chars().count() as f64 * base_fs * 0.54 > (w - 20.0) {
            ((w - 20.0) / (tline.chars().count().max(1) as f64 * 0.54)).clamp(8.4, base_fs)
        } else {
            base_fs
        };
        let ty = 19.0 + ti as f64 * 14.0;
        let fw = if ti == 0 { "700" } else { "600" };
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{ty:.1}" text-anchor="middle" font-size="{fit_fs:.1}" font-weight="{fw}" fill="{}">{}</text>"#,
            w / 2.0,
            theme.text,
            format_math_svg(tline)
        ));
        out.push('\n');
    }
    if !subtitle.is_empty() {
        let sub_y = if title_lines.is_empty() {
            20.0
        } else {
            21.0 + title_lines.len() as f64 * 14.0
        };
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{sub_y:.1}" text-anchor="middle" font-size="10.2" fill="{}">{}</text>"#,
            w / 2.0, theme.muted, format_math_svg(&subtitle)
        ));
        out.push('\n');
    }
    if !footnote.is_empty() {
        out.push_str(&format!(
            r#"  <text x="14" y="{:.1}" text-anchor="start" font-size="8.6" font-style="italic" fill="{}">{}</text>"#,
            h - 6.0, theme.muted, format_math_svg(&footnote)
        ));
        out.push('\n');
    }

    let ml = 68.0;
    let mr = if val.get("secondary_y").is_some() || val.get("right_y_label").is_some() {
        66.0
    } else if legend_pos.eq_ignore_ascii_case("right") {
        112.0
    } else {
        26.0
    };
    let mut mt = if title_lines.is_empty() {
        26.0
    } else {
        26.0 + title_lines.len() as f64 * 14.5
    };
    if !subtitle.is_empty() {
        mt += 15.0;
    }
    if legend_pos.eq_ignore_ascii_case("top") {
        // Reserve 1 row (18px) or 2 rows (33px) when series labels exceed available width
        let est_leg_w: f64 = val
            .get("series")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|s| j_str(s, "name").chars().count() as f64 * 5.4 + 28.0)
                    .sum()
            })
            .unwrap_or(0.0);
        mt += if est_leg_w > (w - 24.0) { 33.0 } else { 19.0 };
    }
    let mut mb = 58.0;
    if j_f64(val, "x_tick_rotation", 0.0).unwrap_or(0.0).abs() >= 15.0 {
        mb += 36.0;
    }
    if !footnote.is_empty() {
        mb += 14.0;
    }
    if legend_pos.eq_ignore_ascii_case("bottom") {
        mb += 16.0;
    }
    let pw = (w - ml - mr).max(80.0);
    let ph = (h - mt - mb).max(60.0);

    match kind.as_str() {
        "horizontal_bar" | "hbar" => {
            render_horizontal_bar(&mut out, val, w, h, &x_label, &y_label, &theme, pal)?;
        }
        "range_bar" => {
            render_range_bar(&mut out, val, w, h, &x_label, &theme, pal)?;
        }
        "forest" => {
            render_extended_forest(&mut out, val, w, h, &x_label, &theme, pal)?;
        }
        "heatmap" | "annotated_heatmap" => {
            render_extended_heatmap(&mut out, val, w, h, &x_label, &y_label, &theme, pal)?;
        }
        "area" | "stacked_area" => {
            render_area(
                &mut out,
                val,
                ml,
                mt,
                pw,
                ph,
                &x_label,
                &y_label,
                kind == "stacked_area",
                log_x,
                log_y,
                broken_y,
                xlim,
                ylim,
                &theme,
                pal,
            )?;
        }
        "histogram" | "hist" => {
            render_histogram(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "violin" | "box_jitter" | "raincloud" => {
            render_distribution(
                &mut out, val, &kind, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "lollipop" => {
            render_lollipop(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "dumbbell" => {
            render_dumbbell(&mut out, val, w, h, &x_label, &y_label, &theme, pal)?;
        }
        "pie" | "donut" => {
            render_pie_donut(&mut out, val, w, h, mt, kind == "donut", &theme, pal)?;
        }
        "kaplan_meier" | "km" => {
            render_kaplan_meier(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "bland_altman" => {
            render_bland_altman(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "upset" => {
            render_upset(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "sankey" => {
            render_sankey(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "manhattan" => {
            render_manhattan(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "qq" | "qq_plot" => {
            render_qq(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "waterfall" => {
            render_waterfall(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "radar" | "spider" => {
            render_radar(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "treemap" => {
            render_treemap(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "candlestick" | "ohlc" => {
            render_candlestick(
                &mut out, val, ml, mt, pw, ph, &x_label, &y_label, &theme, pal,
            )?;
        }
        "faceted" => {
            render_faceted(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "scatter3d" | "surface3d" | "wireframe3d" | "mesh3d" => {
            render_3d(
                &mut out, val, &kind, w, h, mt, &x_label, &y_label, &theme, pal,
            )?;
        }
        "choropleth" | "geo_scatter" | "geo_map" => {
            render_geo(&mut out, val, &kind, w, h, mt, &theme, pal)?;
        }
        "datashader" | "density2d" => {
            render_datashader(
                &mut out,
                val,
                ml,
                mt,
                pw - 48.0,
                ph,
                &x_label,
                &y_label,
                &theme,
            )?;
        }
        "hexbin" => {
            render_hexbin(
                &mut out,
                val,
                ml,
                mt,
                pw - 48.0,
                ph,
                &x_label,
                &y_label,
                &theme,
            )?;
        }
        "network" | "force_graph" => {
            render_network(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "polar" => {
            render_polar(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "circos" => {
            render_circos(&mut out, val, w, h, mt, &theme, pal)?;
        }
        "ternary" => {
            render_ternary(&mut out, val, w, h, mt, &theme, pal)?;
        }
        // Core chart kinds enhanced with palettes, themes, log/broken axes, dual-Y, error bars, overlays!
        _ => {
            render_enhanced_core(
                &mut out, val, &kind, w, h, ml, mt, pw, ph, &x_label, &y_label, log_x, log_y,
                broken_y, xlim, ylim, &theme, pal,
            )?;
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn render_enhanced_core(
    out: &mut String,
    val: &JsonValue,
    kind: &str,
    w: f64,
    h: f64,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    log_x: bool,
    log_y: bool,
    broken_y: Option<(f64, f64)>,
    xlim: Option<(f64, f64)>,
    ylim: Option<(f64, f64)>,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    // Support enhanced bar/stacked_bar/line/scatter/broken_axis directly with universal scales, formatters,
    // redundant encodings (hatch/linestyle/marker), per-series/per-bar colors, value labels, dual-Y, and overlays
    if matches!(
        kind,
        "bar" | "grouped_bar" | "stacked_bar" | "broken_axis" | "broken_y" | "line" | "scatter"
    ) {
        let is_bar_like = matches!(
            kind,
            "bar" | "grouped_bar" | "stacked_bar" | "broken_axis" | "broken_y"
        );
        let is_stacked = kind == "stacked_bar";
        let cats = j_str_vec(val, "categories");
        let top_hatches = j_str_vec(val, "hatches");
        let top_hatch = j_str(val, "hatch");
        let top_ls = j_str(val, "linestyle");
        let top_mk = j_str(val, "marker");
        let mut x_scale = parse_axis_scale(val, "x_scale", log_x);
        let y_scale = parse_axis_scale(val, "y_scale", log_y);
        let series_arr = val.get("series").and_then(JsonValue::as_array);

        struct EnhSeries {
            name: String,
            x: Vec<f64>,
            y: Vec<f64>,
            ylo: Vec<f64>,
            yhi: Vec<f64>,
            hatch: String,
            hatches: Vec<String>,
            ls: String,
            mk: String,
            color: String,
            bar_colors: Vec<String>,
            value_labels: Vec<String>,
            value_label_color: String,
            point_labels: Vec<String>,
            y_right: bool,
            ms: f64,
            lw: f64,
            hollow: bool,
            s_kind: String,
        }
        let mut series: Vec<EnhSeries> = Vec::new();
        if let Some(arr) = series_arr {
            for (i, s) in arr.iter().enumerate() {
                let name = j_str(s, "name");
                let y = j_f64_vec(s, "y").or_else(|_| j_f64_vec(s, "values"))?;
                let (x, is_dt) = j_x_vec_flexible(s, "x")
                    .or_else(|_| j_x_vec_flexible(s, "x_values"))
                    .ok()
                    .filter(|(v, _)| v.len() == y.len())
                    .unwrap_or_else(|| ((0..y.len()).map(|k| k as f64).collect(), false));
                if is_dt {
                    x_scale = AxisScale::Datetime;
                }
                let ysym = j_f64_vec(s, "y_err")
                    .or_else(|_| j_f64_vec(s, "yerr"))
                    .or_else(|_| j_f64_vec(s, "errors"))
                    .unwrap_or_default();
                let ylo = j_f64_vec(s, "yerr_low").unwrap_or_else(|_| ysym.clone());
                let yhi = j_f64_vec(s, "yerr_high").unwrap_or(ysym);
                let ht = j_str(s, "hatch").if_empty_then(|| {
                    top_hatches
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| top_hatch.clone())
                });
                let sh = j_str_vec(s, "hatches");
                let ls = j_str(s, "linestyle").if_empty_then(|| top_ls.clone());
                let mk = if s.get("marker").is_some() {
                    j_str(s, "marker")
                } else {
                    top_mk.clone()
                };
                let color = j_str(s, "color").if_empty_then(|| pal[i % pal.len()].to_string());
                let bar_colors = j_str_vec(s, "colors");
                let value_labels = j_str_vec(s, "value_labels");
                let value_label_color = j_str(s, "value_label_color");
                let point_labels = j_str_vec(s, "point_labels");
                let y_right = j_str(s, "y_axis").eq_ignore_ascii_case("right");
                let ms = j_f64(s, "markersize", if kind == "scatter" { 4.2 } else { 3.4 })
                    .unwrap_or(3.6);
                let lw = j_f64(s, "linewidth", 2.0).unwrap_or(2.0);
                let hollow = s
                    .get("hollow")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let s_kind = j_str(s, "kind").if_empty_then(|| kind.to_string());
                series.push(EnhSeries {
                    name,
                    x,
                    y,
                    ylo,
                    yhi,
                    hatch: ht,
                    hatches: sh,
                    ls,
                    mk,
                    color,
                    bar_colors,
                    value_labels,
                    value_label_color,
                    point_labels,
                    y_right,
                    ms,
                    lw,
                    hollow,
                    s_kind,
                });
            }
        } else if let Ok(y) = j_f64_vec(val, "values") {
            let (x, is_dt) = j_x_vec_flexible(val, "x")
                .ok()
                .filter(|(v, _)| v.len() == y.len())
                .unwrap_or_else(|| ((0..y.len()).map(|k| k as f64).collect(), false));
            if is_dt {
                x_scale = AxisScale::Datetime;
            }
            let ysym = j_f64_vec(val, "error_bars").unwrap_or_default();
            let ylo = j_f64_vec(val, "yerr_low").unwrap_or_else(|_| ysym.clone());
            let yhi = j_f64_vec(val, "yerr_high").unwrap_or(ysym);
            let color = j_str(val, "color").if_empty_then(|| pal[0].to_string());
            series.push(EnhSeries {
                name: String::new(),
                x,
                y,
                ylo,
                yhi,
                hatch: top_hatch,
                hatches: top_hatches.clone(),
                ls: top_ls,
                mk: top_mk,
                color,
                bar_colors: j_str_vec(val, "colors"),
                value_labels: j_str_vec(val, "value_labels"),
                value_label_color: j_str(val, "value_label_color"),
                point_labels: Vec::new(),
                y_right: false,
                ms: 3.6,
                lw: 2.0,
                hollow: false,
                s_kind: kind.to_string(),
            });
        }
        if !series.is_empty() {
            let x_fmt = parse_tick_fmt(val, "x_tick_format", x_scale);
            let y_fmt = parse_tick_fmt(val, "y_tick_format", y_scale);
            let left_series_any = series.iter().any(|s| !s.y_right);
            let raw_xmin = series
                .iter()
                .flat_map(|s| s.x.iter())
                .copied()
                .fold(f64::INFINITY, f64::min);
            let raw_xmax = series
                .iter()
                .flat_map(|s| s.x.iter())
                .copied()
                .fold(f64::NEG_INFINITY, f64::max);
            let raw_ymin = series
                .iter()
                .filter(|s| !left_series_any || !s.y_right)
                .flat_map(|s| s.y.iter())
                .copied()
                .fold(
                    if is_bar_like && y_scale == AxisScale::Linear {
                        0.0
                    } else {
                        f64::INFINITY
                    },
                    f64::min,
                );
            let raw_ymax = if is_stacked {
                let n_c = series.iter().map(|s| s.y.len()).max().unwrap_or(0);
                (0..n_c)
                    .map(|ci| {
                        series
                            .iter()
                            .map(|s| s.y.get(ci).copied().unwrap_or(0.0))
                            .sum::<f64>()
                    })
                    .fold(0.0_f64, f64::max)
            } else {
                series
                    .iter()
                    .filter(|s| !left_series_any || !s.y_right)
                    .flat_map(|s| {
                        s.y.iter()
                            .enumerate()
                            .map(move |(i, &v)| v + s.yhi.get(i).copied().unwrap_or(0.0).abs())
                    })
                    .fold(f64::NEG_INFINITY, f64::max)
            };
            let (xmin, xmax, xstep) = match xlim {
                Some((a, b)) => (a, b, nice_tick_step(a, b, 5)),
                None if x_scale == AxisScale::Datetime => (
                    raw_xmin,
                    raw_xmax,
                    ((raw_xmax - raw_xmin).abs() / 4.0).max(1.0),
                ),
                None => nice_range(raw_xmin, raw_xmax, 5),
            };
            let (ymin, ymax, ystep) = match ylim {
                Some((a, b)) => (a, b, nice_tick_step(a, b, 5)),
                None => {
                    if y_scale == AxisScale::Logit {
                        (
                            raw_ymin.clamp(0.001, 0.01),
                            raw_ymax.clamp(0.99, 0.999),
                            0.2,
                        )
                    } else if matches!(y_scale, AxisScale::Log10 | AxisScale::Log2) {
                        ((raw_ymin * 0.5).max(1e-3), raw_ymax * 2.5, 1.0)
                    } else {
                        nice_range(raw_ymin, raw_ymax * 1.12, 5)
                    }
                }
            };
            let (ov_xmin, ov_xmax) = if is_bar_like && xlim.is_none() {
                let n_cats = cats.len().max(series[0].y.len()).max(1);
                (-0.5_f64, n_cats as f64 - 0.5)
            } else {
                (xmin, xmax)
            };
            draw_shaded_regions_background(
                out, val, ml, mt, pw, ph, ov_xmin, ov_xmax, ymin, ymax, log_x, log_y, broken_y,
            );
            draw_std_axes_scaled(
                out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, y_scale, y_fmt, broken_y,
                theme, false,
            );

            // Optional dual-Y right axis
            let has_right = series.iter().any(|s| s.y_right);
            let r_scale = parse_axis_scale(val, "right_y_scale", false);
            let (rymin, rymax) = if has_right {
                if let Some(arr) = val.get("right_ylim").and_then(JsonValue::as_array) {
                    if arr.len() == 2 {
                        (
                            arr[0].as_f64().unwrap_or(0.0),
                            arr[1].as_f64().unwrap_or(1.0),
                        )
                    } else {
                        (0.0, 1.0)
                    }
                } else {
                    let rlo = series
                        .iter()
                        .filter(|s| s.y_right)
                        .flat_map(|s| s.y.iter())
                        .copied()
                        .fold(f64::INFINITY, f64::min);
                    let rhi = series
                        .iter()
                        .filter(|s| s.y_right)
                        .flat_map(|s| s.y.iter())
                        .copied()
                        .fold(f64::NEG_INFINITY, f64::max);
                    if matches!(r_scale, AxisScale::Log10 | AxisScale::Log2) {
                        ((rlo * 0.5).max(1.0), rhi * 2.5)
                    } else {
                        let (a, b, _) = nice_range(rlo, rhi * 1.1, 5);
                        (a, b)
                    }
                }
            } else {
                (0.0, 1.0)
            };
            if has_right {
                let rcol = j_str(val, "right_y_color").if_empty_then(|| "#B82925".into());
                let rx = ml + pw;
                out.push_str(&format!(
                    r#"  <line x1="{rx:.1}" y1="{mt:.1}" x2="{rx:.1}" y2="{:.1}" stroke="{rcol}" stroke-width="1.3"/>
"#,
                    mt + ph
                ));
                if matches!(r_scale, AxisScale::Log10) {
                    let p0 = rymin.max(1e-6).log10().floor() as i32;
                    let p1 = rymax.max(1e-5).log10().ceil() as i32;
                    for p in p0..=p1 {
                        let tv = 10.0_f64.powi(p);
                        if tv >= rymin * 0.99 && tv <= rymax * 1.01 {
                            let py = map_y_px_scaled(tv, rymin, rymax, mt, ph, r_scale, None);
                            out.push_str(&format!(
                                r#"  <line x1="{rx:.1}" y1="{py:.1}" x2="{:.1}" y2="{py:.1}" stroke="{rcol}" stroke-width="1"/>
  <text x="{:.1}" y="{:.1}" font-size="8.0" fill="{rcol}">10{}</text>
"#,
                                rx + 4.0, rx + 7.0, py + 3.0, to_unicode_sup_i32(p)
                            ));
                        }
                    }
                } else {
                    for k in 0..=4 {
                        let tv = rymin + (rymax - rymin) * (k as f64 / 4.0);
                        let py = map_y_px_scaled(tv, rymin, rymax, mt, ph, r_scale, None);
                        out.push_str(&format!(
                            r#"  <line x1="{rx:.1}" y1="{py:.1}" x2="{:.1}" y2="{py:.1}" stroke="{rcol}" stroke-width="1"/>
  <text x="{:.1}" y="{:.1}" font-size="8.2" fill="{rcol}">{}</text>
"#,
                            rx + 4.0, rx + 7.0, py + 3.0, fmt_tick(tv, (rymax - rymin) / 4.0)
                        ));
                    }
                }
                let rlbl = j_str(val, "right_y_label");
                if !rlbl.is_empty() {
                    let tx = w - 12.0;
                    let ty = mt + ph * 0.5;
                    out.push_str(&format!(
                        r#"  <text x="{tx:.1}" y="{ty:.1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="{rcol}" transform="rotate(90 {tx:.1} {ty:.1})">{}</text>
"#,
                        format_math_svg(&rlbl)
                    ));
                }
            }

            let mut legend_items: Vec<(String, String, String, String)> = Vec::new();
            let mut deferred_vlabels = String::new();
            let has_ref_lines = val
                .get("reference_lines")
                .and_then(JsonValue::as_array)
                .map(|a| !a.is_empty())
                .unwrap_or(false);
            if is_bar_like {
                let n_cats = cats.len().max(series[0].y.len()).max(1);
                let gw = pw / n_cats as f64;
                let bw = (gw * 0.78)
                    / if is_stacked {
                        1.0
                    } else {
                        series.len().max(1) as f64
                    };
                let y_base = map_y_px_scaled(
                    if matches!(y_scale, AxisScale::Log10 | AxisScale::Log2) {
                        ymin.max(1e-12)
                    } else {
                        0.0_f64.clamp(ymin, ymax)
                    },
                    ymin,
                    ymax,
                    mt,
                    ph,
                    y_scale,
                    broken_y,
                );
                let mut bottoms = vec![0.0_f64; n_cats];
                for (si, s) in series.iter().enumerate() {
                    if !s.name.is_empty() && (series.len() > 1 || s.name != "Value") {
                        legend_items.push((
                            s.name.clone(),
                            s.color.clone(),
                            s.ls.clone(),
                            s.mk.clone(),
                        ));
                    }
                    for (ci, &yv) in s.y.iter().enumerate() {
                        let col = s
                            .bar_colors
                            .get(ci)
                            .filter(|c| !c.is_empty())
                            .map(String::as_str)
                            .unwrap_or(s.color.as_str());
                        let bx = if is_stacked {
                            ml + ci as f64 * gw + gw * 0.11
                        } else {
                            ml + ci as f64 * gw + gw * 0.11 + si as f64 * bw
                        };
                        let y_lo_val = if is_stacked { bottoms[ci] } else { 0.0 };
                        let y_hi_val = if is_stacked { bottoms[ci] + yv } else { yv };
                        let py_top =
                            map_y_px_scaled(y_hi_val, ymin, ymax, mt, ph, y_scale, broken_y);
                        let py_bot = if is_stacked {
                            map_y_px_scaled(y_lo_val, ymin, ymax, mt, ph, y_scale, broken_y)
                        } else {
                            y_base
                        };
                        let (ry, rh) = if py_top <= py_bot {
                            (py_top, (py_bot - py_top).max(1.0))
                        } else {
                            (py_bot, (py_top - py_bot).max(1.0))
                        };
                        let rbw = (bw - if n_cats > 30 { 0.2 } else { 1.4 }).max(1.5);
                        if n_cats > 30 {
                            out.push_str(&format!(
                                r#"  <rect x="{bx:.1}" y="{ry:.1}" width="{rbw:.1}" height="{rh:.1}" fill="{col}"/>"#
                            ));
                        } else {
                            out.push_str(&format!(
                                r##"  <rect x="{bx:.1}" y="{ry:.1}" width="{rbw:.1}" height="{rh:.1}" rx="1.2" fill="{col}" stroke="#1E293B" stroke-width="0.4"/>"##
                            ));
                        }
                        out.push('\n');
                        let bar_h = if series.len() == 1 {
                            s.hatches
                                .get(ci)
                                .or_else(|| top_hatches.get(ci))
                                .map(String::as_str)
                                .unwrap_or(s.hatch.as_str())
                        } else {
                            s.hatch.as_str()
                        };
                        if let Some(pid) = hatch_pattern_id(bar_h) {
                            draw_rect_hatch_overlay(out, bx, ry, rbw, rh, pid);
                        }
                        let el = s.ylo.get(ci).copied().unwrap_or(0.0).abs();
                        let eh = s.yhi.get(ci).copied().unwrap_or(0.0).abs();
                        let mut label_top_y = ry;
                        if el > 0.0 || eh > 0.0 {
                            let cx = bx + rbw * 0.5;
                            let yt =
                                map_y_px_scaled(yv + eh, ymin, ymax, mt, ph, y_scale, broken_y);
                            let yb =
                                map_y_px_scaled(yv - el, ymin, ymax, mt, ph, y_scale, broken_y);
                            label_top_y = yt.min(label_top_y);
                            out.push_str(&format!(
                                r#"  <line x1="{cx:.1}" y1="{yt:.1}" x2="{cx:.1}" y2="{yb:.1}" stroke="{}" stroke-width="1.3"/>
  <line x1="{:.1}" y1="{yt:.1}" x2="{:.1}" y2="{yt:.1}" stroke="{}" stroke-width="1.3"/>
  <line x1="{:.1}" y1="{yb:.1}" x2="{:.1}" y2="{yb:.1}" stroke="{}" stroke-width="1.3"/>
"#,
                                theme.text, cx - 3.5, cx + 3.5, theme.text, cx - 3.5, cx + 3.5, theme.text
                            ));
                        }
                        if let Some(vtxt) = s.value_labels.get(ci) {
                            if !vtxt.is_empty() {
                                let vcol = if s.value_label_color.is_empty() {
                                    col
                                } else {
                                    s.value_label_color.as_str()
                                };
                                let cx = bx + rbw * 0.5;
                                let v_fs = if series.len() >= 2 && n_cats >= 3 {
                                    6.6
                                } else {
                                    7.4
                                };
                                let vlines: Vec<&str> = vtxt.split('\n').collect();
                                if has_ref_lines {
                                    let max_c =
                                        vlines.iter().map(|l| l.chars().count()).max().unwrap_or(1);
                                    let pw_b = (max_c as f64) * (v_fs * 0.58) + 5.0;
                                    let ph_b = (vlines.len() as f64) * (v_fs + 2.0) + 2.5;
                                    let by_b = label_top_y - ph_b - 2.0;
                                    deferred_vlabels.push_str(&format!(
                                        r##"  <rect x="{:.1}" y="{by_b:.1}" width="{pw_b:.1}" height="{ph_b:.1}" rx="2" fill="#FFFFFF" fill-opacity="0.88"/>
"##,
                                        cx - pw_b * 0.5
                                    ));
                                }
                                for (li, vln) in vlines.iter().rev().enumerate() {
                                    let vy = label_top_y - 4.0 - li as f64 * (v_fs + 2.0);
                                    deferred_vlabels.push_str(&format!(
                                        r#"  <text x="{cx:.1}" y="{vy:.1}" text-anchor="middle" font-size="{v_fs:.1}" font-weight="700" fill="{vcol}">{}</text>
"#,
                                        format_math_svg(vln)
                                    ));
                                }
                            }
                        }
                        if is_stacked && ci < bottoms.len() {
                            bottoms[ci] += yv;
                        }
                    }
                }
                let rot = j_f64(val, "x_tick_rotation", 0.0).unwrap_or(0.0);
                if let Some(xt_arr) = val.get("x_ticks").and_then(JsonValue::as_array) {
                    let xtl = j_str_vec(val, "x_ticklabels");
                    for (ti, tv) in xt_arr.iter().enumerate() {
                        if let Some(xv) = tv.as_f64() {
                            let cx = ml + ((xv + 0.5) / n_cats as f64).clamp(0.0, 1.0) * pw;
                            let lbl = xtl.get(ti).cloned().unwrap_or_else(|| format!("{:.0}", xv));
                            out.push_str(&format!(
                                r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.6" fill="{}">{}</text>
"#,
                                mt + ph + 14.0, theme.muted, format_math_svg(&lbl)
                            ));
                        }
                    }
                } else if n_cats <= 30 {
                    for ci in 0..n_cats {
                        let lbl = cats.get(ci).map(String::as_str).unwrap_or("");
                        let cx = ml + (ci as f64 + 0.5) * gw;
                        if rot.abs() >= 15.0 {
                            let ty = mt + ph + 12.0;
                            let flat = lbl.replace('\n', " ");
                            out.push_str(&format!(
                                r#"  <text x="{cx:.1}" y="{ty:.1}" text-anchor="end" font-size="8.0" fill="{}" transform="rotate(-{rot:.0} {cx:.1} {ty:.1})">{}</text>
"#,
                                theme.muted, format_math_svg(&flat)
                            ));
                        } else {
                            for (li, ln) in lbl.split('\n').enumerate() {
                                out.push_str(&format!(
                                    r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.4" fill="{}">{}</text>
"#,
                                    mt + ph + 13.0 + li as f64 * 10.0, theme.muted, format_math_svg(ln)
                                ));
                            }
                        }
                    }
                }
            } else {
                if let Some(xt_arr) = val.get("x_ticks").and_then(JsonValue::as_array) {
                    let xtl = j_str_vec(val, "x_ticklabels");
                    for (ti, tv) in xt_arr.iter().enumerate() {
                        if let Some(xv) = tv.as_f64() {
                            let px = ml + map_val_scaled(xv, xmin, xmax, x_scale) * pw;
                            let lbl = xtl.get(ti).cloned().unwrap_or_else(|| fmt_tick(xv, xstep));
                            out.push_str(&format!(
                                r#"  <line x1="{px:.1}" y1="{:.1}" x2="{px:.1}" y2="{:.1}" stroke="{}" stroke-width="1"/>
"#,
                                mt + ph, mt + ph + 4.0, theme.spine
                            ));
                            for (li, ln) in lbl.split('\n').enumerate() {
                                out.push_str(&format!(
                                    r#"  <text x="{px:.1}" y="{:.1}" text-anchor="middle" font-size="8.4" fill="{}">{}</text>
"#,
                                    mt + ph + 14.0 + li as f64 * 10.0, theme.muted, format_math_svg(ln)
                                ));
                            }
                        }
                    }
                } else {
                    draw_x_ticks_scaled(
                        out,
                        ml,
                        mt + ph,
                        pw,
                        xmin,
                        xmax,
                        xstep,
                        x_scale,
                        x_fmt,
                        theme,
                    );
                }
                let default_shapes = ["circle", "square", "triangle", "diamond", "cross"];
                for (si, s) in series.iter().enumerate() {
                    let col = s.color.as_str();
                    let shape = if s.mk.is_empty() {
                        default_shapes[si % default_shapes.len()]
                    } else {
                        s.mk.as_str()
                    };
                    if !s.name.is_empty() {
                        legend_items.push((
                            s.name.clone(),
                            col.to_string(),
                            s.ls.clone(),
                            shape.to_string(),
                        ));
                    }
                    let (symin, symax, sy_sc) = if s.y_right {
                        (rymin, rymax, r_scale)
                    } else {
                        (ymin, ymax, y_scale)
                    };
                    let mut pts = Vec::with_capacity(s.x.len());
                    for (pi, (&xv, &yv)) in s.x.iter().zip(s.y.iter()).enumerate() {
                        let px = ml + map_val_scaled(xv, xmin, xmax, x_scale) * pw;
                        let py = map_y_px_scaled(yv, symin, symax, mt, ph, sy_sc, broken_y);
                        pts.push(format!("{px:.1},{py:.1}"));
                        let el = s.ylo.get(pi).copied().unwrap_or(0.0).abs();
                        let eh = s.yhi.get(pi).copied().unwrap_or(0.0).abs();
                        if el > 0.0 || eh > 0.0 {
                            let yt =
                                map_y_px_scaled(yv + eh, symin, symax, mt, ph, sy_sc, broken_y);
                            let yb =
                                map_y_px_scaled(yv - el, symin, symax, mt, ph, sy_sc, broken_y);
                            out.push_str(&format!(
                                r#"  <line x1="{px:.1}" y1="{yt:.1}" x2="{px:.1}" y2="{yb:.1}" stroke="{col}" stroke-width="1.2" stroke-opacity="0.85"/>
  <line x1="{:.1}" y1="{yt:.1}" x2="{:.1}" y2="{yt:.1}" stroke="{col}" stroke-width="1.1"/>
  <line x1="{:.1}" y1="{yb:.1}" x2="{:.1}" y2="{yb:.1}" stroke="{col}" stroke-width="1.1"/>
"#,
                                px - 3.0, px + 3.0, px - 3.0, px + 3.0
                            ));
                        }
                    }
                    if s.s_kind == "line" && pts.len() >= 2 {
                        let dash = linestyle_dasharray(&s.ls);
                        let dash_attr = if dash.is_empty() {
                            String::new()
                        } else {
                            format!(r#" stroke-dasharray="{dash}""#)
                        };
                        out.push_str(&format!(
                            r#"  <polyline fill="none" stroke="{col}" stroke-width="{:.1}"{dash_attr} points="{}"/>"#,
                            s.lw,
                            pts.join(" ")
                        ));
                        out.push('\n');
                    }
                    for (pi, (&xv, &yv)) in s.x.iter().zip(s.y.iter()).enumerate() {
                        let px = ml + map_val_scaled(xv, xmin, xmax, x_scale) * pw;
                        let py = map_y_px_scaled(yv, symin, symax, mt, ph, sy_sc, broken_y);
                        let pcol = s
                            .bar_colors
                            .get(pi)
                            .filter(|c| !c.is_empty())
                            .map(String::as_str)
                            .unwrap_or(col);
                        let fill_c = if s.hollow { theme.bg } else { pcol };
                        let stroke_c = if s.hollow { pcol } else { theme.bg };
                        draw_marker_svg(out, shape, px, py, s.ms, fill_c, stroke_c);
                        if let Some(plbl) = s.point_labels.get(pi) {
                            if !plbl.is_empty() {
                                out.push_str(&format!(
                                    r#"  <text x="{px:.1}" y="{:.1}" text-anchor="middle" font-size="7.6" font-weight="700" fill="{pcol}">{}</text>
"#,
                                    py - s.ms - 3.0, format_math_svg(plbl)
                                ));
                            }
                        }
                    }
                }
            }
            if !legend_items.is_empty()
                && (legend_items.len() > 1 || val.get("legend_position").is_some())
            {
                let lpos = j_str(val, "legend_position").if_empty_then(|| "auto".into());
                let leg_refs: Vec<(String, &str, &str, &str)> = legend_items
                    .iter()
                    .map(|(n, c, l, m)| (n.clone(), c.as_str(), l.as_str(), m.as_str()))
                    .collect();
                draw_universal_legend(out, &leg_refs, &lpos, w, h, ml, mt, pw, ph, theme);
            }
            draw_overlays(
                out, val, ml, mt, pw, ph, ov_xmin, ov_xmax, ymin, ymax, log_x, log_y, broken_y,
                theme, pal,
            );
            if !deferred_vlabels.is_empty() {
                out.push_str(&deferred_vlabels);
            }
            return Ok(());
        }
    }
    // Delegate other core kinds directly to charts.rs core inner renderer
    let parsed = parse_chart_spec_value(val)?;
    if let ChartInputSpec::Single(mut spec) = parsed {
        spec.width = w;
        spec.height = h;
        out.clear();
        out.push_str(&render_chart_inner_pub(&spec, 0.0, 0.0)?);
    }
    Ok(())
}

// ============================================================================
// 1. Horizontal Bar
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_horizontal_bar(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let cats = j_str_vec(val, "categories");
    struct HBarSeries {
        name: String,
        vals: Vec<f64>,
        color: String,
        bar_colors: Vec<String>,
        value_labels: Vec<String>,
        value_label_color: String,
    }
    let mut series: Vec<HBarSeries> = Vec::new();
    if let Some(arr) = val.get("series").and_then(JsonValue::as_array) {
        for (i, s) in arr.iter().enumerate() {
            let vals = j_f64_vec(s, "values").or_else(|_| j_f64_vec(s, "y"))?;
            series.push(HBarSeries {
                name: j_str(s, "name"),
                vals,
                color: j_str(s, "color").if_empty_then(|| pal[i % pal.len()].to_string()),
                bar_colors: j_str_vec(s, "colors"),
                value_labels: j_str_vec(s, "value_labels"),
                value_label_color: j_str(s, "value_label_color"),
            });
        }
    } else if let Ok(vals) = j_f64_vec(val, "values") {
        series.push(HBarSeries {
            name: String::new(),
            vals,
            color: j_str(val, "color").if_empty_then(|| pal[0].to_string()),
            bar_colors: j_str_vec(val, "colors"),
            value_labels: j_str_vec(val, "value_labels"),
            value_label_color: j_str(val, "value_label_color"),
        });
    }
    if series.is_empty() || series[0].vals.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "horizontal_bar needs 'values' or 'series'".into(),
        ));
    }
    let n_cats = cats.len().max(series[0].vals.len()).max(1);
    let max_lbl = cats
        .iter()
        .flat_map(|c| c.split('\n'))
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(6);
    let ml = ((max_lbl as f64) * 5.2 + 20.0).clamp(80.0, w * 0.40);
    let lpos = j_str(val, "legend_position").if_empty_then(|| "auto".into());
    let est_hleg_w: f64 = series
        .iter()
        .filter(|s| !s.name.is_empty() && (series.len() > 1 || s.name != "Value"))
        .map(|s| s.name.chars().count() as f64 * 5.4 + 28.0)
        .sum();
    let mt = if lpos.eq_ignore_ascii_case("top") {
        if est_hleg_w > (w - 24.0) {
            68.0
        } else {
            56.0
        }
    } else {
        40.0
    };
    let mr = 64.0;
    let mb = 50.0;
    let pw = (w - ml - mr).max(80.0);
    let ph = (h - mt - mb).max(60.0);
    let log_x = val
        .get("log_x")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
        || matches!(
            j_str(val, "x_scale").to_ascii_lowercase().as_str(),
            "log" | "log10"
        );
    let x_scale = if log_x {
        AxisScale::Log10
    } else {
        AxisScale::Linear
    };
    let xlim = val.get("xlim").and_then(JsonValue::as_array).and_then(|a| {
        if a.len() == 2 {
            Some((a[0].as_f64()?, a[1].as_f64()?))
        } else {
            None
        }
    });
    let raw_min = series
        .iter()
        .flat_map(|s| s.vals.iter())
        .copied()
        .fold(if log_x { f64::INFINITY } else { 0.0_f64 }, f64::min);
    let raw_max = series
        .iter()
        .flat_map(|s| s.vals.iter())
        .copied()
        .fold(if log_x { 1.0_f64 } else { 0.0_f64 }, f64::max);
    let (xmin, xmax, xstep) = match xlim {
        Some((a, b)) => (a, b, nice_tick_step(a, b, 6)),
        None if log_x => ((raw_min * 0.5).max(0.5), raw_max * 5.0, 1.0),
        None => nice_range(raw_min * 1.12, raw_max * 1.15, 5),
    };
    let row_h = ph / n_cats as f64;
    let n_s = series.len().max(1);
    let bh = ((row_h * 0.74) / n_s as f64).clamp(3.0, 26.0);
    let zero_x = if log_x {
        ml
    } else {
        ml + map_val_scaled(0.0_f64.clamp(xmin, xmax), xmin, xmax, x_scale) * pw
    };

    // Draw vertical gridlines
    if !log_x {
        let mut t = (xmin / xstep).ceil() * xstep;
        while t <= xmax + xstep * 1e-4 {
            let px = ml + map_val_scaled(t, xmin, xmax, x_scale) * pw;
            out.push_str(&format!(
                r#"  <line x1="{px:.1}" y1="{mt:.1}" x2="{px:.1}" y2="{:.1}" stroke="{}" stroke-width="0.7" stroke-dasharray="3,3"/>
"#,
                mt + ph, theme.grid
            ));
            t += xstep;
        }
    }

    // Draw shaded regions before bars (inverted Y coordinates 0..n_cats)
    if let Some(regs) = val.get("shaded_regions").and_then(JsonValue::as_array) {
        for r in regs {
            let axis = j_str(r, "axis").to_ascii_lowercase();
            let lo = j_f64(r, "min", f64::NAN).unwrap_or(f64::NAN);
            let hi = j_f64(r, "max", f64::NAN).unwrap_or(f64::NAN);
            if !lo.is_finite() || !hi.is_finite() {
                continue;
            }
            let col = r
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#10B981");
            let alpha = j_f64(r, "alpha", 0.14).unwrap_or(0.14).clamp(0.03, 0.6);
            if axis == "x" {
                let x1 = ml + map_val_scaled(lo, xmin, xmax, x_scale) * pw;
                let x2 = ml + map_val_scaled(hi, xmin, xmax, x_scale) * pw;
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{mt:.1}" width="{:.1}" height="{ph:.1}" fill="{col}" fill-opacity="{alpha:.2}"/>
"#,
                    x1.min(x2), (x2 - x1).abs().max(1.0)
                ));
            } else {
                let y1 = mt + ((lo + 0.5) / n_cats as f64).clamp(0.0, 1.0) * ph;
                let y2 = mt + ((hi + 0.5) / n_cats as f64).clamp(0.0, 1.0) * ph;
                out.push_str(&format!(
                    r#"  <rect x="{ml:.1}" y="{:.1}" width="{pw:.1}" height="{:.1}" fill="{col}" fill-opacity="{alpha:.2}"/>
"#,
                    y1.min(y2), (y2 - y1).abs().max(1.0)
                ));
            }
        }
    }

    // Parse optional overlay_markers (e.g. AU-ROC diamonds plotted over PR-AUC bars)
    let mut overlay_marker_sets: Vec<(Vec<f64>, String, String, f64, String)> = Vec::new();
    if let Some(om_val) = val.get("overlay_markers") {
        let items: Vec<&JsonValue> = if let Some(arr) = om_val.as_array() {
            arr.iter().collect()
        } else if om_val.as_object().is_some() {
            vec![om_val]
        } else {
            Vec::new()
        };
        for item in items {
            let mvals: Vec<f64> = item
                .get("values")
                .and_then(JsonValue::as_array)
                .map(|a| a.iter().map(|v| v.as_f64().unwrap_or(f64::NAN)).collect())
                .unwrap_or_default();
            if !mvals.is_empty() {
                let mcol = item
                    .get("color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#0F172A")
                    .to_string();
                let mshape = item
                    .get("marker")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("D")
                    .to_string();
                let mr = item
                    .get("size")
                    .and_then(JsonValue::as_f64)
                    .unwrap_or(4.0)
                    .clamp(2.0, 9.0);
                let mname = item
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                overlay_marker_sets.push((mvals, mcol, mshape, mr, mname));
            }
        }
    }

    let mut legend_items: Vec<(String, String, String, String)> = Vec::new();
    let mut deferred_vlabels = String::new();
    let has_ref_lines = val
        .get("reference_lines")
        .and_then(JsonValue::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    for (si, s) in series.iter().enumerate() {
        if !s.name.is_empty() && (n_s > 1 || s.name != "Value") {
            legend_items.push((
                s.name.clone(),
                s.color.clone(),
                String::new(),
                String::new(),
            ));
        }
        for (i, &v) in s.vals.iter().enumerate() {
            let group_cy = mt + (i as f64 + 0.5) * row_h;
            let bar_cy = group_cy + (si as f64 - (n_s as f64 - 1.0) * 0.5) * (bh + 1.0);
            let px = ml + map_val_scaled(v, xmin, xmax, x_scale) * pw;
            let (rx, rw) = if px >= zero_x {
                (zero_x, (px - zero_x).max(1.5))
            } else {
                (px, (zero_x - px).max(1.5))
            };
            let col = s
                .bar_colors
                .get(i)
                .filter(|c| !c.is_empty())
                .map(String::as_str)
                .unwrap_or(
                    if n_s == 1 && val.get("color").is_none() && s.bar_colors.is_empty() {
                        pal[i % pal.len()]
                    } else {
                        s.color.as_str()
                    },
                );
            out.push_str(&format!(
                r##"  <rect x="{rx:.1}" y="{:.1}" width="{rw:.1}" height="{bh:.1}" rx="1.4" fill="{col}" stroke="#1E293B" stroke-width="0.4"/>
"##,
                bar_cy - bh * 0.5
            ));
            if let Some(vtxt) = s.value_labels.get(i) {
                if !vtxt.is_empty() {
                    let vcol = if s.value_label_color.is_empty() {
                        col
                    } else {
                        s.value_label_color.as_str()
                    };
                    let mut max_overlay_px = px;
                    if si == 0 {
                        for (mvals, _, _, mr, _) in &overlay_marker_sets {
                            if let Some(&mv) = mvals.get(i) {
                                if mv.is_finite() {
                                    let mpx = ml
                                        + map_val_scaled(mv, xmin, xmax, x_scale) * pw
                                        + mr
                                        + 2.5;
                                    if mpx > max_overlay_px {
                                        max_overlay_px = mpx;
                                    }
                                }
                            }
                        }
                    }
                    let (tx, anchor) = if !log_x && v < 0.0 {
                        (px - 4.0, "end")
                    } else {
                        (max_overlay_px + 4.0, "start")
                    };
                    if has_ref_lines {
                        let pw_b = (vtxt.chars().count() as f64) * 4.5 + 5.0;
                        let bx_b = if anchor == "end" {
                            tx - pw_b + 2.0
                        } else {
                            tx - 2.0
                        };
                        deferred_vlabels.push_str(&format!(
                            r##"  <rect x="{bx_b:.1}" y="{:.1}" width="{pw_b:.1}" height="10.5" rx="2" fill="#FFFFFF" fill-opacity="0.88"/>
"##,
                            bar_cy - 5.2
                        ));
                    }
                    deferred_vlabels.push_str(&format!(
                        r#"  <text x="{tx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="7.6" font-weight="700" fill="{vcol}">{}</text>
"#,
                        bar_cy + 2.6, format_math_svg(vtxt)
                    ));
                }
            } else if n_s == 1 && s.value_labels.is_empty() {
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" font-size="8.2" fill="{}">{:.2}</text>
"#,
                    px + 4.0,
                    bar_cy + 2.8,
                    theme.muted,
                    v
                ));
            }
        }
    }

    // Draw overlay_markers on top of bars
    for (mvals, mcol, mshape, mr, mname) in &overlay_marker_sets {
        if !mname.is_empty() {
            legend_items.push((mname.clone(), mcol.clone(), String::new(), mshape.clone()));
        }
        for (i, &mv) in mvals.iter().enumerate().take(n_cats) {
            if !mv.is_finite() {
                continue;
            }
            let group_cy = mt + (i as f64 + 0.5) * row_h;
            let mpx = ml + map_val_scaled(mv, xmin, xmax, x_scale) * pw;
            draw_marker_svg(out, mshape, mpx, group_cy, *mr, mcol, "#FFFFFF");
        }
    }

    // Category Y labels
    for i in 0..n_cats {
        let cy = mt + (i as f64 + 0.5) * row_h;
        let lbl = cats
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("Item {}", i + 1));
        let lns: Vec<&str> = lbl.split('\n').collect();
        let y0_t = cy - (lns.len() as f64 - 1.0) * 4.5 + 3.0;
        for (li, ln) in lns.iter().enumerate() {
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.2" fill="{}">{}</text>
"#,
                ml - 6.0,
                y0_t + li as f64 * 9.5,
                theme.text,
                format_math_svg(ln)
            ));
        }
    }
    if !log_x && xmin < 0.0 && xmax > 0.0 {
        out.push_str(&format!(
            r#"  <line x1="{zero_x:.1}" y1="{mt:.1}" x2="{zero_x:.1}" y2="{:.1}" stroke="{}" stroke-width="1.3"/>
"#,
            mt + ph, theme.spine
        ));
    }
    out.push_str(&format!(
        r#"  <line x1="{ml:.1}" y1="{mt:.1}" x2="{ml:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
  <line x1="{ml:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>
"#,
        mt + ph, theme.spine, mt + ph, ml + pw, mt + ph, theme.spine
    ));
    draw_x_ticks_scaled(
        out,
        ml,
        mt + ph,
        pw,
        xmin,
        xmax,
        xstep,
        x_scale,
        TickFmt::Auto,
        theme,
    );
    if !x_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.0" font-weight="600" fill="{}">{}</text>
"#,
            ml + pw / 2.0, mt + ph + 34.0, theme.text, format_math_svg(x_label)
        ));
    }
    if !y_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="14" y="{:.1}" text-anchor="middle" font-size="10.0" font-weight="600" fill="{}" transform="rotate(-90 14 {:.1})">{}</text>
"#,
            mt + ph / 2.0, theme.text, mt + ph / 2.0, format_math_svg(y_label)
        ));
    }
    if !legend_items.is_empty() {
        let leg_refs: Vec<(String, &str, &str, &str)> = legend_items
            .iter()
            .map(|(n, c, l, m)| (n.clone(), c.as_str(), l.as_str(), m.as_str()))
            .collect();
        draw_universal_legend(out, &leg_refs, &lpos, w, h, ml, mt, pw, ph, theme);
    }
    // Reference lines and explicit annotations
    draw_overlays(
        out,
        val,
        ml,
        mt,
        pw,
        ph,
        xmin,
        xmax,
        0.0,
        n_cats as f64,
        log_x,
        false,
        None,
        theme,
        pal,
    );
    if !deferred_vlabels.is_empty() {
        out.push_str(&deferred_vlabels);
    }
    Ok(())
}

// ============================================================================
// 1b. Range Bar (Horizontal Intervals with Midpoint & Labels)
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_range_bar(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    x_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let rows = val
        .get("rows")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("range_bar requires 'rows' array".into()))?;
    if rows.is_empty() {
        return Err(HeyHoError::InvalidFormat("range_bar rows empty".into()));
    }
    let max_lbl = rows
        .iter()
        .flat_map(|r| {
            j_str(r, "label")
                .split('\n')
                .map(|s| s.chars().count())
                .collect::<Vec<_>>()
        })
        .max()
        .unwrap_or(10);
    let ml = ((max_lbl as f64) * 5.2 + 22.0).clamp(96.0, w * 0.36);
    let mt = 38.0;
    let mr = 28.0;
    let mb = 48.0;
    let pw = (w - ml - mr).max(80.0);
    let ph = (h - mt - mb).max(60.0);
    let xlim = val.get("xlim").and_then(JsonValue::as_array).and_then(|a| {
        if a.len() == 2 {
            Some((a[0].as_f64()?, a[1].as_f64()?))
        } else {
            None
        }
    });
    let max_hi = rows
        .iter()
        .map(|r| j_f64(r, "high", 1.0).unwrap_or(1.0))
        .fold(1.0_f64, f64::max);
    let (xmin, xmax, xstep) = xlim
        .map(|(a, b)| (a, b, nice_tick_step(a, b, 6)))
        .unwrap_or_else(|| nice_range(0.0, max_hi * 1.55, 6));
    let n = rows.len();
    let row_h = ph / n as f64;
    let bh = (row_h * 0.56).clamp(8.0, 26.0);

    // Optional shaded row bands
    if let Some(regs) = val.get("shaded_regions").and_then(JsonValue::as_array) {
        for r in regs {
            let lo = j_f64(r, "min", 0.0).unwrap_or(0.0);
            let hi = j_f64(r, "max", 1.0).unwrap_or(1.0);
            let col = r
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#10B981");
            let alpha = j_f64(r, "alpha", 0.12).unwrap_or(0.12);
            let y1 = mt + ((lo + 0.5) / n as f64).clamp(0.0, 1.0) * ph;
            let y2 = mt + ((hi + 0.5) / n as f64).clamp(0.0, 1.0) * ph;
            out.push_str(&format!(
                r#"  <rect x="{ml:.1}" y="{:.1}" width="{pw:.1}" height="{:.1}" fill="{col}" fill-opacity="{alpha:.2}"/>
"#,
                y1.min(y2), (y2 - y1).abs().max(2.0)
            ));
        }
    }

    for (ri, r) in rows.iter().enumerate() {
        let cy = mt + (ri as f64 + 0.5) * row_h;
        let lo = j_f64(r, "low", 0.0).unwrap_or(0.0);
        let hi = j_f64(r, "high", lo + 0.1).unwrap_or(lo + 0.1);
        let col = r
            .get("color")
            .and_then(JsonValue::as_str)
            .unwrap_or(pal[ri % pal.len()]);
        let x1 = ml + map_val(lo, xmin, xmax, false) * pw;
        let x2 = ml + map_val(hi, xmin, xmax, false) * pw;
        out.push_str(&format!(
            r##"  <rect x="{x1:.1}" y="{:.1}" width="{:.1}" height="{bh:.1}" rx="1.5" fill="{col}" stroke="#1E293B" stroke-width="0.7"/>
"##,
            cy - bh * 0.5, (x2 - x1).max(2.5)
        ));
        if let Some(mv) = r.get("mid").and_then(JsonValue::as_f64) {
            let xm = ml + map_val(mv, xmin, xmax, false) * pw;
            out.push_str(&format!(
                r##"  <line x1="{xm:.1}" y1="{:.1}" x2="{xm:.1}" y2="{:.1}" stroke="#FFFFFF" stroke-width="2.2"/>
"##,
                cy - bh * 0.42, cy + bh * 0.42
            ));
        }
        let lbl = j_str(r, "label");
        let lns: Vec<&str> = lbl.split('\n').collect();
        let y0_t = cy - (lns.len() as f64 - 1.0) * 4.5 + 3.0;
        for (li, ln) in lns.iter().enumerate() {
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.2" fill="{}">{}</text>
"#,
                ml - 7.0,
                y0_t + li as f64 * 9.5,
                theme.text,
                format_math_svg(ln)
            ));
        }
        let rtxt = j_str(r, "text");
        if !rtxt.is_empty() {
            let tcol = r
                .get("text_color")
                .and_then(JsonValue::as_str)
                .unwrap_or(col);
            let rlns: Vec<&str> = rtxt.split('\n').collect();
            let ry0 = cy - (rlns.len() as f64 - 1.0) * 4.5 + 3.0;
            for (li, rln) in rlns.iter().enumerate() {
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" font-size="7.8" font-weight="700" fill="{tcol}">{}</text>
"#,
                    x2 + 6.0, ry0 + li as f64 * 9.5, format_math_svg(rln)
                ));
            }
        }
    }
    out.push_str(&format!(
        r#"  <line x1="{ml:.1}" y1="{mt:.1}" x2="{ml:.1}" y2="{:.1}" stroke="{}" stroke-width="1.3"/>
  <line x1="{ml:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.3"/>
"#,
        mt + ph, theme.spine, mt + ph, ml + pw, mt + ph, theme.spine
    ));
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    if !x_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.0" font-weight="600" fill="{}">{}</text>
"#,
            ml + pw * 0.5, mt + ph + 34.0, theme.text, format_math_svg(x_label)
        ));
    }
    draw_overlays(
        out, val, ml, mt, pw, ph, xmin, xmax, 0.0, n as f64, false, false, None, theme, pal,
    );
    Ok(())
}

// ============================================================================
// 1c. Extended Forest Plot (Single-Series OR Grouped Multi-Series)
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_extended_forest(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    x_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let hide_y = val
        .get("hide_y_labels")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let series_arr = val.get("series").and_then(JsonValue::as_array);
    let rows_arr = val
        .get("rows")
        .or_else(|| val.get("forest_rows"))
        .and_then(JsonValue::as_array);
    let cats: Vec<String> = if let Some(s) = series_arr {
        let _ = s;
        j_str_vec(val, "categories")
    } else if let Some(rs) = rows_arr {
        rs.iter().map(|r| j_str(r, "label")).collect()
    } else {
        return Err(HeyHoError::InvalidFormat(
            "forest requires 'series' or 'rows'".into(),
        ));
    };
    let n = cats.len().max(1);
    let max_lbl = if hide_y {
        0
    } else {
        cats.iter().map(|c| c.chars().count()).max().unwrap_or(8)
    };
    let ml = if hide_y {
        22.0
    } else {
        ((max_lbl as f64) * 5.2 + 18.0).clamp(84.0, w * 0.42)
    };
    let lpos = j_str(val, "legend_position").if_empty_then(|| "top".into());
    let mt = if series_arr.is_some() && lpos.eq_ignore_ascii_case("top") {
        56.0
    } else {
        40.0
    };
    let mr = 20.0;
    let mb = 48.0;
    let pw = (w - ml - mr).max(80.0);
    let ph = (h - mt - mb).max(60.0);
    let xlim = val.get("xlim").and_then(JsonValue::as_array).and_then(|a| {
        if a.len() == 2 {
            Some((a[0].as_f64()?, a[1].as_f64()?))
        } else {
            None
        }
    });
    let (xmin, xmax, xstep) = xlim
        .map(|(a, b)| (a, b, nice_tick_step(a, b, 5)))
        .unwrap_or((0.0, 1.0, 0.2));
    let row_h = ph / n as f64;

    // Optional shaded horizontal group bands
    if let Some(regs) = val.get("shaded_regions").and_then(JsonValue::as_array) {
        for r in regs {
            let lo = j_f64(r, "min", 0.0).unwrap_or(0.0);
            let hi = j_f64(r, "max", 1.0).unwrap_or(1.0);
            let col = r
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#10B981");
            let alpha = j_f64(r, "alpha", 0.10).unwrap_or(0.10);
            let y1 = mt + ((lo + 0.5) / n as f64).clamp(0.0, 1.0) * ph;
            let y2 = mt + ((hi + 0.5) / n as f64).clamp(0.0, 1.0) * ph;
            out.push_str(&format!(
                r#"  <rect x="{ml:.1}" y="{:.1}" width="{pw:.1}" height="{:.1}" fill="{col}" fill-opacity="{alpha:.2}"/>
"#,
                y1.min(y2), (y2 - y1).abs().max(2.0)
            ));
        }
    }

    // Horizontal dotted reference dividers between groups
    if let Some(refs) = val.get("reference_lines").and_then(JsonValue::as_array) {
        for r in refs {
            let ax = j_str(r, "axis").to_ascii_lowercase();
            let v = j_f64(r, "value", 0.0).unwrap_or(0.0);
            let col = r
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#94A3B8");
            if ax == "y" {
                let py = mt + ((v + 0.5) / n as f64).clamp(0.0, 1.0) * ph;
                out.push_str(&format!(
                    r#"  <line x1="{ml:.1}" y1="{py:.1}" x2="{:.1}" y2="{py:.1}" stroke="{col}" stroke-width="1.0" stroke-dasharray="3,3"/>
"#,
                    ml + pw
                ));
            } else {
                let px = ml + map_val(v, xmin, xmax, false) * pw;
                out.push_str(&format!(
                    r#"  <line x1="{px:.1}" y1="{mt:.1}" x2="{px:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.1" stroke-dasharray="4,3"/>
"#,
                    mt + ph
                ));
            }
        }
    }

    let mut legend_items: Vec<(String, String, String, String)> = Vec::new();
    if let Some(s_arr) = series_arr {
        let n_s = s_arr.len().max(1);
        let default_mks = ["circle", "square", "diamond", "triangle"];
        for (si, s) in s_arr.iter().enumerate() {
            let ests = j_f64_vec(s, "estimates").or_else(|_| j_f64_vec(s, "values"))?;
            let clos = j_f64_vec(s, "ci_low").unwrap_or_else(|_| ests.clone());
            let chis = j_f64_vec(s, "ci_high").unwrap_or_else(|_| ests.clone());
            let col = j_str(s, "color").if_empty_then(|| pal[si % pal.len()].to_string());
            let mk = j_str(s, "marker")
                .if_empty_then(|| default_mks[si % default_mks.len()].to_string());
            let nm = j_str(s, "name");
            if !nm.is_empty() {
                legend_items.push((nm, col.clone(), String::new(), mk.clone()));
            }
            for (ri, &est) in ests.iter().enumerate().take(n) {
                let cy = mt
                    + (ri as f64 + 0.5) * row_h
                    + (si as f64 - (n_s as f64 - 1.0) * 0.5) * (row_h * 0.22);
                let x_lo =
                    ml + map_val(clos.get(ri).copied().unwrap_or(est), xmin, xmax, false) * pw;
                let x_hi =
                    ml + map_val(chis.get(ri).copied().unwrap_or(est), xmin, xmax, false) * pw;
                let x_e = ml + map_val(est, xmin, xmax, false) * pw;
                out.push_str(&format!(
                    r#"  <line x1="{x_lo:.1}" y1="{cy:.1}" x2="{x_hi:.1}" y2="{cy:.1}" stroke="{col}" stroke-width="1.8"/>
  <line x1="{x_lo:.1}" y1="{:.1}" x2="{x_lo:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.4"/>
  <line x1="{x_hi:.1}" y1="{:.1}" x2="{x_hi:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.4"/>
"#,
                    cy - 3.5, cy + 3.5, cy - 3.5, cy + 3.5
                ));
                draw_marker_svg(out, &mk, x_e, cy, 4.0, &col, theme.bg);
            }
        }
    } else if let Some(rs) = rows_arr {
        for (ri, r) in rs.iter().enumerate() {
            let cy = mt + (ri as f64 + 0.5) * row_h;
            let est = j_f64(r, "estimate", 0.0).unwrap_or(0.0);
            let lo = j_f64(r, "ci_low", est).unwrap_or(est);
            let hi = j_f64(r, "ci_high", est).unwrap_or(est);
            let col = r.get("color").and_then(JsonValue::as_str).unwrap_or(pal[0]);
            let mk = j_str(r, "marker").if_empty_then(|| "circle".into());
            let x_lo = ml + map_val(lo, xmin, xmax, false) * pw;
            let x_hi = ml + map_val(hi, xmin, xmax, false) * pw;
            let x_e = ml + map_val(est, xmin, xmax, false) * pw;
            out.push_str(&format!(
                r#"  <line x1="{x_lo:.1}" y1="{cy:.1}" x2="{x_hi:.1}" y2="{cy:.1}" stroke="{col}" stroke-width="2.0"/>
  <line x1="{x_lo:.1}" y1="{:.1}" x2="{x_lo:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.5"/>
  <line x1="{x_hi:.1}" y1="{:.1}" x2="{x_hi:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.5"/>
"#,
                cy - 4.0, cy + 4.0, cy - 4.0, cy + 4.0
            ));
            draw_marker_svg(out, &mk, x_e, cy, 4.4, col, theme.bg);
            let tlbl = j_str(r, "text_label");
            if !tlbl.is_empty() {
                let tcol = r
                    .get("text_color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(col);
                out.push_str(&format!(
                    r#"  <text x="{x_e:.1}" y="{:.1}" text-anchor="middle" font-size="7.6" font-weight="700" fill="{tcol}">{}</text>
"#,
                    cy - 7.5, format_math_svg(&tlbl)
                ));
            }
        }
    }

    if !hide_y {
        for (ri, lbl) in cats.iter().enumerate() {
            let cy = mt + (ri as f64 + 0.5) * row_h;
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.4" fill="{}">{}</text>
"#,
                ml - 7.0,
                cy + 3.0,
                theme.text,
                format_math_svg(lbl)
            ));
        }
    }
    out.push_str(&format!(
        r#"  <line x1="{ml:.1}" y1="{mt:.1}" x2="{ml:.1}" y2="{:.1}" stroke="{}" stroke-width="1.3"/>
  <line x1="{ml:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.3"/>
"#,
        mt + ph, theme.spine, mt + ph, ml + pw, mt + ph, theme.spine
    ));
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    if !x_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.0" font-weight="600" fill="{}">{}</text>
"#,
            ml + pw * 0.5, mt + ph + 34.0, theme.text, format_math_svg(x_label)
        ));
    }
    if !legend_items.is_empty() {
        let leg_refs: Vec<(String, &str, &str, &str)> = legend_items
            .iter()
            .map(|(n, c, l, m)| (n.clone(), c.as_str(), l.as_str(), m.as_str()))
            .collect();
        draw_universal_legend(out, &leg_refs, &lpos, w, h, ml, mt, pw, ph, theme);
    }
    Ok(())
}

// ============================================================================
// 1d. Extended Continuous Heatmap (RdYlBu_r / GnBu / Viridis + Colorbar)
// ============================================================================
fn colormap_hex(cmap: &str, t: f64) -> String {
    let t = t.clamp(0.0, 1.0);
    let lerp_stops = |stops: &[(f64, u8, u8, u8)]| -> String {
        for w in stops.windows(2) {
            if t >= w[0].0 && t <= w[1].0 {
                let u = (t - w[0].0) / (w[1].0 - w[0].0).max(1e-9);
                let r = (w[0].1 as f64 + u * (w[1].1 as f64 - w[0].1 as f64)).round() as u8;
                let g = (w[0].2 as f64 + u * (w[1].2 as f64 - w[0].2 as f64)).round() as u8;
                let b = (w[0].3 as f64 + u * (w[1].3 as f64 - w[0].3 as f64)).round() as u8;
                return format!("#{r:02X}{g:02X}{b:02X}");
            }
        }
        let last = stops[stops.len() - 1];
        format!("#{:02X}{:02X}{:02X}", last.1, last.2, last.3)
    };
    match cmap.trim().to_ascii_lowercase().as_str() {
        "rdylbu_r" => lerp_stops(&[
            (0.0, 49, 54, 149),
            (0.25, 116, 173, 209),
            (0.5, 255, 255, 191),
            (0.75, 244, 109, 67),
            (1.0, 165, 0, 38),
        ]),
        "gnbu" | "ylgnbu" => lerp_stops(&[
            (0.0, 247, 252, 240),
            (0.35, 168, 221, 181),
            (0.70, 43, 140, 190),
            (1.0, 8, 64, 129),
        ]),
        _ => viridis_hex(t),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_extended_heatmap(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    _pal: &[&str],
) -> Result<()> {
    let mat_arr = val
        .get("matrix")
        .or_else(|| val.get("values"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("heatmap requires 'matrix' 2D array".into()))?;
    let mut mat: Vec<Vec<f64>> = Vec::with_capacity(mat_arr.len());
    for row in mat_arr {
        if let Some(ra) = row.as_array() {
            mat.push(ra.iter().map(|v| v.as_f64().unwrap_or(0.0)).collect());
        }
    }
    let nrows = mat.len().max(1);
    let ncols = mat.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let row_labels = j_str_vec(val, "row_labels");
    let col_labels = j_str_vec(val, "col_labels");
    let max_rl = row_labels
        .iter()
        .map(|s| s.chars().count())
        .max()
        .unwrap_or(4);
    let ml = if row_labels.is_empty() {
        56.0
    } else {
        ((max_rl as f64) * 5.0 + 16.0).clamp(64.0, w * 0.48)
    };
    let show_cb = val
        .get("colorbar")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let mr = if show_cb { 62.0 } else { 18.0 };
    let mt = 40.0;
    let mb = 48.0;
    let pw = (w - ml - mr).max(60.0);
    let ph = (h - mt - mb).max(60.0);
    let vmin = val
        .get("vmin")
        .and_then(JsonValue::as_f64)
        .unwrap_or_else(|| mat.iter().flatten().copied().fold(f64::INFINITY, f64::min));
    let vmax = val
        .get("vmax")
        .and_then(JsonValue::as_f64)
        .unwrap_or_else(|| {
            mat.iter()
                .flatten()
                .copied()
                .fold(f64::NEG_INFINITY, f64::max)
        });
    let span = (vmax - vmin).abs().max(1e-9);
    let cmap = j_str(val, "colormap").if_empty_then(|| "viridis".into());
    let annotate = val
        .get("annotate")
        .and_then(JsonValue::as_bool)
        .unwrap_or(nrows * ncols <= 120);
    let cw = pw / ncols as f64;
    let ch = ph / nrows as f64;
    for (ri, row) in mat.iter().enumerate() {
        for (ci, &v) in row.iter().enumerate() {
            let t = ((v - vmin) / span).clamp(0.0, 1.0);
            let col = colormap_hex(&cmap, t);
            let rx = ml + ci as f64 * cw;
            let ry = mt + ri as f64 * ch;
            out.push_str(&format!(
                r#"  <rect x="{rx:.1}" y="{ry:.1}" width="{:.2}" height="{:.2}" fill="{col}"/>
"#,
                cw + 0.3,
                ch + 0.3
            ));
            if annotate {
                let txt_c = if t >= 0.52 { "#FFFFFF" } else { "#0F172A" };
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="7.6" font-weight="700" fill="{txt_c}">{v:.3}</text>
"#,
                    rx + cw * 0.5, ry + ch * 0.5 + 2.8
                ));
            }
        }
    }
    let has_row_groups = val
        .get("row_groups")
        .and_then(JsonValue::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);
    if let Some(seps) = val.get("row_separators").and_then(JsonValue::as_array) {
        for sv in seps {
            if let Some(s_idx) = sv.as_f64() {
                let sy = mt + (s_idx + 0.5) * ch;
                if sy > mt && sy < mt + ph {
                    out.push_str(&format!(
                        r##"  <line x1="{ml:.1}" y1="{sy:.1}" x2="{:.1}" y2="{sy:.1}" stroke="#FFFFFF" stroke-width="2.6"/>
"##,
                        ml + pw
                    ));
                }
            }
        }
    }
    if let Some(rls) = val.get("reference_lines").and_then(JsonValue::as_array) {
        for rl in rls {
            let axis = j_str(rl, "axis").to_ascii_lowercase();
            let Some(rv) = rl.get("value").and_then(JsonValue::as_f64) else {
                continue;
            };
            let rcol = rl
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#DC2626");
            let rlw = rl
                .get("linewidth")
                .and_then(JsonValue::as_f64)
                .unwrap_or(1.2);
            let rls_dash = match j_str(rl, "linestyle").to_ascii_lowercase().as_str() {
                "solid" => "",
                "dotted" => r#" stroke-dasharray="2,2""#,
                _ => r#" stroke-dasharray="4,3""#,
            };
            if axis == "x" {
                let lx = ml + (rv + 0.5) * cw;
                if lx >= ml && lx <= ml + pw {
                    out.push_str(&format!(
                        r#"  <line x1="{lx:.1}" y1="{mt:.1}" x2="{lx:.1}" y2="{:.1}" stroke="{rcol}" stroke-width="{rlw:.1}"{rls_dash}/>
"#,
                        mt + ph
                    ));
                }
            } else if axis == "y" {
                let ly = mt + (rv + 0.5) * ch;
                if ly >= mt && ly <= mt + ph {
                    out.push_str(&format!(
                        r#"  <line x1="{ml:.1}" y1="{ly:.1}" x2="{:.1}" y2="{ly:.1}" stroke="{rcol}" stroke-width="{rlw:.1}"{rls_dash}/>
"#,
                        ml + pw
                    ));
                }
            }
        }
    }
    if let Some(groups) = val.get("row_groups").and_then(JsonValue::as_array) {
        for g in groups {
            let start = g.get("start").and_then(JsonValue::as_f64).unwrap_or(0.0);
            let end = g.get("end").and_then(JsonValue::as_f64).unwrap_or(start);
            let gcol = g
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#0B3C5D");
            let gy1 = mt + start * ch + 1.0;
            let gy2 = mt + (end + 1.0) * ch - 1.0;
            if gy2 > gy1 {
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{gy1:.1}" width="3.8" height="{:.1}" rx="1.0" fill="{gcol}"/>
"#,
                    ml - 5.2,
                    gy2 - gy1
                ));
            }
        }
    }
    if !row_labels.is_empty() {
        let lbl_x = if has_row_groups { ml - 8.5 } else { ml - 6.0 };
        for (ri, rl) in row_labels.iter().enumerate().take(nrows) {
            let cy = mt + (ri as f64 + 0.5) * ch;
            out.push_str(&format!(
                r#"  <text x="{lbl_x:.1}" y="{:.1}" text-anchor="end" font-size="8.0" fill="{}">{}</text>
"#,
                cy + 2.8,
                theme.text,
                format_math_svg(rl)
            ));
        }
    } else if let Some(yt_arr) = val.get("y_ticks").and_then(JsonValue::as_array) {
        let ytl = j_str_vec(val, "y_ticklabels");
        for (ti, tv) in yt_arr.iter().enumerate() {
            if let Some(rv) = tv.as_f64() {
                let cy = mt + (rv + 0.5) * ch;
                let lbl = ytl.get(ti).cloned().unwrap_or_else(|| format!("{:.0}", rv));
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.0" fill="{}">{}</text>
"#,
                    ml - 6.0, cy + 2.8, theme.muted, format_math_svg(&lbl)
                ));
            }
        }
    } else if nrows >= 15 {
        let step = if nrows >= 60 { 20 } else { 10 };
        let mut r = 0usize;
        while r < nrows {
            let cy = mt + (r as f64 + 0.5) * ch;
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.0" fill="{}">{r}</text>
"#,
                ml - 6.0, cy + 2.8, theme.muted
            ));
            r += step;
        }
    }
    if !col_labels.is_empty() {
        for (ci, cl) in col_labels.iter().enumerate().take(ncols) {
            let cx = ml + (ci as f64 + 0.5) * cw;
            out.push_str(&format!(
                r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.2" font-weight="600" fill="{}">{}</text>
"#,
                mt + ph + 14.0, theme.text, format_math_svg(cl)
            ));
        }
    } else if let Some(xt_arr) = val.get("x_ticks").and_then(JsonValue::as_array) {
        let xtl = j_str_vec(val, "x_ticklabels");
        for (ti, tv) in xt_arr.iter().enumerate() {
            if let Some(cv) = tv.as_f64() {
                let cx = ml + (cv + 0.5) * cw;
                let lbl = xtl.get(ti).cloned().unwrap_or_else(|| format!("{:.0}", cv));
                out.push_str(&format!(
                    r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.0" fill="{}">{}</text>
"#,
                    mt + ph + 13.0, theme.muted, format_math_svg(&lbl)
                ));
            }
        }
    } else if ncols >= 15 {
        let step = if ncols >= 60 { 20 } else { 10 };
        let mut c = 0usize;
        while c < ncols {
            let cx = ml + (c as f64 + 0.5) * cw;
            out.push_str(&format!(
                r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.0" fill="{}">{c}</text>
"#,
                mt + ph + 13.0, theme.muted
            ));
            c += step;
        }
    }
    out.push_str(&format!(
        r#"  <rect x="{ml:.1}" y="{mt:.1}" width="{pw:.1}" height="{ph:.1}" fill="none" stroke="{}" stroke-width="1.0"/>
"#,
        theme.spine
    ));
    if show_cb {
        let cbx = ml + pw + 10.0;
        let steps = 24usize;
        let sh = ph / steps as f64;
        for s in 0..steps {
            let t = 1.0 - (s as f64 / (steps - 1).max(1) as f64);
            let col = colormap_hex(&cmap, t);
            out.push_str(&format!(
                r#"  <rect x="{cbx:.1}" y="{:.1}" width="11" height="{:.2}" fill="{col}"/>
"#,
                mt + s as f64 * sh,
                sh + 0.5
            ));
        }
        out.push_str(&format!(
            r#"  <rect x="{cbx:.1}" y="{mt:.1}" width="11" height="{ph:.1}" fill="none" stroke="{}" stroke-width="0.8"/>
"#,
            theme.spine
        ));
        for k in 0..=3 {
            let frac = k as f64 / 3.0;
            let v = vmin + (vmax - vmin) * (1.0 - frac);
            let y = mt + frac * ph;
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" font-size="7.6" fill="{}">{v:.1}</text>
"#,
                cbx + 15.0,
                y + 3.0,
                theme.muted
            ));
        }
        let cbl = j_str(val, "colorbar_label");
        if !cbl.is_empty() {
            let tx = w - 8.0;
            let ty = mt + ph * 0.5;
            out.push_str(&format!(
                r#"  <text x="{tx:.1}" y="{ty:.1}" text-anchor="middle" font-size="8.4" font-weight="600" fill="{}" transform="rotate(90 {tx:.1} {ty:.1})">{}</text>
"#,
                theme.text, format_math_svg(&cbl)
            ));
        }
    }
    if !x_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="{}">{}</text>
"#,
            ml + pw * 0.5, mt + ph + 34.0, theme.text, format_math_svg(x_label)
        ));
    }
    if !y_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="14" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="{}" transform="rotate(-90 14 {:.1})">{}</text>
"#,
            mt + ph * 0.5, theme.text, mt + ph * 0.5, format_math_svg(y_label)
        ));
    }
    Ok(())
}

// ============================================================================
// 1e. KPI Summary Card Strip
// ============================================================================
fn render_kpi_cards(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) {
    let pad = 12.0;
    let cw_tot = (w - 2.0 * pad).max(80.0);
    let hdr = j_str(val, "header_text").if_empty_then(|| j_str(val, "title"));
    let hbg = j_str(val, "header_bg").if_empty_then(|| "#0B3C5D".into());
    let mut top_y = pad;
    if !hdr.is_empty() {
        out.push_str(&format!(
            r##"  <rect x="{pad:.1}" y="{top_y:.1}" width="{cw_tot:.1}" height="24" rx="4" fill="{hbg}"/>
  <text x="{:.1}" y="{:.1}" font-size="9.6" font-weight="700" fill="#FFFFFF">{}</text>
"##,
            pad + 10.0, top_y + 15.5, format_math_svg(&hdr)
        ));
        top_y += 30.0;
    }
    let foot = j_str(val, "footer_text");
    let bot_pad = if foot.is_empty() { 10.0 } else { 24.0 };
    let card_h = (h - top_y - bot_pad).max(36.0);
    if let Some(cards) = val.get("cards").and_then(JsonValue::as_array) {
        let n = cards.len().max(1);
        let gap = 8.0;
        let cw = (cw_tot - gap * (n.saturating_sub(1)) as f64) / n as f64;
        for (ci, c) in cards.iter().enumerate() {
            let cx = pad + ci as f64 * (cw + gap);
            let acc = c
                .get("accent")
                .and_then(JsonValue::as_str)
                .unwrap_or(pal[ci % pal.len()]);
            let vcol = c
                .get("value_color")
                .and_then(JsonValue::as_str)
                .unwrap_or(acc);
            out.push_str(&format!(
                r#"  <rect x="{cx:.1}" y="{top_y:.1}" width="{cw:.1}" height="{card_h:.1}" rx="4" fill="{}" stroke="{acc}" stroke-width="1.3"/>
  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="12.0" font-weight="700" fill="{vcol}">{}</text>
  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="8.2" font-weight="700" fill="{}">{}</text>
"#,
                theme.surface,
                cx + cw * 0.5, top_y + card_h * 0.38, format_math_svg(&j_str(c, "value")),
                cx + cw * 0.5, top_y + card_h * 0.66, theme.text, format_math_svg(&j_str(c, "label"))
            ));
            let sub = j_str(c, "sublabel");
            if !sub.is_empty() {
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="7.2" fill="{}">{}</text>
"#,
                    cx + cw * 0.5, top_y + card_h * 0.86, theme.muted, format_math_svg(&sub)
                ));
            }
        }
    }
    if !foot.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="7.8" fill="{}">{}</text>
"#,
            w * 0.5,
            h - 7.0,
            theme.muted,
            format_math_svg(&foot)
        ));
    }
}

// ============================================================================
// 1f. Declarative Publication Schematic / Architecture / Genomic Track Canvas
// ============================================================================
fn render_schematic(out: &mut String, val: &JsonValue, w: f64, h: f64) -> Result<()> {
    let vw = j_f64(val, "view_width", j_f64(val, "width", w).unwrap_or(w))
        .unwrap_or(w)
        .max(1.0);
    let vh = j_f64(val, "view_height", j_f64(val, "height", h).unwrap_or(h))
        .unwrap_or(h)
        .max(1.0);
    let sx = w / vw;
    let sy = h / vh;
    let sc = sx.min(sy);
    let ox = (w - vw * sc) * 0.5;
    let oy = (h - vh * sc) * 0.5;
    out.push_str(&format!(
        r#"  <g transform="translate({ox:.2},{oy:.2}) scale({sc:.4})">
"#
    ));

    // 1. Zones / containers
    if let Some(zones) = val.get("zones").and_then(JsonValue::as_array) {
        for z in zones {
            let zx = j_f64(z, "x", 0.0).unwrap_or(0.0);
            let zy = j_f64(z, "y", 0.0).unwrap_or(0.0);
            let zw = j_f64(z, "w", 100.0).unwrap_or(100.0);
            let zh = j_f64(z, "h", 60.0).unwrap_or(60.0);
            let rx = j_f64(z, "rx", 6.0).unwrap_or(6.0);
            let fill = z
                .get("fill")
                .and_then(JsonValue::as_str)
                .unwrap_or("#F4F8FB");
            let border = z
                .get("border")
                .and_then(JsonValue::as_str)
                .unwrap_or("#94A3B8");
            let bw = j_f64(z, "border_width", 1.1).unwrap_or(1.1);
            let dash = if z
                .get("dashed")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" stroke-dasharray="5,3""#
            } else {
                ""
            };
            out.push_str(&format!(
                r#"  <rect x="{zx:.1}" y="{zy:.1}" width="{zw:.1}" height="{zh:.1}" rx="{rx:.1}" fill="{fill}" stroke="{border}" stroke-width="{bw:.1}"{dash}/>
"#
            ));
            let ztitle = j_str(z, "title");
            if !ztitle.is_empty() {
                let ts = j_f64(z, "title_size", 10.5).unwrap_or(10.5);
                if z.get("header_bar")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false)
                {
                    let hbh = j_f64(z, "header_h", 24.0).unwrap_or(24.0);
                    let hbf = z
                        .get("header_fill")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("#0B3C5D");
                    let tcol = z
                        .get("title_color")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("#FFFFFF");
                    out.push_str(&format!(
                        r#"  <rect x="{zx:.1}" y="{zy:.1}" width="{zw:.1}" height="{hbh:.1}" rx="4" fill="{hbf}"/>
  <text x="{:.1}" y="{:.1}" font-size="{ts:.1}" font-weight="700" fill="{tcol}">{}</text>
"#,
                        zx + 10.0, zy + hbh * 0.5 + ts * 0.35, format_math_svg(&ztitle)
                    ));
                } else {
                    let tcol = z
                        .get("title_color")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("#0B3C5D");
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" font-size="{ts:.1}" font-weight="700" fill="{tcol}">{}</text>
"#,
                        zx + 10.0, zy + 17.0, format_math_svg(&ztitle)
                    ));
                }
            }
        }
    }

    // 2. Dividers
    if let Some(divs) = val.get("dividers").and_then(JsonValue::as_array) {
        for d in divs {
            let x1 = j_f64(d, "x1", 0.0).unwrap_or(0.0);
            let y1 = j_f64(d, "y1", 0.0).unwrap_or(0.0);
            let x2 = j_f64(d, "x2", vw).unwrap_or(vw);
            let y2 = j_f64(d, "y2", y1).unwrap_or(y1);
            let col = d
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#94A3B8");
            let lw = j_f64(d, "width", 1.5).unwrap_or(1.5);
            let dash = if d.get("dashed").and_then(JsonValue::as_bool).unwrap_or(true) {
                r#" stroke-dasharray="6,4""#
            } else {
                ""
            };
            out.push_str(&format!(
                r#"  <line x1="{x1:.1}" y1="{y1:.1}" x2="{x2:.1}" y2="{y2:.1}" stroke="{col}" stroke-width="{lw:.1}"{dash}/>
"#
            ));
            let dlbl = j_str(d, "label");
            if !dlbl.is_empty() {
                let mx = j_f64(d, "label_x", (x1 + x2) * 0.5).unwrap_or((x1 + x2) * 0.5);
                let my = j_f64(d, "label_y", (y1 + y2) * 0.5).unwrap_or((y1 + y2) * 0.5);
                let fs = j_f64(d, "fontsize", 9.0).unwrap_or(9.0);
                let lbg = d
                    .get("label_bg")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#FFFFFF");
                let lcol = d
                    .get("label_color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(col);
                let bw = dlbl.chars().count() as f64 * fs * 0.56 + 14.0;
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{:.1}" width="{bw:.1}" height="{:.1}" rx="3" fill="{lbg}"/>
  <text x="{mx:.1}" y="{:.1}" text-anchor="middle" font-size="{fs:.1}" font-weight="700" fill="{lcol}">{}</text>
"#,
                    mx - bw * 0.5, my - fs * 0.75, fs * 1.5, my + fs * 0.35, format_math_svg(&dlbl)
                ));
            }
        }
    }

    // 3. Reference tracks
    if let Some(tracks) = val.get("tracks").and_then(JsonValue::as_array) {
        for tr in tracks {
            let x1 = j_f64(tr, "x1", 0.0).unwrap_or(0.0);
            let y1 = j_f64(tr, "y1", 0.0).unwrap_or(0.0);
            let x2 = j_f64(tr, "x2", 100.0).unwrap_or(100.0);
            let y2 = j_f64(tr, "y2", y1).unwrap_or(y1);
            let col = tr
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#475569");
            let lw = j_f64(tr, "width", 2.4).unwrap_or(2.4);
            let dash = if tr
                .get("dashed")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" stroke-dasharray="5,3""#
            } else {
                ""
            };
            out.push_str(&format!(
                r#"  <line x1="{x1:.1}" y1="{y1:.1}" x2="{x2:.1}" y2="{y2:.1}" stroke="{col}" stroke-width="{lw:.1}"{dash}/>
"#
            ));
            if let Some(ticks) = tr.get("ticks").and_then(JsonValue::as_array) {
                for tv in ticks {
                    if let Some(tx) = tv.as_f64() {
                        out.push_str(&format!(
                            r#"  <line x1="{tx:.1}" y1="{:.1}" x2="{tx:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.4"/>
"#,
                            y1 - 5.0, y1 + 5.0
                        ));
                    }
                }
            }
        }
    }

    // 4. Genomic intervals / simple bars
    if let Some(bars) = val.get("bars").and_then(JsonValue::as_array) {
        for b in bars {
            let bx = j_f64(b, "x", 0.0).unwrap_or(0.0);
            let by = j_f64(b, "y", 0.0).unwrap_or(0.0);
            let bw = j_f64(b, "w", 60.0).unwrap_or(60.0);
            let bh = j_f64(b, "h", 20.0).unwrap_or(20.0);
            let rx = j_f64(b, "rx", 2.5).unwrap_or(2.5);
            let fill = b
                .get("fill")
                .and_then(JsonValue::as_str)
                .unwrap_or("#EBF3FA");
            let border = b
                .get("border")
                .and_then(JsonValue::as_str)
                .unwrap_or("#0B3C5D");
            let bdw = j_f64(b, "border_width", 1.3).unwrap_or(1.3);
            let dash = if b
                .get("dashed")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" stroke-dasharray="5,3""#
            } else {
                ""
            };
            out.push_str(&format!(
                r#"  <rect x="{bx:.1}" y="{by:.1}" width="{bw:.1}" height="{bh:.1}" rx="{rx:.1}" fill="{fill}" stroke="{border}" stroke-width="{bdw:.1}"{dash}/>
"#
            ));
            let blbl = j_str(b, "label");
            if !blbl.is_empty() {
                let fs = j_f64(b, "fontsize", 9.0).unwrap_or(9.0);
                let fw = if b.get("bold").and_then(JsonValue::as_bool).unwrap_or(false) {
                    "700"
                } else {
                    "400"
                };
                let tcol = b
                    .get("text_color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#0F172A");
                let lns: Vec<&str> = blbl.split('\n').collect();
                let y0_t = by + bh * 0.5 - (lns.len() as f64 - 1.0) * fs * 0.6 + fs * 0.34;
                for (li, ln) in lns.iter().enumerate() {
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="{fs:.1}" font-weight="{fw}" fill="{tcol}">{}</text>
"#,
                        bx + bw * 0.5, y0_t + li as f64 * fs * 1.25, format_math_svg(ln)
                    ));
                }
            }
        }
    }

    // 5. Structured node boxes
    if let Some(boxes) = val.get("boxes").and_then(JsonValue::as_array) {
        for bx_v in boxes {
            let bx = j_f64(bx_v, "x", 0.0).unwrap_or(0.0);
            let by = j_f64(bx_v, "y", 0.0).unwrap_or(0.0);
            let bw = j_f64(bx_v, "w", 120.0).unwrap_or(120.0);
            let bh = j_f64(bx_v, "h", 50.0).unwrap_or(50.0);
            let rx = j_f64(bx_v, "rx", 4.5).unwrap_or(4.5);
            let fill = bx_v
                .get("fill")
                .and_then(JsonValue::as_str)
                .unwrap_or("#FFFFFF");
            let border = bx_v
                .get("border")
                .and_then(JsonValue::as_str)
                .unwrap_or("#0B3C5D");
            let bdw = j_f64(bx_v, "border_width", 1.3).unwrap_or(1.3);
            let dash = if bx_v
                .get("dashed")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" stroke-dasharray="5,3""#
            } else {
                ""
            };
            out.push_str(&format!(
                r#"  <rect x="{bx:.1}" y="{by:.1}" width="{bw:.1}" height="{bh:.1}" rx="{rx:.1}" fill="{fill}" stroke="{border}" stroke-width="{bdw:.1}"{dash}/>
"#
            ));
            let mut content_top = by;
            if let Some(tb) = bx_v.get("top_bar").and_then(JsonValue::as_str) {
                let tbh = j_f64(bx_v, "top_bar_h", 4.5).unwrap_or(4.5);
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{:.1}" width="{:.1}" height="{tbh:.1}" rx="1.5" fill="{tb}"/>
"#,
                    bx + 0.6, by + 0.6, (bw - 1.2).max(1.0)
                ));
                content_top = by + tbh;
            }
            let hdr = j_str(bx_v, "header");
            if !hdr.is_empty() {
                let hh = j_f64(bx_v, "header_h", 22.0).unwrap_or(22.0);
                let hfill = bx_v
                    .get("header_fill")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#0B3C5D");
                let hcol = bx_v
                    .get("header_color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#FFFFFF");
                let ts = j_f64(bx_v, "title_size", 9.6).unwrap_or(9.6);
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{:.1}" width="{:.1}" height="{hh:.1}" rx="3" fill="{hfill}"/>
  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="{ts:.1}" font-weight="700" fill="{hcol}">{}</text>
"#,
                    bx + 0.5, by + 0.5, (bw - 1.0).max(1.0),
                    bx + bw * 0.5, by + hh * 0.5 + ts * 0.35, format_math_svg(&hdr)
                ));
                content_top = by + hh;
            }
            let badge = j_str(bx_v, "badge");
            if !badge.is_empty() {
                let bgw = (badge.chars().count() as f64 * 6.0 + 12.0).max(52.0);
                let bgf = bx_v
                    .get("badge_fill")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#0B3C5D");
                out.push_str(&format!(
                    r##"  <rect x="{:.1}" y="{:.1}" width="{bgw:.1}" height="16" rx="3" fill="{bgf}"/>
  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="8.0" font-weight="700" fill="#FFFFFF">{}</text>
"##,
                    bx + bw - bgw - 8.0, by + 7.0,
                    bx + bw - bgw * 0.5 - 8.0, by + 18.0, format_math_svg(&badge)
                ));
            }
            let title_b = j_str(bx_v, "title");
            let lines_b = j_str_vec(bx_v, "lines");
            let align = j_str(bx_v, "align").if_empty_then(|| "center".into());
            let (tx, anchor) = match align.as_str() {
                "left" => (bx + 10.0, "start"),
                "right" => (bx + bw - 10.0, "end"),
                _ => (bx + bw * 0.5, "middle"),
            };
            let tcol = bx_v
                .get("title_color")
                .or_else(|| bx_v.get("text_color"))
                .and_then(JsonValue::as_str)
                .unwrap_or("#0B3C5D");
            let bcol = bx_v
                .get("body_color")
                .or_else(|| bx_v.get("text_color"))
                .and_then(JsonValue::as_str)
                .unwrap_or("#1E293B");
            let ts = j_f64(bx_v, "title_size", 9.8).unwrap_or(9.8);
            let bs = j_f64(bx_v, "body_size", 8.4).unwrap_or(8.4);
            let avail_h = (by + bh) - content_top;
            if !title_b.is_empty() && !lines_b.is_empty() {
                out.push_str(&format!(
                    r#"  <text x="{tx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="{ts:.1}" font-weight="700" fill="{tcol}">{}</text>
"#,
                    content_top + avail_h * 0.28 + ts * 0.34, format_math_svg(&title_b)
                ));
                let lh = bs * 1.32;
                let y0_b = content_top + avail_h * 0.68 - (lines_b.len() as f64 - 1.0) * lh * 0.5
                    + bs * 0.34;
                for (li, ln) in lines_b.iter().enumerate() {
                    out.push_str(&format!(
                        r#"  <text x="{tx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="{bs:.1}" fill="{bcol}">{}</text>
"#,
                        y0_b + li as f64 * lh, format_math_svg(ln)
                    ));
                }
            } else if !title_b.is_empty() {
                let tlns: Vec<&str> = title_b.split('\n').collect();
                let lh = ts * 1.28;
                let y0_t =
                    content_top + avail_h * 0.5 - (tlns.len() as f64 - 1.0) * lh * 0.5 + ts * 0.34;
                for (li, ln) in tlns.iter().enumerate() {
                    out.push_str(&format!(
                        r#"  <text x="{tx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="{ts:.1}" font-weight="700" fill="{tcol}">{}</text>
"#,
                        y0_t + li as f64 * lh, format_math_svg(ln)
                    ));
                }
            } else if !lines_b.is_empty() {
                let lh = bs * 1.32;
                let y0_b = content_top + avail_h * 0.5 - (lines_b.len() as f64 - 1.0) * lh * 0.5
                    + bs * 0.34;
                for (li, ln) in lines_b.iter().enumerate() {
                    out.push_str(&format!(
                        r#"  <text x="{tx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="{bs:.1}" fill="{bcol}">{}</text>
"#,
                        y0_b + li as f64 * lh, format_math_svg(ln)
                    ));
                }
            }
        }
    }

    // 6. Orthogonal / polyline arrows
    if let Some(arrows) = val.get("arrows").and_then(JsonValue::as_array) {
        for ar in arrows {
            let Some(pts_arr) = ar.get("points").and_then(JsonValue::as_array) else {
                continue;
            };
            let pts: Vec<(f64, f64)> = pts_arr
                .iter()
                .filter_map(|p| {
                    let a = p.as_array()?;
                    if a.len() == 2 {
                        Some((a[0].as_f64()?, a[1].as_f64()?))
                    } else {
                        None
                    }
                })
                .collect();
            if pts.len() < 2 {
                continue;
            }
            let col = ar
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#0B3C5D");
            let lw = j_f64(ar, "width", 1.7).unwrap_or(1.7);
            let dash = if ar
                .get("dashed")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" stroke-dasharray="5,3""#
            } else {
                ""
            };
            let pts_s: Vec<String> = pts.iter().map(|(x, y)| format!("{x:.1},{y:.1}")).collect();
            out.push_str(&format!(
                r#"  <polyline fill="none" stroke="{col}" stroke-width="{lw:.1}"{dash} points="{}"/>
"#,
                pts_s.join(" ")
            ));
            if ar.get("head").and_then(JsonValue::as_bool).unwrap_or(true) {
                let (x1, y1) = pts[pts.len() - 2];
                let (x2, y2) = pts[pts.len() - 1];
                let ang = (y2 - y1).atan2(x2 - x1);
                let hl = 7.5;
                let hw = 4.0;
                let bx = x2 - hl * ang.cos();
                let by = y2 - hl * ang.sin();
                let p1x = bx - hw * ang.sin();
                let p1y = by + hw * ang.cos();
                let p2x = bx + hw * ang.sin();
                let p2y = by - hw * ang.cos();
                out.push_str(&format!(
                    r#"  <polygon points="{x2:.1},{y2:.1} {p1x:.1},{p1y:.1} {p2x:.1},{p2y:.1}" fill="{col}"/>
"#
                ));
            }
            let albl = j_str(ar, "label");
            if !albl.is_empty() {
                let lx =
                    j_f64(ar, "label_x", (pts[0].0 + pts[pts.len() - 1].0) * 0.5).unwrap_or(0.0);
                let ly =
                    j_f64(ar, "label_y", (pts[0].1 + pts[pts.len() - 1].1) * 0.5).unwrap_or(0.0);
                let fs = j_f64(ar, "fontsize", 8.6).unwrap_or(8.6);
                let lbg = ar
                    .get("label_bg")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("#FFFFFF");
                let lbd = ar
                    .get("label_border")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(col);
                let lcol = ar
                    .get("label_color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(col);
                let lns: Vec<&str> = albl.split('\n').collect();
                let mch = lns.iter().map(|s| s.chars().count()).max().unwrap_or(4);
                let bw = (mch as f64 * fs * 0.56 + 12.0).max(28.0);
                let bh = lns.len() as f64 * fs * 1.3 + 8.0;
                out.push_str(&format!(
                    r#"  <rect x="{:.1}" y="{:.1}" width="{bw:.1}" height="{bh:.1}" rx="3" fill="{lbg}" stroke="{lbd}" stroke-width="1.0"/>
"#,
                    lx - bw * 0.5, ly - bh * 0.5
                ));
                let y0_l = ly - (lns.len() as f64 - 1.0) * fs * 0.65 + fs * 0.34;
                for (li, ln) in lns.iter().enumerate() {
                    out.push_str(&format!(
                        r#"  <text x="{lx:.1}" y="{:.1}" text-anchor="middle" font-size="{fs:.1}" font-weight="700" fill="{lcol}">{}</text>
"#,
                        y0_l + li as f64 * fs * 1.3, format_math_svg(ln)
                    ));
                }
            }
        }
    }

    // 7. Mini embedded comparison table
    if let Some(mt) = val.get("mini_table").and_then(JsonValue::as_object) {
        let tx = mt.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let ty = mt.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let tw = mt.get("w").and_then(JsonValue::as_f64).unwrap_or(300.0);
        let th = mt.get("h").and_then(JsonValue::as_f64).unwrap_or(110.0);
        let bd = mt
            .get("border")
            .and_then(JsonValue::as_str)
            .unwrap_or("#94A3B8");
        let hfill = mt
            .get("header_fill")
            .and_then(JsonValue::as_str)
            .unwrap_or("#EBF3FA");
        out.push_str(&format!(
            r##"  <rect x="{tx:.1}" y="{ty:.1}" width="{tw:.1}" height="{th:.1}" rx="3" fill="#FFFFFF" stroke="{bd}" stroke-width="0.9"/>
"##
        ));
        let headers: Vec<String> = mt
            .get("headers")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonValue::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        let rows: Vec<Vec<String>> = mt
            .get("rows")
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(JsonValue::as_array)
                    .map(|r| {
                        r.iter()
                            .filter_map(JsonValue::as_str)
                            .map(String::from)
                            .collect()
                    })
                    .collect()
            })
            .unwrap_or_default();
        let n_cols = headers.len().max(1);
        let cw_fracs: Vec<f64> = mt
            .get("col_widths")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_f64).collect())
            .filter(|v: &Vec<f64>| v.len() == n_cols)
            .unwrap_or_else(|| vec![1.0; n_cols]);
        let cw_sum: f64 = cw_fracs.iter().sum::<f64>().max(1e-6);
        let mut col_xs = vec![tx];
        for f in &cw_fracs {
            let last = *col_xs.last().unwrap_or(&tx);
            col_xs.push(last + tw * (*f / cw_sum));
        }
        let mut cur_y = ty;
        if let Some(t_str) = mt.get("title").and_then(JsonValue::as_str) {
            out.push_str(&format!(
                r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9.0" font-weight="700" fill="#0B3C5D">{}</text>
"##,
                tx + tw * 0.5, ty + 13.0, format_math_svg(t_str)
            ));
            cur_y += 20.0;
        }
        let rh =
            ((ty + th) - cur_y) / (rows.len() + usize::from(!headers.is_empty())).max(1) as f64;
        if !headers.is_empty() {
            out.push_str(&format!(
                r#"  <rect x="{:.1}" y="{cur_y:.1}" width="{:.1}" height="{rh:.1}" fill="{hfill}"/>
"#,
                tx + 0.5,
                (tw - 1.0).max(1.0)
            ));
            for (ci, htxt) in headers.iter().enumerate() {
                out.push_str(&format!(
                    r##"  <text x="{:.1}" y="{:.1}" font-size="8.0" font-weight="700" fill="#0B3C5D">{}</text>
"##,
                    col_xs[ci] + 4.0, cur_y + rh * 0.65, format_math_svg(htxt)
                ));
            }
            cur_y += rh;
        }
        for (ri, row) in rows.iter().enumerate() {
            let ry = cur_y + ri as f64 * rh;
            if ri > 0 {
                out.push_str(&format!(
                    r##"  <line x1="{:.1}" y1="{ry:.1}" x2="{:.1}" y2="{ry:.1}" stroke="#E2E8F0" stroke-width="0.6"/>
"##,
                    tx + 2.0, tx + tw - 2.0
                ));
            }
            let is_last = ri + 1 == rows.len();
            for (ci, cell) in row.iter().take(n_cols).enumerate() {
                let fw = if ci == 0 || is_last { "700" } else { "400" };
                let col = if is_last { "#157A75" } else { "#1E293B" };
                out.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" font-size="7.8" font-weight="{fw}" fill="{col}">{}</text>
"#,
                    col_xs[ci] + 4.0, ry + rh * 0.66, format_math_svg(cell)
                ));
            }
        }
    }

    // 8. Standalone text labels
    if let Some(texts) = val.get("texts").and_then(JsonValue::as_array) {
        for tx_v in texts {
            let x = j_f64(tx_v, "x", 0.0).unwrap_or(0.0);
            let y = j_f64(tx_v, "y", 0.0).unwrap_or(0.0);
            let txt = j_str(tx_v, "text");
            let sz = j_f64(tx_v, "size", 9.6).unwrap_or(9.6);
            let fw = if tx_v
                .get("bold")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                "700"
            } else {
                "400"
            };
            let fst = if tx_v
                .get("italic")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false)
            {
                r#" font-style="italic""#
            } else {
                ""
            };
            let col = tx_v
                .get("color")
                .and_then(JsonValue::as_str)
                .unwrap_or("#0F172A");
            let anchor = match j_str(tx_v, "align").as_str() {
                "left" => "start",
                "right" => "end",
                _ => "middle",
            };
            out.push_str(&format!(
                r#"  <text x="{x:.1}" y="{y:.1}" text-anchor="{anchor}" font-size="{sz:.1}" font-weight="{fw}"{fst} fill="{col}">{}</text>
"#,
                format_math_svg(&txt)
            ));
        }
    }

    out.push_str("  </g>\n");
    Ok(())
}

// ============================================================================
// 2. Area & Stacked Area
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_area(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    stacked: bool,
    log_x: bool,
    log_y: bool,
    broken_y: Option<(f64, f64)>,
    xlim: Option<(f64, f64)>,
    ylim: Option<(f64, f64)>,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let arr = val
        .get("series")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("area chart requires 'series' array".into()))?;
    let mut series: Vec<(String, Vec<f64>, Vec<f64>)> = Vec::new();
    for (i, s) in arr.iter().enumerate() {
        let y = j_f64_vec(s, "y").or_else(|_| j_f64_vec(s, "values"))?;
        let x = j_f64_vec(s, "x")
            .ok()
            .filter(|v| v.len() == y.len())
            .unwrap_or_else(|| (0..y.len()).map(|k| k as f64).collect());
        series.push((
            j_str(s, "name").if_empty_then(|| format!("S{}", i + 1)),
            x,
            y,
        ));
    }
    if series.is_empty() || series[0].2.is_empty() {
        return Err(HeyHoError::InvalidFormat("area chart has no data".into()));
    }
    let n = series[0].2.len();
    let mut cum_prev = vec![0.0; n];
    let mut max_y = 0.0_f64;
    if stacked {
        for s in &series {
            for i in 0..n.min(s.2.len()) {
                cum_prev[i] += s.2[i].max(0.0);
                max_y = max_y.max(cum_prev[i]);
            }
        }
        cum_prev.fill(0.0);
    } else {
        for s in &series {
            for &y in &s.2 {
                max_y = max_y.max(y);
            }
        }
    }
    let (xmin, xmax, xstep) = xlim
        .map(|(a, b)| (a, b, ((b - a) / 4.0).max(1e-6)))
        .unwrap_or_else(|| {
            nice_range(
                series[0].1.iter().copied().fold(f64::INFINITY, f64::min),
                series[0]
                    .1
                    .iter()
                    .copied()
                    .fold(f64::NEG_INFINITY, f64::max),
                5,
            )
        });
    let (ymin, ymax, ystep) = ylim
        .map(|(a, b)| (a, b, ((b - a) / 4.0).max(1e-6)))
        .unwrap_or_else(|| nice_range(0.0, max_y * 1.08, 5));
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, log_y, broken_y, theme, false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, log_x, theme);
    for (si, (_nm, xs, ys)) in series.iter().enumerate() {
        let col = pal[si % pal.len()];
        let mut top_pts = Vec::with_capacity(n);
        let mut bot_pts = Vec::with_capacity(n);
        for i in 0..n.min(ys.len()).min(xs.len()) {
            let base = if stacked { cum_prev[i] } else { 0.0 };
            let top = if stacked {
                base + ys[i].max(0.0)
            } else {
                ys[i]
            };
            let px = ml + map_val(xs[i], xmin, xmax, log_x) * pw;
            let py_top = map_y_px(top, ymin, ymax, mt, ph, log_y, broken_y);
            let py_bot = map_y_px(base, ymin, ymax, mt, ph, log_y, broken_y);
            top_pts.push(format!("{px:.1},{py_top:.1}"));
            bot_pts.push(format!("{px:.1},{py_bot:.1}"));
            if stacked {
                cum_prev[i] = top;
            }
        }
        bot_pts.reverse();
        let mut poly = top_pts.clone();
        poly.extend(bot_pts);
        out.push_str(&format!(
            r#"  <polygon points="{}" fill="{col}" fill-opacity="0.38" stroke="none"/>
  <polyline fill="none" stroke="{col}" stroke-width="2" points="{}"/>
"#,
            poly.join(" "),
            top_pts.join(" ")
        ));
    }
    draw_overlays(
        out, val, ml, mt, pw, ph, xmin, xmax, ymin, ymax, log_x, log_y, broken_y, theme, pal,
    );
    Ok(())
}

// ============================================================================
// 3. Histogram (+ optional Gaussian KDE curve)
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_histogram(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let vals = j_f64_vec(val, "values")?;
    if vals.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "histogram requires non-empty 'values'".into(),
        ));
    }
    let vmin = vals.iter().copied().fold(f64::INFINITY, f64::min);
    let vmax = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let bins = val
        .get("bins")
        .and_then(JsonValue::as_u64)
        .map(|b| (b as usize).clamp(2, 100))
        .unwrap_or_else(|| ((vals.len() as f64).sqrt().ceil() as usize).clamp(5, 30));
    let span = (vmax - vmin).max(1e-9);
    let bw = span / bins as f64;
    let mut counts = vec![0usize; bins];
    for &v in &vals {
        let bi = (((v - vmin) / span) * bins as f64).floor() as usize;
        counts[bi.min(bins - 1)] += 1;
    }
    let max_c = counts.iter().copied().max().unwrap_or(1) as f64;
    let (xmin, xmax, xstep) = nice_range(vmin, vmax, 5);
    let (ymin, ymax, ystep) = nice_range(0.0, max_c * 1.12, 5);
    draw_std_axes(
        out,
        ml,
        mt,
        pw,
        ph,
        x_label,
        if y_label.is_empty() { "Count" } else { y_label },
        ymin,
        ymax,
        ystep,
        false,
        None,
        theme,
        false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    for (bi, &c) in counts.iter().enumerate() {
        let bx0 = ml + map_val(vmin + bi as f64 * bw, xmin, xmax, false) * pw;
        let bx1 = ml + map_val(vmin + (bi + 1) as f64 * bw, xmin, xmax, false) * pw;
        let py = map_y_px(c as f64, ymin, ymax, mt, ph, false, None);
        out.push_str(&format!(
            r#"  <rect x="{:.1}" y="{py:.1}" width="{:.1}" height="{:.1}" fill="{}" fill-opacity="0.82" stroke="{}" stroke-width="0.8"/>"#,
            bx0 + 0.5, (bx1 - bx0 - 1.0).max(1.5), (mt + ph - py).max(0.5), pal[0], theme.bg
        ));
        out.push('\n');
    }
    if val.get("kde").and_then(JsonValue::as_bool).unwrap_or(true) && vals.len() >= 3 {
        let grid: Vec<f64> = (0..=64).map(|i| vmin + span * (i as f64 / 64.0)).collect();
        let kde = gaussian_kde(&vals, &grid);
        let scale = vals.len() as f64 * bw;
        let pts: Vec<String> = grid
            .iter()
            .zip(kde.iter())
            .map(|(&gx, &d)| {
                let px = ml + map_val(gx, xmin, xmax, false) * pw;
                let py = map_y_px(d * scale, ymin, ymax, mt, ph, false, None);
                format!("{px:.1},{py:.1}")
            })
            .collect();
        out.push_str(&format!(
            r#"  <polyline fill="none" stroke="{}" stroke-width="2.1" points="{}"/>"#,
            pal[1 % pal.len()],
            pts.join(" ")
        ));
        out.push('\n');
    }
    draw_overlays(
        out, val, ml, mt, pw, ph, xmin, xmax, ymin, ymax, false, false, None, theme, pal,
    );
    Ok(())
}

// ============================================================================
// 4. Violin, Box+Jitter, and Raincloud Distributions
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_distribution(
    out: &mut String,
    val: &JsonValue,
    kind: &str,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let groups_arr = val
        .get("groups")
        .or_else(|| val.get("series"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat(format!("{kind} requires 'groups' array")))?;
    let mut groups: Vec<(String, Vec<f64>)> = Vec::new();
    for (i, g) in groups_arr.iter().enumerate() {
        let lbl = j_str(g, "label")
            .if_empty_then(|| j_str(g, "name"))
            .if_empty_then(|| format!("G{}", i + 1));
        let vs = j_f64_vec(g, "values").or_else(|_| j_f64_vec(g, "y"))?;
        if !vs.is_empty() {
            groups.push((lbl, vs));
        }
    }
    if groups.is_empty() {
        return Err(HeyHoError::InvalidFormat(format!(
            "{kind} has no group values"
        )));
    }
    let raw_lo = groups
        .iter()
        .flat_map(|g| g.1.iter())
        .copied()
        .fold(f64::INFINITY, f64::min);
    let raw_hi = groups
        .iter()
        .flat_map(|g| g.1.iter())
        .copied()
        .fold(f64::NEG_INFINITY, f64::max);
    let (ymin, ymax, ystep) = nice_range(raw_lo, raw_hi, 5);
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, false, None, theme, false,
    );

    let gw = pw / groups.len() as f64;
    let half_w = (gw * 0.36).min(38.0);
    for (gi, (lbl, vals)) in groups.iter().enumerate() {
        let cx = ml + (gi as f64 + 0.5) * gw;
        let col = pal[gi % pal.len()];
        let (vmin, q1, med, q3, vmax) = quantiles_5(vals);
        let y_min = map_y_px(vmin, ymin, ymax, mt, ph, false, None);
        let y_q1 = map_y_px(q1, ymin, ymax, mt, ph, false, None);
        let y_med = map_y_px(med, ymin, ymax, mt, ph, false, None);
        let y_q3 = map_y_px(q3, ymin, ymax, mt, ph, false, None);
        let y_max = map_y_px(vmax, ymin, ymax, mt, ph, false, None);

        // KDE violin or half-violin (raincloud)
        if kind == "violin" || kind == "raincloud" {
            let gspan = (vmax - vmin).max(1e-6);
            let grid: Vec<f64> = (0..=32).map(|k| vmin + gspan * (k as f64 / 32.0)).collect();
            let kde = gaussian_kde(vals, &grid);
            let max_d = kde.iter().copied().fold(1e-9, f64::max);
            let mut poly = Vec::new();
            for (&gv, &d) in grid.iter().zip(kde.iter()) {
                let py = map_y_px(gv, ymin, ymax, mt, ph, false, None);
                let dx = (d / max_d) * half_w;
                poly.push(format!("{:.1},{py:.1}", cx - dx));
            }
            for (&gv, &d) in grid.iter().zip(kde.iter()).rev() {
                let py = map_y_px(gv, ymin, ymax, mt, ph, false, None);
                let dx = if kind == "raincloud" {
                    0.0
                } else {
                    (d / max_d) * half_w
                };
                poly.push(format!("{:.1},{py:.1}", cx + dx));
            }
            out.push_str(&format!(
                r#"  <polygon points="{}" fill="{col}" fill-opacity="0.35" stroke="{col}" stroke-width="1.3"/>"#,
                poly.join(" ")
            ));
            out.push('\n');
        }

        // Inner box-and-whisker
        let bx = if kind == "raincloud" { cx + 4.0 } else { cx };
        let bw = if kind == "box_jitter" {
            half_w * 0.9
        } else {
            8.0
        };
        out.push_str(&format!(
            r#"  <line x1="{bx:.1}" y1="{y_min:.1}" x2="{bx:.1}" y2="{y_max:.1}" stroke="{}" stroke-width="1.2"/>
  <rect x="{:.1}" y="{y_q3:.1}" width="{bw:.1}" height="{:.1}" fill="{col}" fill-opacity="0.7" stroke="{}" stroke-width="1.1"/>
  <line x1="{:.1}" y1="{y_med:.1}" x2="{:.1}" y2="{y_med:.1}" stroke="{}" stroke-width="2.2"/>
"#,
            theme.text, bx - bw * 0.5, (y_q1 - y_q3).abs().max(2.0), theme.text,
            bx - bw * 0.5, bx + bw * 0.5, theme.bg
        ));

        // Deterministic Halton jitter points for box_jitter / raincloud
        if kind == "box_jitter" || kind == "raincloud" {
            for (pi, &v) in vals.iter().take(200).enumerate() {
                let hash = (((pi.wrapping_mul(2654435761)) >> 16) & 0xFFFF) as f64 / 65535.0;
                let jx = if kind == "raincloud" {
                    cx + 12.0 + hash * (half_w * 0.75)
                } else {
                    cx + (hash - 0.5) * half_w * 0.9
                };
                let py = map_y_px(v, ymin, ymax, mt, ph, false, None);
                out.push_str(&format!(
                    r#"  <circle cx="{jx:.1}" cy="{py:.1}" r="2.6" fill="{col}" fill-opacity="0.72" stroke="{}" stroke-width="0.5"/>"#,
                    theme.bg
                ));
                out.push('\n');
            }
        }

        out.push_str(&format!(
            r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="{}">{}</text>"#,
            mt + ph + 15.0, theme.text, format_math_svg(lbl)
        ));
        out.push('\n');
    }
    draw_overlays(
        out,
        val,
        ml,
        mt,
        pw,
        ph,
        0.0,
        (groups.len().saturating_sub(1)).max(1) as f64,
        ymin,
        ymax,
        false,
        false,
        None,
        theme,
        pal,
    );
    Ok(())
}

// ============================================================================
// 5. Lollipop & 6. Dumbbell
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_lollipop(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let cats = j_str_vec(val, "categories");
    let vals = j_f64_vec(val, "values")?;
    if vals.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "lollipop requires non-empty 'values'".into(),
        ));
    }
    let (ymin, ymax, ystep) = nice_range(
        vals.iter().copied().fold(0.0_f64, f64::min),
        vals.iter().copied().fold(0.0_f64, f64::max) * 1.12,
        5,
    );
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, false, None, theme, false,
    );
    let y0_px = map_y_px(0.0_f64.clamp(ymin, ymax), ymin, ymax, mt, ph, false, None);
    let step_x = pw / vals.len() as f64;
    for (i, &v) in vals.iter().enumerate() {
        let cx = ml + (i as f64 + 0.5) * step_x;
        let py = map_y_px(v, ymin, ymax, mt, ph, false, None);
        let col = pal[i % pal.len()];
        out.push_str(&format!(
            r#"  <line x1="{cx:.1}" y1="{y0_px:.1}" x2="{cx:.1}" y2="{py:.1}" stroke="{col}" stroke-width="2.2"/>
  <circle cx="{cx:.1}" cy="{py:.1}" r="5.5" fill="{col}" stroke="{}" stroke-width="1.2"/>
  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" fill="{}">{}</text>
"#,
            theme.bg, mt + ph + 15.0, theme.text,
            format_math_svg(cats.get(i).map(String::as_str).unwrap_or(""))
        ));
    }
    draw_overlays(
        out,
        val,
        ml,
        mt,
        pw,
        ph,
        0.0,
        (vals.len().saturating_sub(1)).max(1) as f64,
        ymin,
        ymax,
        false,
        false,
        None,
        theme,
        pal,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_dumbbell(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let rows = val
        .get("rows")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("dumbbell requires 'rows' array [{label, start, end}]".into())
        })?;
    let mut items = Vec::new();
    for r in rows {
        items.push((
            j_str(r, "label"),
            j_f64(r, "start", 0.0)?,
            j_f64(r, "end", 0.0)?,
        ));
    }
    if items.is_empty() {
        return Err(HeyHoError::InvalidFormat("dumbbell has no rows".into()));
    }
    let ml = 110.0;
    let mt = 44.0;
    let mr = 32.0;
    let mb = 52.0;
    let pw = (w - ml - mr).max(80.0);
    let ph = (h - mt - mb).max(60.0);
    let lo = items
        .iter()
        .flat_map(|(_, a, b)| [*a, *b])
        .fold(f64::INFINITY, f64::min);
    let hi = items
        .iter()
        .flat_map(|(_, a, b)| [*a, *b])
        .fold(f64::NEG_INFINITY, f64::max);
    let (xmin, xmax, xstep) = nice_range(lo, hi, 5);
    let row_h = ph / items.len() as f64;
    for (i, (lbl, a, b)) in items.iter().enumerate() {
        let cy = mt + (i as f64 + 0.5) * row_h;
        let xa = ml + map_val(*a, xmin, xmax, false) * pw;
        let xb = ml + map_val(*b, xmin, xmax, false) * pw;
        out.push_str(&format!(
            r#"  <line x1="{xa:.1}" y1="{cy:.1}" x2="{xb:.1}" y2="{cy:.1}" stroke="{}" stroke-width="2.5"/>
  <circle cx="{xa:.1}" cy="{cy:.1}" r="5.0" fill="{}"/>
  <circle cx="{xb:.1}" cy="{cy:.1}" r="5.0" fill="{}"/>
  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9.5" fill="{}">{}</text>
"#,
            theme.muted, pal[0], pal[1 % pal.len()], ml - 8.0, cy + 3.5, theme.text, format_math_svg(lbl)
        ));
    }
    out.push_str(&format!(
        r#"  <line x1="{ml:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.4"/>"#,
        mt + ph,
        ml + pw,
        mt + ph,
        theme.spine
    ));
    out.push('\n');
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    if !x_label.is_empty() {
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11" font-weight="600" fill="{}">{}</text>"#,
            ml + pw / 2.0, mt + ph + 36.0, theme.text, format_math_svg(x_label)
        ));
        out.push('\n');
    }
    let _ = y_label;
    Ok(())
}

// ============================================================================
// 7. Pie & Donut
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_pie_donut(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    donut: bool,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let labels = j_str_vec(val, "labels").into_iter().collect::<Vec<_>>();
    let labels = if labels.is_empty() {
        j_str_vec(val, "categories")
    } else {
        labels
    };
    let vals = j_f64_vec(val, "values")?;
    let total: f64 = vals.iter().copied().filter(|v| *v > 0.0).sum();
    if total <= 0.0 {
        return Err(HeyHoError::InvalidFormat(
            "pie/donut requires positive values".into(),
        ));
    }
    let r_out = ((w * 0.58).min(h - mt - 24.0) * 0.44).max(32.0);
    let r_in = if donut { r_out * 0.52 } else { 0.0 };
    let cx = w * 0.36;
    let cy = mt + (h - mt) * 0.48;
    let mut ang = -PI / 2.0;
    for (i, &v) in vals.iter().enumerate() {
        if v <= 0.0 {
            continue;
        }
        let sweep = (v / total) * 2.0 * PI;
        let a1 = ang;
        let a2 = ang + sweep;
        let large = if sweep > PI { 1 } else { 0 };
        let col = pal[i % pal.len()];
        let (x1, y1) = (cx + r_out * a1.cos(), cy + r_out * a1.sin());
        let (x2, y2) = (cx + r_out * a2.cos(), cy + r_out * a2.sin());
        if donut {
            let (ix2, iy2) = (cx + r_in * a2.cos(), cy + r_in * a2.sin());
            let (ix1, iy1) = (cx + r_in * a1.cos(), cy + r_in * a1.sin());
            out.push_str(&format!(
                r#"  <path d="M {x1:.1} {y1:.1} A {r_out:.1} {r_out:.1} 0 {large} 1 {x2:.1} {y2:.1} L {ix2:.1} {iy2:.1} A {r_in:.1} {r_in:.1} 0 {large} 0 {ix1:.1} {iy1:.1} Z" fill="{col}" stroke="{}" stroke-width="1.2"/>"#,
                theme.bg
            ));
        } else {
            out.push_str(&format!(
                r#"  <path d="M {cx:.1} {cy:.1} L {x1:.1} {y1:.1} A {r_out:.1} {r_out:.1} 0 {large} 1 {x2:.1} {y2:.1} Z" fill="{col}" stroke="{}" stroke-width="1.2"/>"#,
                theme.bg
            ));
        }
        out.push('\n');
        // Legend entry on right
        let ly = mt + 24.0 + i as f64 * 20.0;
        let lx = cx + r_out + 28.0;
        let name = labels
            .get(i)
            .cloned()
            .unwrap_or_else(|| format!("Slice {}", i + 1));
        out.push_str(&format!(
            r#"  <rect x="{lx:.1}" y="{:.1}" width="10" height="10" rx="2" fill="{col}"/>
  <text x="{:.1}" y="{:.1}" font-size="9.5" fill="{}">{} ({:.1}%)</text>
"#,
            ly - 8.5,
            lx + 15.0,
            ly,
            theme.text,
            format_math_svg(&name),
            100.0 * v / total
        ));
        ang = a2;
    }
    Ok(())
}

// ============================================================================
// 8. Kaplan-Meier Survival Curve
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_kaplan_meier(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let arms = val
        .get("arms")
        .or_else(|| val.get("series"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("kaplan_meier requires 'arms' array".into()))?;
    type KmCurve = (String, Vec<(f64, f64, bool)>);
    let mut curves: Vec<KmCurve> = Vec::new();
    let mut tmax = 1.0_f64;
    for (ai, arm) in arms.iter().enumerate() {
        let name = j_str(arm, "name").if_empty_then(|| format!("Arm {}", ai + 1));
        let times = j_f64_vec(arm, "times").or_else(|_| j_f64_vec(arm, "time"))?;
        let events = j_f64_vec(arm, "events").or_else(|_| j_f64_vec(arm, "event"))?;
        if times.len() != events.len() || times.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "kaplan_meier times/events length mismatch".into(),
            ));
        }
        let mut pairs: Vec<(f64, bool)> = times
            .into_iter()
            .zip(events.into_iter().map(|e| e >= 0.5))
            .collect();
        pairs.sort_by(|a, b| a.0.total_cmp(&b.0));
        let mut n_risk = pairs.len() as f64;
        let mut surv = 1.0_f64;
        let mut pts = vec![(0.0, 1.0, false)];
        let mut i = 0;
        while i < pairs.len() {
            let t = pairs[i].0;
            tmax = tmax.max(t);
            let mut d = 0.0;
            let mut c = 0.0;
            while i < pairs.len() && (pairs[i].0 - t).abs() < 1e-9 {
                if pairs[i].1 {
                    d += 1.0;
                } else {
                    c += 1.0;
                }
                i += 1;
            }
            if d > 0.0 && n_risk > 0.0 {
                surv *= 1.0 - (d / n_risk);
            }
            pts.push((t, surv.clamp(0.0, 1.0), c > 0.0));
            n_risk -= d + c;
        }
        curves.push((name, pts));
    }
    let (xmin, xmax, xstep) = nice_range(0.0, tmax, 5);
    draw_std_axes(
        out,
        ml,
        mt,
        pw,
        ph,
        if x_label.is_empty() { "Time" } else { x_label },
        if y_label.is_empty() {
            "Survival Probability"
        } else {
            y_label
        },
        0.0,
        1.0,
        0.25,
        false,
        None,
        theme,
        false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    for (ci, (name, pts)) in curves.iter().enumerate() {
        let col = pal[ci % pal.len()];
        let mut d_path = String::new();
        for (pi, &(t, s, censored)) in pts.iter().enumerate() {
            let px = ml + map_val(t, xmin, xmax, false) * pw;
            let py = map_y_px(s, 0.0, 1.0, mt, ph, false, None);
            if pi == 0 {
                d_path.push_str(&format!("M {px:.1} {py:.1}"));
            } else {
                let prev_py = map_y_px(pts[pi - 1].1, 0.0, 1.0, mt, ph, false, None);
                d_path.push_str(&format!(" L {px:.1} {prev_py:.1} L {px:.1} {py:.1}"));
            }
            if censored {
                out.push_str(&format!(
                    r#"  <line x1="{px:.1}" y1="{:.1}" x2="{px:.1}" y2="{:.1}" stroke="{col}" stroke-width="1.6"/>"#,
                    py - 4.0, py + 4.0
                ));
                out.push('\n');
            }
        }
        out.push_str(&format!(
            r#"  <path d="{d_path}" fill="none" stroke="{col}" stroke-width="2.2"/>
  <rect x="{:.1}" y="{:.1}" width="10" height="3" fill="{col}"/>
  <text x="{:.1}" y="{:.1}" font-size="9" fill="{}">{}</text>
"#,
            ml + pw - 110.0,
            mt + 10.0 + ci as f64 * 14.0,
            ml + pw - 96.0,
            mt + 14.0 + ci as f64 * 14.0,
            theme.text,
            format_math_svg(name)
        ));
    }
    draw_overlays(
        out, val, ml, mt, pw, ph, xmin, xmax, 0.0, 1.0, false, false, None, theme, pal,
    );
    Ok(())
}

// ============================================================================
// 9. Bland-Altman Agreement Plot
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_bland_altman(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let a = j_f64_vec(val, "method_a").or_else(|_| j_f64_vec(val, "x"))?;
    let b = j_f64_vec(val, "method_b").or_else(|_| j_f64_vec(val, "y"))?;
    if a.len() != b.len() || a.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "bland_altman requires equal-length method_a/method_b (>=2)".into(),
        ));
    }
    let means: Vec<f64> = a.iter().zip(b.iter()).map(|(x, y)| 0.5 * (x + y)).collect();
    let diffs: Vec<f64> = a.iter().zip(b.iter()).map(|(x, y)| x - y).collect();
    let n = diffs.len() as f64;
    let bias = diffs.iter().sum::<f64>() / n;
    let sd = (diffs.iter().map(|d| (d - bias).powi(2)).sum::<f64>() / (n - 1.0)).sqrt();
    let loa_hi = bias + 1.96 * sd;
    let loa_lo = bias - 1.96 * sd;

    let (xmin, xmax, xstep) = nice_range(
        means.iter().copied().fold(f64::INFINITY, f64::min),
        means.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        5,
    );
    let y_lo_raw = diffs.iter().copied().fold(loa_lo, f64::min);
    let y_hi_raw = diffs.iter().copied().fold(loa_hi, f64::max);
    let (ymin, ymax, ystep) = nice_range(y_lo_raw - 0.1 * sd, y_hi_raw + 0.1 * sd, 5);
    draw_std_axes(
        out,
        ml,
        mt,
        pw,
        ph,
        if x_label.is_empty() {
            "Mean of Methods"
        } else {
            x_label
        },
        if y_label.is_empty() {
            "Difference (A - B)"
        } else {
            y_label
        },
        ymin,
        ymax,
        ystep,
        false,
        None,
        theme,
        false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    for (v, col, lbl) in [
        (bias, pal[0], format!("Bias = {bias:.2}")),
        (loa_hi, "#DC2626", format!("+1.96 SD = {loa_hi:.2}")),
        (loa_lo, "#DC2626", format!("-1.96 SD = {loa_lo:.2}")),
    ] {
        let py = map_y_px(v, ymin, ymax, mt, ph, false, None);
        out.push_str(&format!(
            r#"  <line x1="{ml:.1}" y1="{py:.1}" x2="{:.1}" y2="{py:.1}" stroke="{col}" stroke-width="1.3" stroke-dasharray="5,4"/>
  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="8.8" fill="{col}">{lbl}</text>
"#,
            ml + pw, ml + pw - 3.0, py - 3.5
        ));
    }
    for (&mx, &dy) in means.iter().zip(diffs.iter()) {
        let px = ml + map_val(mx, xmin, xmax, false) * pw;
        let py = map_y_px(dy, ymin, ymax, mt, ph, false, None);
        out.push_str(&format!(
            r#"  <circle cx="{px:.1}" cy="{py:.1}" r="3.6" fill="{}" fill-opacity="0.78"/>"#,
            pal[0]
        ));
        out.push('\n');
    }
    draw_overlays(
        out, val, ml, mt, pw, ph, xmin, xmax, ymin, ymax, false, false, None, theme, pal,
    );
    Ok(())
}

// ============================================================================
// 10. UpSet Plot (Intersections + Dot-Matrix + Set-Size Sidebar)
// ============================================================================
fn render_upset(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let sets = j_str_vec(val, "sets");
    let inters = val
        .get("intersections")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("upset requires 'sets' and 'intersections' arrays".into())
        })?;
    if sets.is_empty() || inters.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "upset requires non-empty sets & intersections".into(),
        ));
    }
    let mut parsed: Vec<(Vec<usize>, f64)> = Vec::new();
    let mut set_totals = vec![0.0_f64; sets.len()];
    for item in inters {
        let size = item
            .get("size")
            .or_else(|| item.get("count"))
            .or_else(|| item.get("value"))
            .and_then(JsonValue::as_f64)
            .filter(|v| v.is_finite())
            .unwrap_or(0.0);
        let members: Vec<usize> = item
            .get("members")
            .or_else(|| item.get("sets"))
            .and_then(JsonValue::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|m| {
                        if let Some(idx) = m.as_u64() {
                            Some(idx as usize)
                        } else if let Some(name) = m.as_str() {
                            sets.iter().position(|s| s == name)
                        } else {
                            None
                        }
                    })
                    .filter(|&idx| idx < sets.len())
                    .collect()
            })
            .unwrap_or_default();
        for &m in &members {
            set_totals[m] += size;
        }
        parsed.push((members, size));
    }
    let sidebar_w = (w * 0.26).clamp(110.0, 180.0);
    let bar_h = (h - mt - 24.0) * 0.52;
    let mat_y = mt + bar_h + 16.0;
    let mat_h = (h - mat_y - 20.0).max(50.0);
    let plot_x = sidebar_w + 18.0;
    let plot_w = (w - plot_x - 20.0).max(120.0);
    let col_w = plot_w / parsed.len() as f64;
    let row_h = mat_h / sets.len() as f64;
    let max_inter = parsed.iter().map(|(_, s)| *s).fold(1.0_f64, f64::max);
    let max_set = set_totals.iter().copied().fold(1.0_f64, f64::max);

    // Alternating row shading + set-size left bars
    for (si, sname) in sets.iter().enumerate() {
        let ry = mat_y + si as f64 * row_h;
        if si % 2 == 0 {
            out.push_str(&format!(
                r#"  <rect x="{plot_x:.1}" y="{ry:.1}" width="{plot_w:.1}" height="{row_h:.1}" fill="{}" fill-opacity="0.55"/>"#,
                theme.surface
            ));
            out.push('\n');
        }
        let bw = (set_totals[si] / max_set) * (sidebar_w - 72.0);
        let cy = ry + row_h * 0.5;
        out.push_str(&format!(
            r#"  <rect x="{:.1}" y="{:.1}" width="{bw:.1}" height="{:.1}" rx="2" fill="{}"/>
  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="9" font-weight="600" fill="{}">{}</text>
"#,
            sidebar_w - 64.0 - bw,
            cy - (row_h * 0.3).min(7.0),
            (row_h * 0.6).min(14.0),
            pal[2 % pal.len()],
            sidebar_w - 4.0,
            cy + 3.2,
            theme.text,
            format_math_svg(sname)
        ));
    }

    // Intersection vertical bars + connected dot matrix
    for (ci, (members, size)) in parsed.iter().enumerate() {
        let cx = plot_x + (ci as f64 + 0.5) * col_w;
        let bh = (*size / max_inter) * (bar_h - 18.0);
        let by = mt + bar_h - bh;
        let bw = (col_w * 0.58).clamp(6.0, 26.0);
        out.push_str(&format!(
            r#"  <rect x="{:.1}" y="{by:.1}" width="{bw:.1}" height="{bh:.1}" rx="2" fill="{}"/>
  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" font-weight="600" fill="{}">{:.0}</text>
"#,
            cx - bw * 0.5, pal[0], by - 4.0, theme.text, size
        ));
        // Inactive dots
        for si in 0..sets.len() {
            let cy = mat_y + (si as f64 + 0.5) * row_h;
            out.push_str(&format!(
                r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="4.2" fill="{}"/>"#,
                theme.grid
            ));
            out.push('\n');
        }
        if members.len() >= 2 {
            let min_s = *members.iter().min().unwrap();
            let max_s = *members.iter().max().unwrap();
            let y1 = mat_y + (min_s as f64 + 0.5) * row_h;
            let y2 = mat_y + (max_s as f64 + 0.5) * row_h;
            out.push_str(&format!(
                r#"  <line x1="{cx:.1}" y1="{y1:.1}" x2="{cx:.1}" y2="{y2:.1}" stroke="{}" stroke-width="2.4"/>"#,
                theme.text
            ));
            out.push('\n');
        }
        for &si in members {
            let cy = mat_y + (si as f64 + 0.5) * row_h;
            out.push_str(&format!(
                r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="4.8" fill="{}"/>"#,
                theme.text
            ));
            out.push('\n');
        }
    }
    Ok(())
}

// ============================================================================
// 11. Sankey Flow Diagram
// ============================================================================
fn render_sankey(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let links_arr = val
        .get("links")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("sankey requires 'links' [{source, target, value}]".into())
        })?;
    let mut node_list: Vec<String> = Vec::new();
    let mut idx_map: HashMap<String, usize> = HashMap::new();
    let mut links: Vec<(usize, usize, f64)> = Vec::new();
    for l in links_arr {
        let s = j_str(l, "source");
        let t = j_str(l, "target");
        let v = j_f64(l, "value", 0.0)?;
        if s.is_empty() || t.is_empty() || v <= 0.0 {
            continue;
        }
        let si = *idx_map.entry(s.clone()).or_insert_with(|| {
            let id = node_list.len();
            node_list.push(s);
            id
        });
        let ti = *idx_map.entry(t.clone()).or_insert_with(|| {
            let id = node_list.len();
            node_list.push(t);
            id
        });
        links.push((si, ti, v));
    }
    if node_list.is_empty() || links.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "sankey requires positive links".into(),
        ));
    }
    // Topological depth layering
    let mut depth = vec![0usize; node_list.len()];
    for _ in 0..node_list.len() {
        for &(s, t, _) in &links {
            if depth[t] <= depth[s] && depth[s] + 1 < node_list.len() {
                depth[t] = depth[s] + 1;
            }
        }
    }
    let max_d = depth.iter().copied().max().unwrap_or(0).max(1);
    let mut in_tot = vec![0.0_f64; node_list.len()];
    let mut out_tot = vec![0.0_f64; node_list.len()];
    for &(s, t, v) in &links {
        out_tot[s] += v;
        in_tot[t] += v;
    }
    let node_val: Vec<f64> = (0..node_list.len())
        .map(|i| in_tot[i].max(out_tot[i]).max(1e-6))
        .collect();
    let mut cols: Vec<Vec<usize>> = vec![Vec::new(); max_d + 1];
    for (i, &d) in depth.iter().enumerate() {
        cols[d].push(i);
    }
    let pad_x = 92.0;
    let node_w = 16.0;
    let usable_w = (w - 2.0 * pad_x - node_w).max(80.0);
    let usable_h = (h - mt - 30.0).max(80.0);
    let max_col_sum = cols
        .iter()
        .map(|c| c.iter().map(|&i| node_val[i]).sum::<f64>())
        .fold(1.0_f64, f64::max);
    let scale = (usable_h - 12.0 * 4.0).max(40.0) / max_col_sum;

    let mut node_rect = vec![(0.0, 0.0, 0.0); node_list.len()];
    for (d, cnodes) in cols.iter().enumerate() {
        let x = pad_x + (d as f64 / max_d as f64) * usable_w;
        let mut cy = mt + 10.0;
        for &ni in cnodes {
            let nh = (node_val[ni] * scale).max(10.0);
            node_rect[ni] = (x, cy, nh);
            cy += nh + 12.0;
        }
    }

    // Draw translucent cubic-Bezier flow ribbons
    let mut out_off = vec![0.0_f64; node_list.len()];
    let mut in_off = vec![0.0_f64; node_list.len()];
    for &(s, t, v) in &links {
        let (sx, sy, _) = node_rect[s];
        let (tx, ty, _) = node_rect[t];
        let fh = (v * scale).max(2.0);
        let y1 = sy + out_off[s] + fh * 0.5;
        let y2 = ty + in_off[t] + fh * 0.5;
        out_off[s] += fh;
        in_off[t] += fh;
        let mx = (sx + node_w + tx) * 0.5;
        let col = pal[s % pal.len()];
        out.push_str(&format!(
            r#"  <path d="M {:.1} {y1:.1} C {mx:.1} {y1:.1}, {mx:.1} {y2:.1}, {tx:.1} {y2:.1}" fill="none" stroke="{col}" stroke-opacity="0.38" stroke-width="{fh:.1}"/>"#,
            sx + node_w
        ));
        out.push('\n');
    }
    // Draw node bars & labels
    for (ni, name) in node_list.iter().enumerate() {
        let (x, y, nh) = node_rect[ni];
        let col = pal[ni % pal.len()];
        out.push_str(&format!(
            r#"  <rect x="{x:.1}" y="{y:.1}" width="{node_w:.1}" height="{nh:.1}" rx="2" fill="{col}"/>"#
        ));
        out.push('\n');
        let (lx, anchor) = if depth[ni] == 0 {
            (x - 6.0, "end")
        } else {
            (x + node_w + 6.0, "start")
        };
        out.push_str(&format!(
            r#"  <text x="{lx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="9.5" font-weight="600" fill="{}">{}</text>"#,
            y + nh * 0.5 + 3.2, theme.text, format_math_svg(name)
        ));
        out.push('\n');
    }
    Ok(())
}

// ============================================================================
// 12. Manhattan GWAS / CNV Plot
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_manhattan(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let pts = val
        .get("points")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "manhattan requires 'points' [{chr, pos, pval, label?}]".into(),
            )
        })?;
    if pts.is_empty() {
        return Err(HeyHoError::InvalidFormat("manhattan has no points".into()));
    }
    let mut by_chr: BTreeMap<String, Vec<(f64, f64, String)>> = BTreeMap::new();
    for p in pts {
        let chr = j_str(p, "chr").if_empty_then(|| "1".into());
        let pos = j_f64(p, "pos", 0.0)?;
        let neg_log_p = if p.get("neg_log10_p").is_some() {
            j_f64(p, "neg_log10_p", 0.0)?
        } else {
            let pv = j_f64(p, "pval", 1.0)?.clamp(1e-300, 1.0);
            -pv.log10()
        };
        by_chr
            .entry(chr)
            .or_default()
            .push((pos, neg_log_p, j_str(p, "label")));
    }
    let mut chrs: Vec<String> = by_chr.keys().cloned().collect();
    chrs.sort_by(|a, b| {
        let parse_c = |s: &str| -> u32 {
            let t = s.trim_start_matches("chr");
            t.parse::<u32>().unwrap_or(match t {
                "X" => 23,
                "Y" => 24,
                _ => 25,
            })
        };
        parse_c(a).cmp(&parse_c(b)).then_with(|| a.cmp(b))
    });
    let mut offset = 0.0_f64;
    let mut flat: Vec<(usize, f64, f64, String)> = Vec::new();
    let mut chr_centers: Vec<(String, f64)> = Vec::new();
    for (ci, chr) in chrs.iter().enumerate() {
        let list = &by_chr[chr];
        let cmin = list.iter().map(|x| x.0).fold(f64::INFINITY, f64::min);
        let cmax = list.iter().map(|x| x.0).fold(f64::NEG_INFINITY, f64::max);
        let cspan = (cmax - cmin).max(1.0);
        chr_centers.push((chr.clone(), offset + cspan * 0.5));
        for (pos, nlp, lbl) in list {
            flat.push((ci, offset + (pos - cmin), *nlp, lbl.clone()));
        }
        offset += cspan + 0.08 * cspan.max(10.0);
    }
    let max_y = flat.iter().map(|x| x.2).fold(8.0_f64, f64::max);
    let (ymin, ymax, ystep) = nice_range(0.0, max_y * 1.1, 5);
    draw_std_axes(
        out,
        ml,
        mt,
        pw,
        ph,
        if x_label.is_empty() {
            "Chromosome"
        } else {
            x_label
        },
        if y_label.is_empty() {
            "$-\\log_{10}(p)$"
        } else {
            y_label
        },
        ymin,
        ymax,
        ystep,
        false,
        None,
        theme,
        false,
    );
    // Genome-wide (7.301) and suggestive (5.0) lines
    for (thr, col) in [(7.30103, "#DC2626"), (5.0, "#3B82F6")] {
        if thr <= ymax {
            let py = map_y_px(thr, ymin, ymax, mt, ph, false, None);
            out.push_str(&format!(
                r#"  <line x1="{ml:.1}" y1="{py:.1}" x2="{:.1}" y2="{py:.1}" stroke="{col}" stroke-width="1.1" stroke-dasharray="4,3"/>"#,
                ml + pw
            ));
            out.push('\n');
        }
    }
    for (ci, x, nlp, lbl) in &flat {
        let px = ml + (*x / offset.max(1.0)).clamp(0.0, 1.0) * pw;
        let py = map_y_px(*nlp, ymin, ymax, mt, ph, false, None);
        let col = pal[ci % 2];
        out.push_str(&format!(
            r#"  <circle cx="{px:.1}" cy="{py:.1}" r="2.6" fill="{col}" fill-opacity="0.82"/>"#
        ));
        out.push('\n');
        if !lbl.is_empty() && *nlp >= 5.0 {
            out.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" font-size="8.2" font-weight="600" fill="{}">{}</text>"#,
                px + 4.0, py - 3.0, theme.text, format_math_svg(lbl)
            ));
            out.push('\n');
        }
    }
    for (chr, cx_raw) in chr_centers {
        let px = ml + (cx_raw / offset.max(1.0)).clamp(0.0, 1.0) * pw;
        out.push_str(&format!(
            r#"  <text x="{px:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" fill="{}">{}</text>"#,
            mt + ph + 14.0, theme.muted, xml_escape(&chr)
        ));
        out.push('\n');
    }
    Ok(())
}

// ============================================================================
// 13. Quantile-Quantile (Q-Q) Plot
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_qq(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let mut obs = if val.get("pvals").is_some() {
        j_f64_vec(val, "pvals")?
            .into_iter()
            .map(|p| -p.clamp(1e-300, 1.0).log10())
            .collect::<Vec<_>>()
    } else {
        j_f64_vec(val, "observed").or_else(|_| j_f64_vec(val, "values"))?
    };
    if obs.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "qq plot requires >= 2 values".into(),
        ));
    }
    obs.sort_by(|a, b| a.total_cmp(b));
    let n = obs.len();
    let exp: Vec<f64> = if val.get("expected").is_some() {
        let mut e = j_f64_vec(val, "expected")?;
        e.sort_by(|a, b| a.total_cmp(b));
        e
    } else {
        (0..n)
            .map(|i| -((n - i) as f64 / (n as f64 + 1.0)).log10())
            .collect()
    };
    let hi = obs
        .iter()
        .chain(exp.iter())
        .copied()
        .fold(1.0_f64, f64::max);
    let lo = obs
        .iter()
        .chain(exp.iter())
        .copied()
        .fold(0.0_f64, f64::min);
    let (amin, amax, astep) = nice_range(lo, hi * 1.05, 5);
    draw_std_axes(
        out,
        ml,
        mt,
        pw,
        ph,
        if x_label.is_empty() {
            "Expected $-\\log_{10}(p)$"
        } else {
            x_label
        },
        if y_label.is_empty() {
            "Observed $-\\log_{10}(p)$"
        } else {
            y_label
        },
        amin,
        amax,
        astep,
        false,
        None,
        theme,
        false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, amin, amax, astep, false, theme);
    out.push_str(&format!(
        r##"  <line x1="{ml:.1}" y1="{:.1}" x2="{:.1}" y2="{mt:.1}" stroke="#DC2626" stroke-width="1.3" stroke-dasharray="5,4"/>"##,
        mt + ph, ml + pw
    ));
    out.push('\n');
    for (&ex, &ob) in exp.iter().zip(obs.iter()) {
        let px = ml + map_val(ex, amin, amax, false) * pw;
        let py = map_y_px(ob, amin, amax, mt, ph, false, None);
        out.push_str(&format!(
            r#"  <circle cx="{px:.1}" cy="{py:.1}" r="3.0" fill="{}" fill-opacity="0.82"/>"#,
            pal[0]
        ));
        out.push('\n');
    }
    draw_overlays(
        out, val, ml, mt, pw, ph, amin, amax, amin, amax, false, false, None, theme, pal,
    );
    Ok(())
}

// ============================================================================
// 14. Waterfall Bridge Chart
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_waterfall(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let bars = val
        .get("bars")
        .or_else(|| val.get("steps"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "waterfall requires 'bars' [{label, delta, is_total?}]".into(),
            )
        })?;
    let mut items: Vec<(String, f64, f64, bool)> = Vec::new();
    let mut cur = 0.0_f64;
    for b in bars {
        let lbl = j_str(b, "label");
        let is_tot = b
            .get("is_total")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let d = j_f64(b, "delta", j_f64(b, "value", 0.0)?)?;
        if is_tot {
            let end = if b.get("value").is_some() { d } else { cur };
            items.push((lbl, 0.0, end, true));
            cur = end;
        } else {
            items.push((lbl, cur, cur + d, false));
            cur += d;
        }
    }
    if items.is_empty() {
        return Err(HeyHoError::InvalidFormat("waterfall has no bars".into()));
    }
    let lo = items
        .iter()
        .flat_map(|(_, a, b, _)| [*a, *b])
        .fold(0.0_f64, f64::min);
    let hi = items
        .iter()
        .flat_map(|(_, a, b, _)| [*a, *b])
        .fold(0.0_f64, f64::max);
    let (ymin, ymax, ystep) = nice_range(lo, hi * 1.1, 5);
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, false, None, theme, false,
    );
    let gw = pw / items.len() as f64;
    let bw = (gw * 0.64).max(6.0);
    for (i, (lbl, s, e, is_tot)) in items.iter().enumerate() {
        let bx = ml + i as f64 * gw + (gw - bw) * 0.5;
        let ys = map_y_px(*s, ymin, ymax, mt, ph, false, None);
        let ye = map_y_px(*e, ymin, ymax, mt, ph, false, None);
        let col = if *is_tot {
            pal[0]
        } else if e >= s {
            pal[2 % pal.len()]
        } else {
            pal[3 % pal.len()]
        };
        out.push_str(&format!(
            r#"  <rect x="{bx:.1}" y="{:.1}" width="{bw:.1}" height="{:.1}" rx="2" fill="{col}"/>
  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9" fill="{}">{}</text>
"#,
            ys.min(ye),
            (ys - ye).abs().max(2.0),
            bx + bw * 0.5,
            mt + ph + 15.0,
            theme.text,
            format_math_svg(lbl)
        ));
        if i + 1 < items.len() {
            let nx = ml + (i + 1) as f64 * gw + (gw - bw) * 0.5;
            out.push_str(&format!(
                r#"  <line x1="{:.1}" y1="{ye:.1}" x2="{nx:.1}" y2="{ye:.1}" stroke="{}" stroke-width="0.9" stroke-dasharray="3,2"/>"#,
                bx + bw, theme.muted
            ));
            out.push('\n');
        }
    }
    Ok(())
}

// ============================================================================
// 15. Radar / Spider Chart
// ============================================================================
fn render_radar(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let axes = j_str_vec(val, "axes");
    let axes = if axes.is_empty() {
        j_str_vec(val, "categories")
    } else {
        axes
    };
    let arr = val
        .get("series")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("radar requires 'series' array".into()))?;
    if axes.len() < 3 || arr.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "radar requires >=3 axes and >=1 series".into(),
        ));
    }
    let cx = w * 0.5;
    let cy = mt + (h - mt) * 0.5;
    let r = (w.min(h - mt) * 0.36).max(36.0);
    let max_v = j_f64(val, "max_value", 0.0)?;
    let mut series = Vec::new();
    let mut data_max = max_v;
    for (i, s) in arr.iter().enumerate() {
        let vs = j_f64_vec(s, "values").or_else(|_| j_f64_vec(s, "y"))?;
        for &v in &vs {
            data_max = data_max.max(v);
        }
        series.push((j_str(s, "name").if_empty_then(|| format!("S{}", i + 1)), vs));
    }
    let vmax = data_max.max(1e-6);
    let m = axes.len();
    for ring in 1..=4 {
        let rr = r * (ring as f64 / 4.0);
        let pts: Vec<String> = (0..m)
            .map(|k| {
                let a = -PI / 2.0 + 2.0 * PI * (k as f64 / m as f64);
                format!("{:.1},{:.1}", cx + rr * a.cos(), cy + rr * a.sin())
            })
            .collect();
        out.push_str(&format!(
            r#"  <polygon points="{}" fill="none" stroke="{}" stroke-width="0.9"/>"#,
            pts.join(" "),
            theme.grid
        ));
        out.push('\n');
    }
    for (k, ax_lbl) in axes.iter().enumerate() {
        let a = -PI / 2.0 + 2.0 * PI * (k as f64 / m as f64);
        let (x2, y2) = (cx + r * a.cos(), cy + r * a.sin());
        let (lx, ly) = (cx + (r + 16.0) * a.cos(), cy + (r + 16.0) * a.sin());
        out.push_str(&format!(
            r#"  <line x1="{cx:.1}" y1="{cy:.1}" x2="{x2:.1}" y2="{y2:.1}" stroke="{}" stroke-width="0.9"/>
  <text x="{lx:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="600" fill="{}">{}</text>
"#,
            theme.grid, ly + 3.5, theme.text, format_math_svg(ax_lbl)
        ));
    }
    for (si, (_nm, vs)) in series.iter().enumerate() {
        let col = pal[si % pal.len()];
        let pts: Vec<String> = (0..m)
            .map(|k| {
                let a = -PI / 2.0 + 2.0 * PI * (k as f64 / m as f64);
                let rr = r * (vs.get(k).copied().unwrap_or(0.0) / vmax).clamp(0.0, 1.0);
                format!("{:.1},{:.1}", cx + rr * a.cos(), cy + rr * a.sin())
            })
            .collect();
        out.push_str(&format!(
            r#"  <polygon points="{}" fill="{col}" fill-opacity="0.24" stroke="{col}" stroke-width="2.1"/>"#,
            pts.join(" ")
        ));
        out.push('\n');
    }
    Ok(())
}

// ============================================================================
// 16. Treemap (Slice-and-Dice Proportional Rectangles)
// ============================================================================
fn render_treemap(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let items_arr = val
        .get("items")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("treemap requires 'items' [{label, value}]".into())
        })?;
    let mut items: Vec<(String, f64)> = Vec::new();
    for it in items_arr {
        let v = j_f64(it, "value", 0.0)?;
        if v > 0.0 {
            items.push((j_str(it, "label"), v));
        }
    }
    if items.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "treemap requires positive items".into(),
        ));
    }
    items.sort_by(|a, b| b.1.total_cmp(&a.1));
    let mut rx = 20.0;
    let mut ry = mt + 4.0;
    let mut rw = (w - 40.0).max(80.0);
    let mut rh = (h - mt - 24.0).max(60.0);
    let mut rem: f64 = items.iter().map(|x| x.1).sum();
    for (i, (lbl, v)) in items.iter().enumerate() {
        let frac = (*v / rem.max(1e-9)).clamp(0.0, 1.0);
        let col = pal[i % pal.len()];
        let (bx, by, bw, bh) = if rw >= rh {
            let bw = rw * frac;
            let res = (rx, ry, bw, rh);
            rx += bw;
            rw -= bw;
            res
        } else {
            let bh = rh * frac;
            let res = (rx, ry, rw, bh);
            ry += bh;
            rh -= bh;
            res
        };
        rem -= *v;
        out.push_str(&format!(
            r#"  <rect x="{:.1}" y="{:.1}" width="{:.1}" height="{:.1}" rx="3" fill="{col}" stroke="{}" stroke-width="1.5"/>"#,
            bx + 1.0, by + 1.0, (bw - 2.0).max(1.0), (bh - 2.0).max(1.0), theme.bg
        ));
        out.push('\n');
        if bw > 36.0 && bh > 20.0 {
            out.push_str(&format!(
                r##"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="9.5" font-weight="700" fill="#FFFFFF">{}</text>"##,
                bx + bw * 0.5, by + bh * 0.5 + 3.5, format_math_svg(lbl)
            ));
            out.push('\n');
        }
    }
    Ok(())
}

// ============================================================================
// 17. Candlestick / OHLC
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_candlestick(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let candles = val
        .get("candles")
        .or_else(|| val.get("rows"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "candlestick requires 'candles' [{label, open, high, low, close}]".into(),
            )
        })?;
    let mut rows = Vec::new();
    for c in candles {
        rows.push((
            j_str(c, "label"),
            j_f64(c, "open", 0.0)?,
            j_f64(c, "high", 0.0)?,
            j_f64(c, "low", 0.0)?,
            j_f64(c, "close", 0.0)?,
        ));
    }
    if rows.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "candlestick has no candles".into(),
        ));
    }
    let lo = rows.iter().map(|r| r.3).fold(f64::INFINITY, f64::min);
    let hi = rows.iter().map(|r| r.2).fold(f64::NEG_INFINITY, f64::max);
    let (ymin, ymax, ystep) = nice_range(lo, hi, 5);
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, false, None, theme, false,
    );
    let step = pw / rows.len() as f64;
    let bw = (step * 0.6).clamp(4.0, 22.0);
    for (i, (lbl, o, h_v, l_v, cl)) in rows.iter().enumerate() {
        let cx = ml + (i as f64 + 0.5) * step;
        let yo = map_y_px(*o, ymin, ymax, mt, ph, false, None);
        let yh = map_y_px(*h_v, ymin, ymax, mt, ph, false, None);
        let yl = map_y_px(*l_v, ymin, ymax, mt, ph, false, None);
        let yc = map_y_px(*cl, ymin, ymax, mt, ph, false, None);
        let col = if cl >= o {
            pal[2 % pal.len()]
        } else {
            pal[3 % pal.len()]
        };
        out.push_str(&format!(
            r#"  <line x1="{cx:.1}" y1="{yh:.1}" x2="{cx:.1}" y2="{yl:.1}" stroke="{col}" stroke-width="1.4"/>
  <rect x="{:.1}" y="{:.1}" width="{bw:.1}" height="{:.1}" fill="{col}"/>
  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" fill="{}">{}</text>
"#,
            cx - bw * 0.5, yo.min(yc), (yo - yc).abs().max(2.0), mt + ph + 14.0, theme.muted, xml_escape(lbl)
        ));
    }
    Ok(())
}

// ============================================================================
// 18. Faceted Small Multiples
// ============================================================================
fn render_faceted(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let facets = val
        .get("facets")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("faceted requires 'facets' [{title, x, y}]".into())
        })?;
    if facets.is_empty() {
        return Err(HeyHoError::InvalidFormat("faceted has no facets".into()));
    }
    let cols = val
        .get("cols")
        .and_then(JsonValue::as_u64)
        .unwrap_or(2)
        .max(1) as usize;
    let rows = facets.len().div_ceil(cols);
    let mut all_x = Vec::new();
    let mut all_y = Vec::new();
    let mut parsed = Vec::new();
    for f in facets {
        let y = j_f64_vec(f, "y").or_else(|_| j_f64_vec(f, "values"))?;
        let x = j_f64_vec(f, "x").unwrap_or_else(|_| (0..y.len()).map(|i| i as f64).collect());
        all_x.extend_from_slice(&x);
        all_y.extend_from_slice(&y);
        parsed.push((j_str(f, "title"), x, y));
    }
    let (xmin, xmax, xstep) = nice_range(
        all_x.iter().copied().fold(f64::INFINITY, f64::min),
        all_x.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        4,
    );
    let (ymin, ymax, ystep) = nice_range(
        all_y.iter().copied().fold(f64::INFINITY, f64::min),
        all_y.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        4,
    );
    let cw = (w - 24.0) / cols as f64;
    let ch = (h - mt - 12.0) / rows as f64;
    for (fi, (ftitle, xs, ys)) in parsed.iter().enumerate() {
        let r = fi / cols;
        let c = fi % cols;
        let fx = 12.0 + c as f64 * cw + 42.0;
        let fy = mt + r as f64 * ch + 22.0;
        let fpw = (cw - 56.0).max(40.0);
        let fph = (ch - 48.0).max(30.0);
        out.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10" font-weight="700" fill="{}">{}</text>"#,
            fx + fpw * 0.5, fy - 6.0, theme.text, format_math_svg(ftitle)
        ));
        out.push('\n');
        draw_std_axes(
            out, fx, fy, fpw, fph, "", "", ymin, ymax, ystep, false, None, theme, false,
        );
        draw_x_ticks(out, fx, fy + fph, fpw, xmin, xmax, xstep, false, theme);
        let col = pal[fi % pal.len()];
        let mut pts = Vec::new();
        for (&xv, &yv) in xs.iter().zip(ys.iter()) {
            let px = fx + map_val(xv, xmin, xmax, false) * fpw;
            let py = map_y_px(yv, ymin, ymax, fy, fph, false, None);
            pts.push(format!("{px:.1},{py:.1}"));
            out.push_str(&format!(
                r#"  <circle cx="{px:.1}" cy="{py:.1}" r="2.8" fill="{col}"/>"#
            ));
            out.push('\n');
        }
        if pts.len() >= 2 {
            out.push_str(&format!(
                r#"  <polyline fill="none" stroke="{col}" stroke-width="1.6" points="{}"/>"#,
                pts.join(" ")
            ));
            out.push('\n');
        }
    }
    Ok(())
}

// ============================================================================
// 19. True 3D Engine (scatter3d, surface3d, wireframe3d, mesh3d)
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_3d(
    out: &mut String,
    val: &JsonValue,
    kind: &str,
    w: f64,
    h: f64,
    mt: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let azim = j_f64(val, "azim", -52.0)?.to_radians();
    let elev = j_f64(val, "elev", 26.0)?.to_radians();
    let z_label = j_str(val, "z_label").if_empty_then(|| "Z".into());
    let cx = (w - 54.0) * 0.5;
    let cy = mt + (h - mt) * 0.54;
    let scale = (w.min(h - mt) * 0.36).max(60.0);

    // 3D normalized cube [-0.5, 0.5]^3 -> 2D perspective projection + depth
    let project = |nx: f64, ny: f64, nz: f64| -> (f64, f64, f64) {
        let x0 = nx - 0.5;
        let y0 = ny - 0.5;
        let z0 = nz - 0.5;
        let xr = x0 * azim.cos() - y0 * azim.sin();
        let yr = x0 * azim.sin() + y0 * azim.cos();
        let yp = yr * elev.sin() + z0 * elev.cos();
        let zp = yr * elev.cos() - z0 * elev.sin();
        let persp = 2.6 / (2.6 - zp * 0.65);
        (cx + xr * scale * persp, cy - yp * scale * persp, zp)
    };

    // Draw 3D back bounding box wireframe
    let cube_edges = [
        ((0., 0., 0.), (1., 0., 0.)),
        ((0., 0., 0.), (0., 1., 0.)),
        ((0., 0., 0.), (0., 0., 1.)),
        ((1., 0., 0.), (1., 1., 0.)),
        ((0., 1., 0.), (1., 1., 0.)),
        ((0., 1., 0.), (0., 1., 1.)),
        ((1., 0., 0.), (1., 0., 1.)),
    ];
    for (a, b) in cube_edges {
        let p1 = project(a.0, a.1, a.2);
        let p2 = project(b.0, b.1, b.2);
        out.push_str(&format!(
            r#"  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.0" stroke-dasharray="3,2"/>"#,
            p1.0, p1.1, p2.0, p2.1, theme.grid
        ));
        out.push('\n');
    }
    // Axis label helper drawn AFTER 3D primitives so surface/points never occlude axis titles
    let draw_3d_labels = |out: &mut String| {
        let lx = project(0.5, -0.18, -0.04);
        let ly = project(1.18, 0.5, -0.04);
        let lz = project(-0.18, 0.0, 0.55);
        for ((px, py, _), lbl) in [
            (lx, if x_label.is_empty() { "X" } else { x_label }),
            (ly, if y_label.is_empty() { "Y" } else { y_label }),
            (lz, z_label.as_str()),
        ] {
            out.push_str(&format!(
                r#"  <text x="{px:.1}" y="{py:.1}" text-anchor="middle" font-size="10" font-weight="700" fill="{}">{}</text>"#,
                theme.text, format_math_svg(lbl)
            ));
            out.push('\n');
        }
    };

    if kind == "scatter3d" {
        let xs = j_f64_vec(val, "x")?;
        let ys = j_f64_vec(val, "y")?;
        let zs = j_f64_vec(val, "z")?;
        if xs.len() != ys.len() || ys.len() != zs.len() || xs.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "scatter3d requires equal non-empty x, y, z arrays".into(),
            ));
        }
        let (xlo, xhi) = (
            xs.iter().copied().fold(f64::INFINITY, f64::min),
            xs.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        );
        let (ylo, yhi) = (
            ys.iter().copied().fold(f64::INFINITY, f64::min),
            ys.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        );
        let (zlo, zhi) = (
            zs.iter().copied().fold(f64::INFINITY, f64::min),
            zs.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        );
        let mut pts: Vec<(f64, f64, f64, f64)> = xs
            .iter()
            .zip(ys.iter())
            .zip(zs.iter())
            .map(|((&x, &y), &z)| {
                let nx = (x - xlo) / (xhi - xlo).max(1e-9);
                let ny = (y - ylo) / (yhi - ylo).max(1e-9);
                let nz = (z - zlo) / (zhi - zlo).max(1e-9);
                let (px, py, depth) = project(nx, ny, nz);
                (depth, px, py, nz)
            })
            .collect();
        // Painter's depth sort (back-to-front)
        pts.sort_by(|a, b| a.0.total_cmp(&b.0));
        for (_, px, py, nz) in pts {
            let col = viridis_hex(nz);
            out.push_str(&format!(
                r#"  <circle cx="{px:.1}" cy="{py:.1}" r="4.2" fill="{col}" fill-opacity="0.88" stroke="{}" stroke-width="0.6"/>"#,
                theme.bg
            ));
            out.push('\n');
        }
        draw_3d_labels(out);
        draw_colorbar(
            out,
            w - 58.0,
            mt + 14.0,
            (h - mt - 40.0).max(60.0),
            zlo,
            zhi,
            &z_label,
            theme,
        );
        return Ok(());
    }

    // surface3d / wireframe3d / mesh3d: 2D z_grid matrix
    let z_rows = val
        .get("z")
        .or_else(|| val.get("z_grid"))
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat(format!("{kind} requires 2D 'z' matrix")))?;
    let mut grid: Vec<Vec<f64>> = Vec::new();
    let (mut zlo, mut zhi) = (f64::INFINITY, f64::NEG_INFINITY);
    for r in z_rows {
        let row_arr = r
            .as_array()
            .ok_or_else(|| HeyHoError::InvalidFormat("3D z row must be array".into()))?;
        let mut rv = Vec::with_capacity(row_arr.len());
        for item in row_arr {
            let v = item
                .as_f64()
                .filter(|x| x.is_finite())
                .ok_or_else(|| HeyHoError::InvalidFormat("non-finite 3D z".into()))?;
            zlo = zlo.min(v);
            zhi = zhi.max(v);
            rv.push(v);
        }
        grid.push(rv);
    }
    let nr = grid.len();
    let nc = grid.first().map(Vec::len).unwrap_or(0);
    if nr < 2 || nc < 2 {
        return Err(HeyHoError::InvalidFormat(format!(
            "{kind} requires at least 2x2 z matrix"
        )));
    }
    let mut quads: Vec<(f64, String, f64)> = Vec::new();
    for r in 0..nr - 1 {
        for c in 0..nc - 1 {
            let corners = [(r, c), (r, c + 1), (r + 1, c + 1), (r + 1, c)];
            let mut z_sum = 0.0;
            let mut depth_sum = 0.0;
            let mut pstr = Vec::with_capacity(4);
            for (rr, cc) in corners {
                let nx = cc as f64 / (nc - 1) as f64;
                let ny = rr as f64 / (nr - 1) as f64;
                let nz = (grid[rr][cc] - zlo) / (zhi - zlo).max(1e-9);
                let (px, py, dep) = project(nx, ny, nz);
                pstr.push(format!("{px:.1},{py:.1}"));
                z_sum += nz;
                depth_sum += dep;
            }
            quads.push((depth_sum * 0.25, pstr.join(" "), z_sum * 0.25));
        }
    }
    quads.sort_by(|a, b| a.0.total_cmp(&b.0));
    for (_, pts, z_avg) in quads {
        let col = viridis_hex(z_avg);
        if kind == "wireframe3d" {
            out.push_str(&format!(
                r#"  <polygon points="{pts}" fill="none" stroke="{}" stroke-width="1.0"/>"#,
                pal[0]
            ));
        } else {
            out.push_str(&format!(
                r#"  <polygon points="{pts}" fill="{col}" fill-opacity="0.90" stroke="{}" stroke-width="0.55"/>"#,
                theme.bg
            ));
        }
        out.push('\n');
    }
    draw_3d_labels(out);
    draw_colorbar(
        out,
        w - 58.0,
        mt + 14.0,
        (h - mt - 40.0).max(60.0),
        zlo,
        zhi,
        &z_label,
        theme,
    );
    Ok(())
}

// ============================================================================
// 20. Offline Geospatial / Cartographic Engine (choropleth, geo_scatter, geo_map)
// ============================================================================
type GeoRegion = (&'static str, &'static str, &'static [(f64, f64)]);

fn builtin_geo_regions() -> Vec<GeoRegion> {
    // Simplified offline Natural-Earth-style continent & key regional polygons (lon, lat)
    vec![
        (
            "NA",
            "North America",
            &[
                (-165., 65.),
                (-135., 70.),
                (-95., 72.),
                (-60., 52.),
                (-75., 35.),
                (-82., 24.),
                (-97., 25.),
                (-105., 19.),
                (-84., 9.),
                (-112., 28.),
                (-125., 49.),
                (-150., 60.),
            ],
        ),
        (
            "SA",
            "South America",
            &[
                (-79., 9.),
                (-62., 10.),
                (-35., -6.),
                (-39., -18.),
                (-53., -34.),
                (-68., -55.),
                (-74., -46.),
                (-71., -18.),
                (-81., -5.),
            ],
        ),
        (
            "EU",
            "Europe",
            &[
                (-9., 37.),
                (-9., 43.),
                (-4., 48.),
                (3., 51.),
                (10., 58.),
                (28., 70.),
                (42., 66.),
                (40., 45.),
                (28., 41.),
                (15., 38.),
                (2., 42.),
            ],
        ),
        (
            "AF",
            "Africa",
            &[
                (-17., 15.),
                (-6., 36.),
                (11., 37.),
                (32., 31.),
                (43., 12.),
                (51., 11.),
                (41., -2.),
                (39., -15.),
                (33., -26.),
                (20., -35.),
                (15., -26.),
                (12., -6.),
                (9., 4.),
                (-8., 5.),
            ],
        ),
        (
            "ZAF",
            "South Africa",
            &[
                (17., -29.),
                (20., -25.),
                (29., -22.),
                (33., -27.),
                (28., -33.),
                (19., -34.5),
            ],
        ),
        (
            "KEN",
            "Kenya",
            &[
                (34., 4.5),
                (41., 4.0),
                (41., -1.5),
                (39., -4.5),
                (34., -1.0),
            ],
        ),
        (
            "NGA",
            "Nigeria",
            &[(3., 6.5), (3., 13.5), (14., 13.0), (12., 6.0), (7., 4.5)],
        ),
        (
            "AS",
            "Asia",
            &[
                (42., 42.),
                (55., 68.),
                (105., 74.),
                (170., 66.),
                (142., 53.),
                (130., 35.),
                (121., 23.),
                (105., 10.),
                (98., 16.),
                (88., 22.),
                (77., 8.),
                (67., 25.),
                (56., 26.),
                (45., 13.),
                (36., 31.),
            ],
        ),
        (
            "AU",
            "Oceania",
            &[
                (114., -22.),
                (130., -12.),
                (143., -11.),
                (153., -28.),
                (148., -38.),
                (137., -35.),
                (115., -34.),
            ],
        ),
    ]
}

fn project_geo(
    lon: f64,
    lat: f64,
    proj: &str,
    x0: f64,
    y0: f64,
    pw: f64,
    ph: f64,
) -> Option<(f64, f64)> {
    match proj {
        "mercator" => {
            let lat_c = lat.clamp(-80.0, 80.0).to_radians();
            let merc_y = ((PI / 4.0) + lat_c * 0.5).tan().ln();
            let max_y = ((PI / 4.0) + 80.0_f64.to_radians() * 0.5).tan().ln();
            let px = x0 + ((lon + 180.0) / 360.0) * pw;
            let py = y0 + (0.5 - merc_y / (2.0 * max_y)) * ph;
            Some((px, py))
        }
        "robinson" => {
            let lat_r = lat.clamp(-90.0, 90.0).to_radians();
            let scale_x = 0.8487 * lat_r.cos().powf(0.45);
            let px = x0 + pw * 0.5 + (lon / 180.0) * (pw * 0.5) * scale_x;
            let py = y0 + ph * 0.5 - (lat / 90.0) * (ph * 0.48);
            Some((px, py))
        }
        "orthographic" => {
            // Centered over Africa (lon0=20E, lat0=0)
            let lon0 = 20.0_f64.to_radians();
            let lat0 = 0.0_f64;
            let lam = lon.to_radians();
            let phi = lat.to_radians();
            let cos_c = lat0.sin() * phi.sin() + lat0.cos() * phi.cos() * (lam - lon0).cos();
            if cos_c < 0.0 {
                return None;
            }
            let r = pw.min(ph) * 0.45;
            let gx = phi.cos() * (lam - lon0).sin();
            let gy = lat0.cos() * phi.sin() - lat0.sin() * phi.cos() * (lam - lon0).cos();
            Some((x0 + pw * 0.5 + gx * r, y0 + ph * 0.5 - gy * r))
        }
        _ => {
            let px = x0 + ((lon + 180.0) / 360.0) * pw;
            let py = y0 + ((90.0 - lat) / 180.0) * ph;
            Some((px, py))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_geo(
    out: &mut String,
    val: &JsonValue,
    _kind: &str,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let proj = j_str(val, "projection").to_ascii_lowercase();
    let x0 = 24.0;
    let y0 = mt + 8.0;
    let pw = (w - 92.0).max(160.0);
    let ph = (h - mt - 32.0).max(120.0);

    // Ocean backdrop + graticule
    if proj == "orthographic" {
        let r = pw.min(ph) * 0.45;
        out.push_str(&format!(
            r##"  <circle cx="{:.1}" cy="{:.1}" r="{r:.1}" fill="#E0F2FE" stroke="{}" stroke-width="1.2"/>"##,
            x0 + pw * 0.5, y0 + ph * 0.5, theme.spine
        ));
        out.push('\n');
    } else {
        out.push_str(&format!(
            r##"  <rect x="{x0:.1}" y="{y0:.1}" width="{pw:.1}" height="{ph:.1}" rx="4" fill="#EFF6FF" stroke="{}" stroke-width="1.0"/>"##,
            theme.grid
        ));
        out.push('\n');
        for lat in [-60, -30, 0, 30, 60] {
            if let (Some(a), Some(b)) = (
                project_geo(-180.0, lat as f64, &proj, x0, y0, pw, ph),
                project_geo(180.0, lat as f64, &proj, x0, y0, pw, ph),
            ) {
                out.push_str(&format!(
                    r#"  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="0.6" stroke-dasharray="3,3"/>"#,
                    a.0, a.1, b.0, b.1, theme.grid
                ));
                out.push('\n');
            }
        }
    }

    // Choropleth region value map
    let mut region_vals: HashMap<String, f64> = HashMap::new();
    if let Some(obj) = val.get("values").and_then(JsonValue::as_object) {
        for (k, v) in obj {
            if let Some(n) = v.as_f64().filter(|x| x.is_finite()) {
                region_vals.insert(k.to_ascii_uppercase(), n);
            }
        }
    }
    let (vmin, vmax) = if region_vals.is_empty() {
        (0.0, 1.0)
    } else {
        (
            region_vals.values().copied().fold(f64::INFINITY, f64::min),
            region_vals
                .values()
                .copied()
                .fold(f64::NEG_INFINITY, f64::max),
        )
    };

    for (code, name, coords) in builtin_geo_regions() {
        let pts: Vec<String> = coords
            .iter()
            .filter_map(|&(lon, lat)| project_geo(lon, lat, &proj, x0, y0, pw, ph))
            .map(|(px, py)| format!("{px:.1},{py:.1}"))
            .collect();
        if pts.len() < 3 {
            continue;
        }
        let name_up = name.to_ascii_uppercase();
        let val_opt = region_vals
            .get(code)
            .or_else(|| region_vals.get(name_up.as_str()))
            .or_else(|| {
                if code == "AU" {
                    region_vals.get("AUSTRALIA")
                } else {
                    None
                }
            });
        let fill = if let Some(&v) = val_opt {
            viridis_hex((v - vmin) / (vmax - vmin).max(1e-9))
        } else {
            "#E2E8F0".to_string()
        };
        out.push_str(&format!(
            r#"  <polygon points="{}" fill="{fill}" stroke="{}" stroke-width="0.9"/>"#,
            pts.join(" "),
            theme.spine
        ));
        out.push('\n');
    }

    // Custom points overlay (`points: [{lon, lat, value?, label?}]`)
    if let Some(pts) = val.get("points").and_then(JsonValue::as_array) {
        for (pi, p) in pts.iter().enumerate() {
            let lon = j_f64(p, "lon", 0.0)?;
            let lat = j_f64(p, "lat", 0.0)?;
            let sz = j_f64(p, "size", 4.5)?.clamp(2.0, 14.0);
            let lbl = j_str(p, "label");
            if let Some((px, py)) = project_geo(lon, lat, &proj, x0, y0, pw, ph) {
                let col = pal[pi % pal.len()];
                out.push_str(&format!(
                    r#"  <circle cx="{px:.1}" cy="{py:.1}" r="{sz:.1}" fill="{col}" fill-opacity="0.88" stroke="{}" stroke-width="0.8"/>"#,
                    theme.bg
                ));
                out.push('\n');
                if !lbl.is_empty() {
                    out.push_str(&format!(
                        r#"  <text x="{:.1}" y="{:.1}" font-size="8.5" font-weight="600" fill="{}">{}</text>"#,
                        px + sz + 3.0, py + 3.0, theme.text, format_math_svg(&lbl)
                    ));
                    out.push('\n');
                }
            }
        }
    }

    if !region_vals.is_empty() {
        draw_colorbar(
            out,
            x0 + pw + 10.0,
            y0 + 8.0,
            (ph - 16.0).max(60.0),
            vmin,
            vmax,
            &j_str(val, "value_label"),
            theme,
        );
    }
    Ok(())
}

// ============================================================================
// 21. Big-Data Rasterization: Datashader 2D Density & Hexbin (1M+ points!)
// ============================================================================
#[allow(clippy::too_many_arguments)]
fn render_datashader(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
) -> Result<()> {
    let xs = j_f64_vec(val, "x")?;
    let ys = j_f64_vec(val, "y")?;
    if xs.len() != ys.len() || xs.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "datashader requires equal non-empty x & y arrays".into(),
        ));
    }
    let gw = val
        .get("grid_w")
        .and_then(JsonValue::as_u64)
        .unwrap_or(160)
        .clamp(16, 512) as usize;
    let gh = val
        .get("grid_h")
        .and_then(JsonValue::as_u64)
        .unwrap_or(110)
        .clamp(16, 512) as usize;
    let (xmin, xmax, xstep) = nice_range(
        xs.iter().copied().fold(f64::INFINITY, f64::min),
        xs.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        5,
    );
    let (ymin, ymax, ystep) = nice_range(
        ys.iter().copied().fold(f64::INFINITY, f64::min),
        ys.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        5,
    );
    let mut bins = vec![0u32; gw * gh];
    let xspan = (xmax - xmin).max(1e-9);
    let yspan = (ymax - ymin).max(1e-9);
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let ix = (((x - xmin) / xspan) * gw as f64)
            .floor()
            .clamp(0.0, (gw - 1) as f64) as usize;
        let iy = (((ymax - y) / yspan) * gh as f64)
            .floor()
            .clamp(0.0, (gh - 1) as f64) as usize;
        bins[iy * gw + ix] = bins[iy * gw + ix].saturating_add(1);
    }
    let max_c = bins.iter().copied().max().unwrap_or(1) as f64;
    let log_max = (1.0 + max_c).ln().max(1e-9);
    let mut rgb = vec![255u8; gw * gh * 3];
    for (idx, &c) in bins.iter().enumerate() {
        if c > 0 {
            let t = (1.0 + c as f64).ln() / log_max;
            let (r, g, b) = viridis_rgb(t);
            rgb[idx * 3] = r;
            rgb[idx * 3 + 1] = g;
            rgb[idx * 3 + 2] = b;
        }
    }
    let b64 = encode_rgb_png_base64(&rgb, gw, gh);
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, false, None, theme, false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    // Pure-vector run-length merged fallback cells (renders crisply in native SVG->PDF/PNG engine!)
    let vgw = gw.min(96);
    let vgh = gh.min(68);
    let cw = pw / vgw as f64;
    let ch = ph / vgh as f64;
    out.push_str("  <g id=\"datashader-vector-cells\">\n");
    for vy in 0..vgh {
        let sy0 = (vy * gh) / vgh;
        let sy1 = (((vy + 1) * gh) / vgh).max(sy0 + 1).min(gh);
        let mut vx = 0usize;
        while vx < vgw {
            let sx0 = (vx * gw) / vgw;
            let sx1 = (((vx + 1) * gw) / vgw).max(sx0 + 1).min(gw);
            let mut cmax = 0u32;
            for yy in sy0..sy1 {
                for xx in sx0..sx1 {
                    cmax = cmax.max(bins[yy * gw + xx]);
                }
            }
            if cmax == 0 {
                vx += 1;
                continue;
            }
            let bucket = ((((1.0 + cmax as f64).ln() / log_max) * 24.0).round() as u32).min(24);
            let mut end_x = vx + 1;
            while end_x < vgw {
                let ex0 = (end_x * gw) / vgw;
                let ex1 = (((end_x + 1) * gw) / vgw).max(ex0 + 1).min(gw);
                let mut ec = 0u32;
                for yy in sy0..sy1 {
                    for xx in ex0..ex1 {
                        ec = ec.max(bins[yy * gw + xx]);
                    }
                }
                if ec == 0 {
                    break;
                }
                let eb = ((((1.0 + ec as f64).ln() / log_max) * 24.0).round() as u32).min(24);
                if eb != bucket {
                    break;
                }
                end_x += 1;
            }
            let col = viridis_hex(bucket as f64 / 24.0);
            let rx = ml + vx as f64 * cw;
            let ry = mt + vy as f64 * ch;
            let rw = (end_x - vx) as f64 * cw + 0.25;
            out.push_str(&format!(
                r#"    <rect x="{rx:.1}" y="{ry:.1}" width="{rw:.1}" height="{:.1}" fill="{col}"/>"#,
                ch + 0.25
            ));
            out.push('\n');
            vx = end_x;
        }
    }
    out.push_str("  </g>\n");
    out.push_str(&format!(
        r#"  <image x="{ml:.1}" y="{mt:.1}" width="{pw:.1}" height="{ph:.1}" preserveAspectRatio="none" href="data:image/png;base64,{b64}"/>"#
    ));
    out.push('\n');
    draw_colorbar(out, ml + pw + 10.0, mt, ph, 0.0, max_c, "Density", theme);
    draw_overlays(
        out,
        val,
        ml,
        mt,
        pw,
        ph,
        xmin,
        xmax,
        ymin,
        ymax,
        false,
        false,
        None,
        theme,
        &OKABE_ITO_PALETTE,
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_hexbin(
    out: &mut String,
    val: &JsonValue,
    ml: f64,
    mt: f64,
    pw: f64,
    ph: f64,
    x_label: &str,
    y_label: &str,
    theme: &ThemeTokens,
) -> Result<()> {
    let xs = j_f64_vec(val, "x")?;
    let ys = j_f64_vec(val, "y")?;
    if xs.len() != ys.len() || xs.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "hexbin requires equal non-empty x & y arrays".into(),
        ));
    }
    let nx = val
        .get("gridsize")
        .and_then(JsonValue::as_u64)
        .unwrap_or(16)
        .clamp(4, 48) as usize;
    let (xmin, xmax, xstep) = nice_range(
        xs.iter().copied().fold(f64::INFINITY, f64::min),
        xs.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        5,
    );
    let (ymin, ymax, ystep) = nice_range(
        ys.iter().copied().fold(f64::INFINITY, f64::min),
        ys.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        5,
    );
    let r_hex = pw / (nx as f64 * 3.0_f64.sqrt());
    let dx = 3.0_f64.sqrt() * r_hex;
    let dy = 1.5 * r_hex;
    let mut counts: BTreeMap<(i32, i32), usize> = BTreeMap::new();
    for (&x, &y) in xs.iter().zip(ys.iter()) {
        let px = map_val(x, xmin, xmax, false) * pw;
        let py = (1.0 - map_val(y, ymin, ymax, false)) * ph;
        let row = (py / dy).round() as i32;
        let col =
            ((px - if row.rem_euclid(2) == 1 {
                dx * 0.5
            } else {
                0.0
            }) / dx)
                .round() as i32;
        *counts.entry((col, row)).or_insert(0) += 1;
    }
    let max_c = counts.values().copied().max().unwrap_or(1) as f64;
    draw_std_axes(
        out, ml, mt, pw, ph, x_label, y_label, ymin, ymax, ystep, false, None, theme, false,
    );
    draw_x_ticks(out, ml, mt + ph, pw, xmin, xmax, xstep, false, theme);
    for ((col, row), cnt) in counts {
        let cx = ml
            + col as f64 * dx
            + if row.rem_euclid(2) == 1 {
                dx * 0.5
            } else {
                0.0
            };
        let cy = mt + row as f64 * dy;
        let pts: Vec<String> = (0..6)
            .map(|k| {
                let a = (60.0 * k as f64 - 30.0).to_radians();
                format!("{:.1},{:.1}", cx + r_hex * a.cos(), cy + r_hex * a.sin())
            })
            .collect();
        let fill = viridis_hex((1.0 + cnt as f64).ln() / (1.0 + max_c).ln().max(1e-9));
        out.push_str(&format!(
            r#"  <polygon points="{}" fill="{fill}" stroke="{}" stroke-width="0.45"/>"#,
            pts.join(" "),
            theme.bg
        ));
        out.push('\n');
    }
    draw_colorbar(out, ml + pw + 10.0, mt, ph, 1.0, max_c, "Count", theme);
    draw_overlays(
        out,
        val,
        ml,
        mt,
        pw,
        ph,
        xmin,
        xmax,
        ymin,
        ymax,
        false,
        false,
        None,
        theme,
        &OKABE_ITO_PALETTE,
    );
    Ok(())
}

// ============================================================================
// 22. General Force-Directed Network Graph (Fruchterman-Reingold + Communities)
// ============================================================================
fn render_network(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let nodes_arr = val
        .get("nodes")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| HeyHoError::InvalidFormat("network requires 'nodes' array".into()))?;
    let edges_arr = val
        .get("edges")
        .and_then(JsonValue::as_array)
        .map(|s| s.to_vec())
        .unwrap_or_default();
    let n = nodes_arr.len().min(500);
    if n == 0 {
        return Err(HeyHoError::InvalidFormat("network has zero nodes".into()));
    }
    let mut id_map: HashMap<String, usize> = HashMap::new();
    let mut labels = Vec::with_capacity(n);
    let mut groups: Vec<Option<usize>> = Vec::with_capacity(n);
    for (i, nd) in nodes_arr.iter().take(n).enumerate() {
        let id = j_str(nd, "id").if_empty_then(|| format!("n{i}"));
        let lbl = j_str(nd, "label").if_empty_then(|| id.clone());
        let grp = nd
            .get("group")
            .and_then(JsonValue::as_u64)
            .map(|g| g as usize);
        id_map.insert(id, i);
        labels.push(lbl);
        groups.push(grp);
    }
    let mut edges: Vec<(usize, usize, f64)> = Vec::new();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    for e in &edges_arr {
        let s = j_str(e, "source").if_empty_then(|| j_str(e, "from"));
        let t = j_str(e, "target").if_empty_then(|| j_str(e, "to"));
        if let (Some(&si), Some(&ti)) = (id_map.get(&s), id_map.get(&t)) {
            if si != ti {
                let wt = j_f64(e, "weight", 1.0)?.clamp(0.2, 8.0);
                edges.push((si, ti, wt));
                adj[si].push(ti);
                adj[ti].push(si);
            }
        }
    }
    // Label-propagation community detection when explicit groups not provided
    let mut comm: Vec<usize> = (0..n).collect();
    for _ in 0..8 {
        for i in 0..n {
            if adj[i].is_empty() {
                continue;
            }
            let mut freq: BTreeMap<usize, usize> = BTreeMap::new();
            for &nb in &adj[i] {
                *freq.entry(comm[nb]).or_insert(0) += 1;
            }
            if let Some((&best, _)) = freq.iter().max_by_key(|(_, &c)| c) {
                comm[i] = best;
            }
        }
    }
    let mut uniq_c: HashMap<usize, usize> = HashMap::new();
    let final_group: Vec<usize> = (0..n)
        .map(|i| {
            groups[i].unwrap_or_else(|| {
                let next = uniq_c.len();
                *uniq_c.entry(comm[i]).or_insert(next)
            })
        })
        .collect();

    // Deterministic circular initialization + Fruchterman-Reingold force iterations
    let pad = 38.0;
    let gw = (w - 2.0 * pad).max(100.0);
    let gh = (h - mt - 2.0 * pad).max(80.0);
    let mut pos: Vec<(f64, f64)> = (0..n)
        .map(|i| {
            let a = 2.0 * PI * (i as f64 / n as f64);
            (
                gw * 0.5 + gw * 0.35 * a.cos(),
                gh * 0.5 + gh * 0.35 * a.sin(),
            )
        })
        .collect();
    let k = (gw * gh / n as f64).sqrt().max(12.0);
    let iters = if n > 120 { 35 } else { 70 };
    for iter in 0..iters {
        let temp = (gw.min(gh) * 0.14) * (1.0 - iter as f64 / iters as f64);
        let mut disp = vec![(0.0_f64, 0.0_f64); n];
        for i in 0..n {
            for j in (i + 1)..n {
                let dx = pos[i].0 - pos[j].0;
                let dy = pos[i].1 - pos[j].1;
                let dist = (dx * dx + dy * dy).sqrt().max(0.5);
                let f = (k * k) / dist;
                let fx = (dx / dist) * f;
                let fy = (dy / dist) * f;
                disp[i].0 += fx;
                disp[i].1 += fy;
                disp[j].0 -= fx;
                disp[j].1 -= fy;
            }
        }
        for &(s, t, wt) in &edges {
            let dx = pos[s].0 - pos[t].0;
            let dy = pos[s].1 - pos[t].1;
            let dist = (dx * dx + dy * dy).sqrt().max(0.5);
            let f = (dist * dist / k) * wt.sqrt();
            let fx = (dx / dist) * f;
            let fy = (dy / dist) * f;
            disp[s].0 -= fx;
            disp[s].1 -= fy;
            disp[t].0 += fx;
            disp[t].1 += fy;
        }
        // Gentle gravity toward center
        for i in 0..n {
            disp[i].0 += (gw * 0.5 - pos[i].0) * 0.08;
            disp[i].1 += (gh * 0.5 - pos[i].1) * 0.08;
            let d = (disp[i].0 * disp[i].0 + disp[i].1 * disp[i].1)
                .sqrt()
                .max(1e-6);
            let step = d.min(temp);
            pos[i].0 = (pos[i].0 + (disp[i].0 / d) * step).clamp(12.0, gw - 12.0);
            pos[i].1 = (pos[i].1 + (disp[i].1 / d) * step).clamp(12.0, gh - 12.0);
        }
    }

    for &(s, t, wt) in &edges {
        out.push_str(&format!(
            r#"  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-opacity="0.52" stroke-width="{:.1}"/>"#,
            pad + pos[s].0, mt + pad + pos[s].1, pad + pos[t].0, mt + pad + pos[t].1, theme.muted, (0.9 + wt * 0.45).min(4.0)
        ));
        out.push('\n');
    }
    for i in 0..n {
        let px = pad + pos[i].0;
        let py = mt + pad + pos[i].1;
        let rad = (5.0 + (adj[i].len() as f64).sqrt() * 2.4).min(15.0);
        let col = pal[final_group[i] % pal.len()];
        out.push_str(&format!(
            r#"  <circle cx="{px:.1}" cy="{py:.1}" r="{rad:.1}" fill="{col}" stroke="{}" stroke-width="1.2"/>
  <text x="{px:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" font-weight="600" fill="{}">{}</text>
"#,
            theme.bg, py - rad - 3.0, theme.text, format_math_svg(&labels[i])
        ));
    }
    Ok(())
}

// ============================================================================
// 23. Polar Coordinate Plot (Scatter / Line / Rose Bars)
// ============================================================================
fn render_polar(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let theta_deg = j_f64_vec(val, "theta")?;
    let radii = j_f64_vec(val, "r").or_else(|_| j_f64_vec(val, "values"))?;
    if theta_deg.len() != radii.len() || radii.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "polar requires equal non-empty 'theta' (deg) & 'r'".into(),
        ));
    }
    let cx = w * 0.5;
    let cy = mt + (h - mt) * 0.5;
    let r_max_px = (w.min(h - mt) * 0.37).max(40.0);
    let r_max = radii.iter().copied().fold(1e-6_f64, f64::max);

    for ring in 1..=4 {
        let rr = r_max_px * (ring as f64 / 4.0);
        out.push_str(&format!(
            r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="{rr:.1}" fill="none" stroke="{}" stroke-width="0.8" stroke-dasharray="3,2"/>"#,
            theme.grid
        ));
        out.push('\n');
    }
    for deg in (0..360).step_by(45) {
        let a = (deg as f64 - 90.0).to_radians();
        let (x2, y2) = (cx + r_max_px * a.cos(), cy + r_max_px * a.sin());
        let (lx, ly) = (
            cx + (r_max_px + 14.0) * a.cos(),
            cy + (r_max_px + 14.0) * a.sin(),
        );
        out.push_str(&format!(
            r#"  <line x1="{cx:.1}" y1="{cy:.1}" x2="{x2:.1}" y2="{y2:.1}" stroke="{}" stroke-width="0.7"/>
  <text x="{lx:.1}" y="{:.1}" text-anchor="middle" font-size="8.5" fill="{}">{deg}°</text>
"#,
            theme.grid, ly + 3.0, theme.muted
        ));
    }
    let mode = j_str(val, "mode").to_ascii_lowercase();
    let mut pts = Vec::new();
    for (i, (&deg, &rv)) in theta_deg.iter().zip(radii.iter()).enumerate() {
        let a = (deg - 90.0).to_radians();
        let rr = (rv.max(0.0) / r_max) * r_max_px;
        let (px, py) = (cx + rr * a.cos(), cy + rr * a.sin());
        pts.push(format!("{px:.1},{py:.1}"));
        if mode == "rose" || mode == "bar" {
            let half = (PI / radii.len().max(4) as f64) * 0.78;
            let (a1, a2) = (a - half, a + half);
            out.push_str(&format!(
                r#"  <path d="M {cx:.1} {cy:.1} L {:.1} {:.1} A {rr:.1} {rr:.1} 0 0 1 {:.1} {:.1} Z" fill="{}" fill-opacity="0.75" stroke="{}" stroke-width="0.8"/>"#,
                cx + rr * a1.cos(), cy + rr * a1.sin(), cx + rr * a2.cos(), cy + rr * a2.sin(), pal[i % pal.len()], theme.bg
            ));
            out.push('\n');
        } else {
            out.push_str(&format!(
                r#"  <circle cx="{px:.1}" cy="{py:.1}" r="3.6" fill="{}"/>"#,
                pal[0]
            ));
            out.push('\n');
        }
    }
    if mode != "rose" && mode != "bar" && mode != "scatter" && pts.len() >= 2 {
        out.push_str(&format!(
            r#"  <polyline fill="none" stroke="{}" stroke-width="2.0" points="{}"/>"#,
            pal[0],
            pts.join(" ")
        ));
        out.push('\n');
    }
    Ok(())
}

// ============================================================================
// 24. Genomic Circos Ideogram (+ Tracks + Quadratic-Bezier SV Chords!)
// ============================================================================
fn render_circos(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    // Parse chromosomes or default to human GRCh38 chr1-chr22 + chrX + chrY (Mb)
    let mut chroms: Vec<(String, f64)> = Vec::new();
    if let Some(arr) = val.get("chromosomes").and_then(JsonValue::as_array) {
        for c in arr {
            let name = j_str(c, "name").if_empty_then(|| j_str(c, "chr"));
            let len = j_f64(c, "length", 100.0)?;
            if !name.is_empty() && len > 0.0 {
                chroms.push((name, len));
            }
        }
    }
    if chroms.is_empty() {
        chroms = vec![
            ("chr1", 248.96),
            ("chr2", 242.19),
            ("chr3", 198.30),
            ("chr4", 190.21),
            ("chr5", 181.54),
            ("chr6", 170.81),
            ("chr7", 159.35),
            ("chr8", 145.14),
            ("chr9", 138.39),
            ("chr10", 133.80),
            ("chr11", 135.09),
            ("chr12", 133.28),
            ("chr13", 114.36),
            ("chr14", 107.04),
            ("chr15", 101.99),
            ("chr16", 90.34),
            ("chr17", 83.26),
            ("chr18", 80.37),
            ("chr19", 58.62),
            ("chr20", 64.44),
            ("chr21", 46.71),
            ("chr22", 50.82),
            ("chrX", 156.04),
            ("chrY", 57.23),
        ]
        .into_iter()
        .map(|(n, l)| (n.to_string(), l))
        .collect();
    }
    let cx = w * 0.5;
    let cy = mt + (h - mt) * 0.5;
    let r_outer = (w.min(h - mt) * 0.40).max(60.0);
    let r_inner = r_outer * 0.88;
    let r_track = r_outer * 0.74;
    let r_chord = r_outer * 0.68;

    let gap_rad = 0.018_f64;
    let total_gap = gap_rad * chroms.len() as f64;
    let total_len: f64 = chroms.iter().map(|c| c.1).sum();
    let avail_rad = (2.0 * PI - total_gap).max(1.0);

    let mut chr_arc: HashMap<String, (f64, f64, f64, usize)> = HashMap::new();
    let mut ang = -PI / 2.0;
    for (ci, (name, len)) in chroms.iter().enumerate() {
        let sweep = (*len / total_len) * avail_rad;
        let a1 = ang;
        let a2 = ang + sweep;
        let large = if sweep > PI { 1 } else { 0 };
        let col = pal[ci % pal.len()];
        let (ox1, oy1) = (cx + r_outer * a1.cos(), cy + r_outer * a1.sin());
        let (ox2, oy2) = (cx + r_outer * a2.cos(), cy + r_outer * a2.sin());
        let (ix2, iy2) = (cx + r_inner * a2.cos(), cy + r_inner * a2.sin());
        let (ix1, iy1) = (cx + r_inner * a1.cos(), cy + r_inner * a1.sin());
        out.push_str(&format!(
            r#"  <path d="M {ox1:.1} {oy1:.1} A {r_outer:.1} {r_outer:.1} 0 {large} 1 {ox2:.1} {oy2:.1} L {ix2:.1} {iy2:.1} A {r_inner:.1} {r_inner:.1} 0 {large} 0 {ix1:.1} {iy1:.1} Z" fill="{col}" stroke="{}" stroke-width="0.8"/>"#,
            theme.bg
        ));
        out.push('\n');
        let amid = (a1 + a2) * 0.5;
        let (lx, ly) = (
            cx + (r_outer + 12.0) * amid.cos(),
            cy + (r_outer + 12.0) * amid.sin(),
        );
        out.push_str(&format!(
            r#"  <text x="{lx:.1}" y="{:.1}" text-anchor="middle" font-size="8" font-weight="600" fill="{}">{}</text>"#,
            ly + 3.0, theme.text, xml_escape(name)
        ));
        out.push('\n');
        chr_arc.insert(name.clone(), (a1, sweep, *len, ci));
        ang = a2 + gap_rad;
    }

    // Optional inner track ring (`track: [{chr, pos, value}]`)
    out.push_str(&format!(
        r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="{r_track:.1}" fill="none" stroke="{}" stroke-width="0.7" stroke-dasharray="2,2"/>"#,
        theme.grid
    ));
    out.push('\n');
    if let Some(track) = val.get("track").and_then(JsonValue::as_array) {
        let max_v = track
            .iter()
            .filter_map(|t| t.get("value").and_then(JsonValue::as_f64))
            .map(f64::abs)
            .fold(1.0_f64, f64::max);
        for t in track {
            let chr = j_str(t, "chr");
            let pos = j_f64(t, "pos", 0.0)?;
            let v = j_f64(t, "value", 0.0)?;
            if let Some(&(a1, sweep, len, _)) = chr_arc.get(&chr) {
                let a = a1 + (pos / len).clamp(0.0, 1.0) * sweep;
                let r_pt = r_track + (v / max_v).clamp(-1.0, 1.0) * (r_inner - r_track) * 0.72;
                let col = if v >= 0.0 { pal[0] } else { pal[3 % pal.len()] };
                out.push_str(&format!(
                    r#"  <circle cx="{:.1}" cy="{:.1}" r="2.6" fill="{col}"/>"#,
                    cx + r_pt * a.cos(),
                    cy + r_pt * a.sin()
                ));
                out.push('\n');
            }
        }
    }

    // Optional SV / translocation chord links (`links: [{chr1, pos1, chr2, pos2, color?}]`)
    if let Some(links) = val.get("links").and_then(JsonValue::as_array) {
        for (li, l) in links.iter().enumerate() {
            let c1 = j_str(l, "chr1");
            let c2 = j_str(l, "chr2");
            let p1 = j_f64(l, "pos1", 0.0)?;
            let p2 = j_f64(l, "pos2", 0.0)?;
            if let (Some(&(a1, s1, l1, _)), Some(&(a2, s2, l2, _))) =
                (chr_arc.get(&c1), chr_arc.get(&c2))
            {
                let ang1 = a1 + (p1 / l1).clamp(0.0, 1.0) * s1;
                let ang2 = a2 + (p2 / l2).clamp(0.0, 1.0) * s2;
                let (x1, y1) = (cx + r_chord * ang1.cos(), cy + r_chord * ang1.sin());
                let (x2, y2) = (cx + r_chord * ang2.cos(), cy + r_chord * ang2.sin());
                let col = l
                    .get("color")
                    .and_then(JsonValue::as_str)
                    .unwrap_or(pal[li % pal.len()]);
                out.push_str(&format!(
                    r#"  <path d="M {x1:.1} {y1:.1} Q {cx:.1} {cy:.1} {x2:.1} {y2:.1}" fill="none" stroke="{col}" stroke-opacity="0.65" stroke-width="1.7"/>"#
                ));
                out.push('\n');
            }
        }
    }
    Ok(())
}

// ============================================================================
// 25. Ternary Composition Simplex Plot (a + b + c = 1)
// ============================================================================
fn render_ternary(
    out: &mut String,
    val: &JsonValue,
    w: f64,
    h: f64,
    mt: f64,
    theme: &ThemeTokens,
    pal: &[&str],
) -> Result<()> {
    let pts = val
        .get("points")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "ternary requires 'points' [{a, b, c, group?, label?}]".into(),
            )
        })?;
    let a_lbl = j_str(val, "a_label").if_empty_then(|| "A".into());
    let b_lbl = j_str(val, "b_label").if_empty_then(|| "B".into());
    let c_lbl = j_str(val, "c_label").if_empty_then(|| "C".into());

    let side = ((w - 96.0).min((h - mt - 56.0) / 0.8660254)).max(100.0);
    let tri_h = side * 0.8660254;
    let cx = w * 0.5;
    let top_y = mt + (h - mt - tri_h) * 0.48;
    let va = (cx, top_y);
    let vb = (cx - side * 0.5, top_y + tri_h);
    let vc = (cx + side * 0.5, top_y + tri_h);

    let to_xy = |a: f64, b: f64, c: f64| -> (f64, f64) {
        let s = (a + b + c).max(1e-9);
        let (na, nb, nc) = (a / s, b / s, c / s);
        (
            na * va.0 + nb * vb.0 + nc * vc.0,
            na * va.1 + nb * vb.1 + nc * vc.1,
        )
    };

    // Internal 20% simplex gridlines
    for k in 1..5 {
        let f = k as f64 / 5.0;
        let pairs = [
            (to_xy(f, 1.0 - f, 0.0), to_xy(f, 0.0, 1.0 - f)),
            (to_xy(0.0, f, 1.0 - f), to_xy(1.0 - f, f, 0.0)),
            (to_xy(1.0 - f, 0.0, f), to_xy(0.0, 1.0 - f, f)),
        ];
        for (p1, p2) in pairs {
            out.push_str(&format!(
                r#"  <line x1="{:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="0.7" stroke-dasharray="3,2"/>"#,
                p1.0, p1.1, p2.0, p2.1, theme.grid
            ));
            out.push('\n');
        }
    }
    out.push_str(&format!(
        r#"  <polygon points="{:.1},{:.1} {:.1},{:.1} {:.1},{:.1}" fill="none" stroke="{}" stroke-width="1.6"/>
  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11" font-weight="700" fill="{}">{}</text>
  <text x="{:.1}" y="{:.1}" text-anchor="end" font-size="11" font-weight="700" fill="{}">{}</text>
  <text x="{:.1}" y="{:.1}" text-anchor="start" font-size="11" font-weight="700" fill="{}">{}</text>
"#,
        va.0, va.1, vb.0, vb.1, vc.0, vc.1, theme.spine,
        va.0, va.1 - 8.0, theme.text, format_math_svg(&a_lbl),
        vb.0 - 6.0, vb.1 + 14.0, theme.text, format_math_svg(&b_lbl),
        vc.0 + 6.0, vc.1 + 14.0, theme.text, format_math_svg(&c_lbl),
    ));

    let mut grp_map: HashMap<String, usize> = HashMap::new();
    let mut grp_order: Vec<(String, usize)> = Vec::new();
    for p in pts {
        let av = j_f64(p, "a", 0.0)?.max(0.0);
        let bv = j_f64(p, "b", 0.0)?.max(0.0);
        let cv = j_f64(p, "c", 0.0)?.max(0.0);
        let g = j_str(p, "group");
        let gi = if g.is_empty() {
            0
        } else if let Some(&idx) = grp_map.get(&g) {
            idx
        } else {
            let next = grp_map.len();
            grp_map.insert(g.clone(), next);
            grp_order.push((g, next));
            next
        };
        let (px, py) = to_xy(av, bv, cv);
        out.push_str(&format!(
            r#"  <circle cx="{px:.1}" cy="{py:.1}" r="4.2" fill="{}" fill-opacity="0.86" stroke="{}" stroke-width="0.7"/>"#,
            pal[gi % pal.len()], theme.bg
        ));
        out.push('\n');
    }
    if grp_order.len() > 1 {
        let lx = (w - 118.0).max(cx + side * 0.25);
        for (idx, (gname, gi)) in grp_order.iter().enumerate() {
            let ly = mt + 18.0 + idx as f64 * 16.0;
            out.push_str(&format!(
                r#"  <circle cx="{lx:.1}" cy="{ly:.1}" r="4.0" fill="{}"/>
  <text x="{:.1}" y="{:.1}" font-size="9.5" fill="{}">{}</text>
"#,
                pal[gi % pal.len()],
                lx + 9.0,
                ly + 3.2,
                theme.text,
                format_math_svg(gname)
            ));
        }
    }
    Ok(())
}

// ============================================================================
// 26. Native LaTeX TikZ / PGFPlots Code Generator
// ============================================================================
fn tex_escape_pgf(s: &str) -> String {
    s.replace('\\', r"\textbackslash{}")
        .replace('%', r"\%")
        .replace('&', r"\&")
        .replace('#', r"\#")
        .replace('_', r"\_")
}

/// Generates clean, compilable LaTeX `\begin{tikzpicture}\begin{axis}...\end{axis}\end{tikzpicture}`
/// PGFPlots source directly from any declarative chart JSON specification.
pub fn render_pgfplots_from_json(val: &JsonValue) -> Result<String> {
    let kind = j_str(val, "kind")
        .if_empty_then(|| j_str(val, "type"))
        .trim()
        .to_ascii_lowercase()
        .replace('-', "_");
    let title = tex_escape_pgf(&j_str(val, "title"));
    let xlabel = tex_escape_pgf(&j_str(val, "x_label").if_empty_then(|| j_str(val, "xlabel")));
    let ylabel = tex_escape_pgf(&j_str(val, "y_label").if_empty_then(|| j_str(val, "ylabel")));
    let log_x = val
        .get("log_x")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let log_y = val
        .get("log_y")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let pal = palette_colors(&j_str(val, "palette"));

    let mut out = String::new();
    out.push_str("% Generated natively by hey-ho VectorPlot PGFPlots exporter\n");
    out.push_str("\\begin{tikzpicture}\n");
    let mut opts = vec![
        "width=0.92\\linewidth".to_string(),
        "height=0.58\\linewidth".to_string(),
        "grid=major".to_string(),
        "grid style={dashed,gray!30}".to_string(),
        format!("title={{{title}}}"),
        format!("xlabel={{{xlabel}}}"),
        format!("ylabel={{{ylabel}}}"),
    ];
    if log_x {
        opts.push("xmode=log".into());
    }
    if log_y {
        opts.push("ymode=log".into());
    }
    let cats = j_str_vec(val, "categories");
    if matches!(kind.as_str(), "bar" | "grouped_bar" | "stacked_bar") {
        opts.push(if kind == "stacked_bar" {
            "ybar stacked".into()
        } else {
            "ybar".into()
        });
        if !cats.is_empty() {
            let sym: Vec<String> = cats.iter().map(|c| tex_escape_pgf(c)).collect();
            opts.push(format!("symbolic x coords={{{}}}", sym.join(",")));
            opts.push("xtick=data".into());
        }
    }
    out.push_str(&format!("\\begin{{axis}}[\n  {}\n]\n", opts.join(",\n  ")));

    if let Some(arr) = val.get("series").and_then(JsonValue::as_array) {
        for (si, s) in arr.iter().enumerate() {
            let name = tex_escape_pgf(&j_str(s, "name"));
            let ys = j_f64_vec(s, "y").or_else(|_| j_f64_vec(s, "values"))?;
            let xs =
                j_f64_vec(s, "x").unwrap_or_else(|_| (0..ys.len()).map(|i| i as f64).collect());
            let hex = pal[si % pal.len()].trim_start_matches('#');
            let style = if kind == "scatter" {
                format!(
                    "only marks, mark=*, color={{rgb,16:red,0x{};green,0x{};blue,0x{}}}",
                    &hex[0..2],
                    &hex[2..4],
                    &hex[4..6]
                )
            } else if matches!(kind.as_str(), "bar" | "grouped_bar" | "stacked_bar") {
                format!(
                    "fill={{rgb,16:red,0x{};green,0x{};blue,0x{}}}",
                    &hex[0..2],
                    &hex[2..4],
                    &hex[4..6]
                )
            } else {
                format!(
                    "thick, mark=*, color={{rgb,16:red,0x{};green,0x{};blue,0x{}}}",
                    &hex[0..2],
                    &hex[2..4],
                    &hex[4..6]
                )
            };
            let coords: Vec<String> = xs
                .iter()
                .zip(ys.iter())
                .enumerate()
                .map(|(i, (&x, &y))| {
                    if matches!(kind.as_str(), "bar" | "grouped_bar" | "stacked_bar")
                        && i < cats.len()
                    {
                        format!("({},{y})", tex_escape_pgf(&cats[i]))
                    } else {
                        format!("({x},{y})")
                    }
                })
                .collect();
            out.push_str(&format!(
                "  \\addplot[{style}] coordinates {{{}}};\n",
                coords.join(" ")
            ));
            if !name.is_empty() {
                out.push_str(&format!("  \\addlegendentry{{{name}}}\n"));
            }
        }
    } else if let Ok(ys) = j_f64_vec(val, "values") {
        let coords: Vec<String> = ys
            .iter()
            .enumerate()
            .map(|(i, &y)| {
                if i < cats.len() {
                    format!("({},{y})", tex_escape_pgf(&cats[i]))
                } else {
                    format!("({i},{y})")
                }
            })
            .collect();
        out.push_str(&format!(
            "  \\addplot coordinates {{{}}};\n",
            coords.join(" ")
        ));
    }
    out.push_str("\\end{axis}\n\\end{tikzpicture}\n");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charts::{parse_chart_spec_json, render_chart_input_spec};
    use crate::charts_interactive::render_interactive_html;
    use heyho_core::json::parse_json;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn renders_all_20_extended_scientific_chart_families_and_overlays() {
        let specs = [
            r#"{"kind":"horizontal_bar","title":"HBar","categories":["CANOES","CLAMMS","XHMM"],"values":[0.87,0.52,0.68],"palette":"nature"}"#,
            r#"{"kind":"area","title":"Area $\\log_2$","series":[{"name":"A","x":[1,2,3],"y":[2,5,4]}],"theme":"sepia"}"#,
            r#"{"kind":"stacked_area","title":"Stacked Area","series":[{"name":"DEL","x":[1,2,3],"y":[10,20,15]},{"name":"DUP","x":[1,2,3],"y":[5,8,12]}]}"#,
            r#"{"kind":"histogram","title":"Depth Dist","values":[28,31,34,35,36,40,42,45,48,50,51,55,60],"bins":6,"kde":true}"#,
            r#"{"kind":"violin","title":"Violin","groups":[{"label":"Ctrl","values":[1.1,1.3,1.5,1.6,1.8,2.0]},{"label":"Case","values":[2.2,2.4,2.7,2.9,3.1,3.5]}]}"#,
            r#"{"kind":"box_jitter","title":"BoxJitter","groups":[{"label":"A","values":[0.2,0.4,0.5,0.6,0.9]},{"label":"B","values":[0.5,0.7,0.8,0.85,0.95]}]}"#,
            r#"{"kind":"raincloud","title":"Raincloud","groups":[{"label":"AFR","values":[0.7,0.75,0.8,0.84,0.87]},{"label":"EUR","values":[0.65,0.71,0.75,0.79,0.83]}]}"#,
            r#"{"kind":"lollipop","title":"Lollipop","categories":["G1","G2","G3"],"values":[0.91,0.78,0.64]}"#,
            r#"{"kind":"dumbbell","title":"Dumbbell","rows":[{"label":"Linear->PG","start":0.74,"end":0.87},{"label":"1-Call->4-Call","start":0.68,"end":0.82}]}"#,
            r#"{"kind":"pie","title":"Pie","labels":["DEL","DUP","Biallelic"],"values":[58,37,5]}"#,
            r#"{"kind":"donut","title":"Donut","labels":["Tier1","Tier2","Tier3"],"values":[63,15,12]}"#,
            r#"{"kind":"kaplan_meier","title":"Survival","arms":[{"name":"High Risk","times":[1,2,4,6,8],"events":[1,0,1,1,0]},{"name":"Low Risk","times":[2,5,7,10,12],"events":[0,1,0,0,0]}]}"#,
            r#"{"kind":"bland_altman","title":"Agreement","method_a":[10.1,12.2,14.5,16.0,18.4],"method_b":[10.3,12.0,14.9,15.8,18.0]}"#,
            r#"{"kind":"upset","title":"Caller Intersections","sets":["CANOES","ExomeDepth","GATK","CNVkit"],"intersections":[{"members":[0,1,2,3],"size":42},{"members":[0,1,2],"size":18},{"members":[0,1],"size":11},{"members":[2],"size":9}]}"#,
            r#"{"kind":"sankey","title":"Attrition","links":[{"source":"Raw","target":"QC Pass","value":63},{"source":"Raw","target":"QC Fail","value":27},{"source":"QC Pass","target":"Pathogenic","value":19},{"source":"QC Pass","target":"Benign","value":44}]}"#,
            r#"{"kind":"manhattan","title":"CNV GWAS","points":[{"chr":"1","pos":10,"pval":1e-2},{"chr":"1","pos":50,"pval":1e-9,"label":"1q21.1"},{"chr":"2","pos":20,"pval":1e-6,"label":"NRXN1"},{"chr":"22","pos":18,"pval":1e-11,"label":"22q11.2"}]}"#,
            r#"{"kind":"qq","title":"Q-Q Plot","pvals":[0.8,0.5,0.2,0.05,0.01,0.001,1e-6]}"#,
            r#"{"kind":"waterfall","title":"FP Reduction","bars":[{"label":"Union","delta":100},{"label":"k>=2","delta":-62},{"label":"CatBoost","delta":-31},{"label":"Final","delta":7,"is_total":true}]}"#,
            r#"{"kind":"radar","title":"Caller Radar","axes":["Recall","Precision","F2","MCC","Speed"],"series":[{"name":"Ensemble","values":[0.93,0.64,0.85,0.77,0.88]},{"name":"DRAGEN","values":[0.97,0.14,0.45,0.37,0.95]}]}"#,
            r#"{"kind":"treemap","title":"TCO Breakdown","items":[{"label":"Compute","value":45},{"label":"Storage","value":25},{"label":"Egress","value":20},{"label":"Admin","value":10}]}"#,
            r#"{"kind":"candlestick","title":"Depth Envelope","candles":[{"label":"W1","open":32,"high":45,"low":28,"close":41},{"label":"W2","open":41,"high":50,"low":35,"close":38}]}"#,
            r#"{"kind":"faceted","title":"Cohort Facets","cols":2,"facets":[{"title":"DDD-UK","x":[1,2,3],"y":[0.7,0.82,0.91]},{"title":"1KGP-AFR","x":[1,2,3],"y":[0.75,0.84,0.94]}]}"#,
            r#"{"kind":"bar","title":"Broken + Dual-Y + Brackets ($\\alpha=0.05$)","categories":["CatBoost","C150","Union"],"values":[2624,3419,7382161],"broken_y":[10000,7000000],"secondary_y":{"name":"Recall","values":[0.76,0.89,0.99]},"secondary_y_label":"Recall","significance_brackets":[{"x1":0,"x2":1,"y":8500,"label":"*** p < 0.001"}],"reference_lines":[{"axis":"y","value":5000,"label":"Budget"}],"annotations":[{"x":0.5,"y":4000,"text":"Sweet spot"}],"journal_preset":"nature_double","palette":"bioinformatics"}"#,
            r#"{"kind":"line","title":"Log Scales","log_x":true,"log_y":true,"series":[{"name":"Scaling","x":[1,10,100,1000],"y":[2,18,175,1900]}],"theme":"dark"}"#,
            r#"{"kind":"multipanel","title":"Asymmetric GridSpec","cols":2,"width_ratios":[1.6,1.0],"height_ratios":[1.0,1.2],"panels":[{"kind":"bar","title":"Top Span","colspan":2,"categories":["A","B"],"values":[1,2]},{"kind":"lollipop","title":"Left","categories":["X","Y"],"values":[3,4]},{"kind":"donut","title":"Right","labels":["P","N"],"values":[60,40]}]}"#,
        ];
        for (i, raw) in specs.iter().enumerate() {
            let parsed = parse_chart_spec_json(raw).unwrap_or_else(|e| panic!("parse #{i}: {e}"));
            let svg =
                render_chart_input_spec(&parsed).unwrap_or_else(|e| panic!("render #{i}: {e}"));
            validate_well_formed_xml(&svg).unwrap_or_else(|e| panic!("xml #{i}: {e}"));
        }
    }

    #[test]
    fn renders_3d_geo_datashader_hexbin_network_polar_circos_ternary_pgfplots_and_html5() {
        // 1. 3D Scatter + Surface + Wireframe
        let s3d = r#"{"kind":"scatter3d","title":"3D PCA","x":[1,2,3,4,5],"y":[2,1,4,3,5],"z":[0.2,0.5,0.8,0.4,0.95],"z_label":"PC3"}"#;
        let surf3d = r#"{"kind":"surface3d","title":"Surface","z":[[0.1,0.4,0.2],[0.3,0.9,0.5],[0.2,0.6,0.3]]}"#;
        let wire3d = r#"{"kind":"wireframe3d","title":"Wire","z":[[0,1,0],[1,2,1],[0,1,0]]}"#;
        // 2. Geospatial (Equirectangular, Robinson, Orthographic globe + Choropleth + points)
        let geo1 = r#"{"kind":"choropleth","title":"Cohort Coverage","projection":"robinson","values":{"ZAF":95,"KEN":72,"NGA":68,"EU":88,"NA":82},"points":[{"lon":28.04,"lat":-26.20,"label":"Wits"}]}"#;
        let geo2 = r#"{"kind":"geo_map","title":"Africa Globe","projection":"orthographic","values":{"AF":85,"ZAF":98}}"#;
        // 3. Big-data Datashader (50,000 points rasterized in pure Rust!) + Hexbin
        let xs: Vec<String> = (0..50_000)
            .map(|i| format!("{:.3}", ((i * 7919) % 1000) as f64 / 100.0))
            .collect();
        let ys: Vec<String> = (0..50_000)
            .map(|i| format!("{:.3}", ((i * 6271) % 1000) as f64 / 100.0))
            .collect();
        let ds_json = format!(
            r#"{{"kind":"datashader","title":"50k Probe Density","x":[{}],"y":[{}],"grid_w":80,"grid_h":60}}"#,
            xs.join(","),
            ys.join(",")
        );
        let hex = r#"{"kind":"hexbin","title":"Hexbin","x":[1,1.1,1.2,2,2.1,3,3.5,4,4.2],"y":[2,2.1,1.9,3,3.2,2.5,4,4.1,3.9],"gridsize":8}"#;
        // 4. Force-directed network graph
        let net = r#"{"kind":"network","title":"Gene Network","nodes":[{"id":"SHANK3"},{"id":"NRXN1"},{"id":"CHD8"},{"id":"MECP2"},{"id":"SCN1A"}],"edges":[{"source":"SHANK3","target":"NRXN1","weight":2},{"source":"SHANK3","target":"CHD8"},{"source":"MECP2","target":"SCN1A"}]}"#;
        // 5. Polar + Genomic Circos + Ternary
        let polar = r#"{"kind":"polar","title":"Polar Rose","mode":"rose","theta":[0,45,90,135,180,225,270,315],"r":[3,5,8,4,6,2,7,5]}"#;
        let circos = r#"{"kind":"circos","title":"GRCh38 CNV Circos","track":[{"chr":"chr1","pos":120,"value":0.8},{"chr":"chr22","pos":20,"value":-0.9}],"links":[{"chr1":"chr1","pos1":120,"chr2":"chr22","pos2":20}]}"#;
        let ternary = r#"{"kind":"ternary","title":"Ancestry Proportions","a_label":"AFR","b_label":"EUR","c_label":"SAS","points":[{"a":0.85,"b":0.10,"c":0.05,"group":"DDD-Africa"},{"a":0.05,"b":0.90,"c":0.05,"group":"DDD-UK"}]}"#;

        for (i, raw) in [
            s3d,
            surf3d,
            wire3d,
            geo1,
            geo2,
            ds_json.as_str(),
            hex,
            net,
            polar,
            circos,
            ternary,
        ]
        .iter()
        .enumerate()
        {
            let parsed =
                parse_chart_spec_json(raw).unwrap_or_else(|e| panic!("adv parse #{i}: {e}"));
            let svg =
                render_chart_input_spec(&parsed).unwrap_or_else(|e| panic!("adv render #{i}: {e}"));
            validate_well_formed_xml(&svg).unwrap_or_else(|e| panic!("adv xml #{i}: {e}"));
            if i == 5 {
                assert!(
                    svg.contains("data:image/png;base64,"),
                    "datashader must embed lossless PNG"
                );
            }
        }

        // 6. PGFPlots LaTeX export
        let bar_val = parse_json(r#"{"kind":"grouped_bar","title":"Recall vs Precision","categories":["C1","C2"],"series":[{"name":"Recall","y":[0.91,0.95]}]}"#).unwrap();
        let pgf = render_pgfplots_from_json(&bar_val).unwrap();
        assert!(pgf.contains("\\begin{tikzpicture}") && pgf.contains("\\addplot"));

        // 7. Interactive zero-CDN HTML5 with XSS resistance + 3D orbit + animation frames
        let anim_val = parse_json(
            r#"{"kind":"scatter3d","title":"</script><script>alert(1)</script>","x":[1,2,3],"y":[2,3,1],"z":[3,1,2],"frames":[{"kind":"bar","title":"F1","categories":["A"],"values":[1]},{"kind":"bar","title":"F2","categories":["A"],"values":[2]}]}"#,
        ).unwrap();
        let svg3 = render_extended_chart_value(&anim_val).unwrap();
        let html = render_interactive_html(&anim_val, &svg3).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("vp3dCanvas"));
        assert!(html.contains("frameSlider"));
        assert!(
            !html.contains("<script>alert(1)</script>"),
            "XSS breakout blocked"
        );
        assert!(
            !html.contains("<script src=") && !html.contains("https://"),
            "strictly zero CDN"
        );
    }

    #[test]
    fn universal_cross_chart_pipeline_scales_overlays_encodings_inset_and_a11y() {
        // 1. Symlog + SI/Percent formatters + confidence band + OLS trendline + shaded region + diagonal ref + auto-repelled annotations + inset_zoom + subtitle/footnote + ARIA + transparent
        let spec_uni = r#"{
            "kind": "line",
            "title": "Universal Pipeline Validation ($\\Delta$ MCC)",
            "subtitle": "Symlog, confidence bands, OLS trendline, repelled annotations, inset zoom",
            "footnote": "Source: Verified benchmark ledger (zero fabrication).",
            "alt": "Multi-layer scientific line plot with inset magnifier",
            "transparent": true,
            "x_scale": "linear",
            "y_scale": "symlog",
            "linthresh": 0.5,
            "x_tick_format": "si",
            "y_tick_format": "sci",
            "legend_position": "top",
            "series": [
                {"name": "Pangenome", "x": [1000, 2000, 3000, 4000, 5000], "y": [-1.2, 0.0, 1.5, 4.2, 12.0], "yerr_low": [0.2, 0.1, 0.3, 0.4, 1.0], "yerr_high": [0.3, 0.2, 0.5, 0.6, 1.5], "linestyle": "dashed", "marker": "diamond"},
                {"name": "Linear", "x": [1000, 2000, 3000, 4000, 5000], "y": [-1.5, -0.2, 0.9, 2.8, 7.5], "linestyle": "dotted", "marker": "triangle"}
            ],
            "confidence_bands": [{"x": [1000, 2000, 3000, 4000, 5000], "y_low": [-1.5, -0.3, 1.0, 3.5, 10.0], "y_high": [-0.9, 0.3, 2.0, 5.0, 14.0]}],
            "shaded_regions": [{"axis": "y", "min": 1.0, "max": 10.0, "label": "Target Zone"}],
            "reference_lines": [{"axis": "y", "value": 0.0, "label": "Baseline"}, {"axis": "diag", "slope": 0.002, "intercept": -1.0, "label": "Ref"}],
            "trendline": true,
            "n_badges": [{"x": 1000, "y": -1.2, "n": 90}, {"x": 5000, "y": 12.0, "n": 505}],
            "annotations": [
                {"x": 3000, "y": 1.5, "text": "Inflection A"},
                {"x": 3050, "y": 1.6, "text": "Inflection B (repelled)"}
            ],
            "inset_zoom": {"x_range": [2000, 4000], "y_range": [0.0, 5.0], "box": [0.55, 0.08, 0.40, 0.38], "title": "Zoom"}
        }"#;
        let p1 = parse_chart_spec_json(spec_uni).unwrap();
        let svg1 = render_chart_input_spec(&p1).unwrap();
        validate_well_formed_xml(&svg1).unwrap();
        assert!(
            svg1.contains(r#"role="img""#)
                && svg1.contains("<title id=\"vp-title\">")
                && svg1.contains("<desc id=\"vp-desc\">")
        );
        assert!(
            !svg1.contains(r##"<rect width="620" height="380" fill="#FFFFFF"/>"##),
            "transparent must omit opaque backdrop"
        );
        assert!(
            svg1.contains("Target Zone")
                && svg1.contains("n=90")
                && svg1.contains("R² =")
                && svg1.contains("Zoom")
        );
        assert!(svg1.contains("Inflection A") && svg1.contains("Inflection B"));

        // 2. Datetime + Logit + Hatch bars + Percent tick format + Violin with universal overlays
        let spec_dt = r#"{
            "kind": "line",
            "title": "Longitudinal Diagnostic Yield",
            "x_scale": "datetime",
            "y_scale": "logit",
            "y_tick_format": "percent",
            "series": [{"name": "Yield", "x": ["2025-01-15", "2025-06-15", "2026-01-15"], "y": [0.18, 0.42, 0.78]}]
        }"#;
        let svg_dt = render_chart_input_spec(&parse_chart_spec_json(spec_dt).unwrap()).unwrap();
        validate_well_formed_xml(&svg_dt).unwrap();
        assert!(svg_dt.contains("2025-01-15") && svg_dt.contains('%'));

        let spec_hatch = r#"{
            "kind": "bar",
            "title": "Print-Safe Hatched Bars",
            "categories": ["DEL", "DUP", "Biallelic"],
            "values": [0.88, 0.74, 0.91],
            "hatches": ["/", "\\", "x"],
            "y_tick_format": "percent",
            "n_badges": ["n=90", "n=40", "n=505"]
        }"#;
        let svg_h = render_chart_input_spec(&parse_chart_spec_json(spec_hatch).unwrap()).unwrap();
        validate_well_formed_xml(&svg_h).unwrap();
        assert!(
            svg_h.contains(r#"data-hatch="hh-hatch-slash""#)
                && svg_h.contains("<pattern id=\"hh-hatch-slash\"")
        );

        let spec_violin_ov = r#"{
            "kind": "violin",
            "title": "Violin + Universal Overlays",
            "groups": [{"label": "A", "values": [0.6, 0.7, 0.75, 0.8]}, {"label": "B", "values": [0.82, 0.88, 0.91, 0.95]}],
            "shaded_regions": [{"axis": "y", "min": 0.85, "max": 1.0, "label": "Clinical Target"}],
            "significance_brackets": [{"x1": 0, "x2": 1, "y": 0.97, "label": "p < 0.001 ***"}],
            "n_badges": ["n=59", "n=59"]
        }"#;
        let svg_v =
            render_chart_input_spec(&parse_chart_spec_json(spec_violin_ov).unwrap()).unwrap();
        validate_well_formed_xml(&svg_v).unwrap();
        assert!(
            svg_v.contains("Clinical Target")
                && svg_v.contains("p &lt; 0.001 ***")
                && svg_v.contains("n=59")
        );
    }
}
