//! Pure-Rust Interactive SVG Figure Annotator with 7 MIT-licensed scientific stencils.
//!
//! Features:
//! - Optional base SVG loading (extracts width/height/viewBox and wraps inner SVG cleanly)
//! - Arrows (with vector `<marker>` arrowheads), cubic Bézier curves, XML-escaped text labels
//! - `A/B/C/D` publication panel badges, rectangles, ellipses, and calibrated scale bars
//! - Snap-to-grid, multi-item alignment (`Left`/`CenterX`/`Right`/`Top`/`CenterY`/`Bottom`), and `<g>` grouping
//! - All 7 MIT scientific stencils: `dna_helix`, `chromosome`, `cell`, `pipeline_node`,
//!   `database`, `cohort_icon`, `microscope`.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::xml::{extract_attr, validate_well_formed_xml, xml_escape};
use std::collections::{BTreeMap, HashSet};

/// All 7 built-in MIT-licensed scientific vector stencils.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScientificStencil {
    DnaHelix,
    Chromosome,
    Cell,
    PipelineNode,
    Database,
    CohortIcon,
    Microscope,
}

impl ScientificStencil {
    /// Parses a stencil identifier string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "dna_helix" | "dna" | "helix" => Some(Self::DnaHelix),
            "chromosome" | "chr" => Some(Self::Chromosome),
            "cell" => Some(Self::Cell),
            "pipeline_node" | "pipeline" | "node" => Some(Self::PipelineNode),
            "database" | "db" | "sqlite" => Some(Self::Database),
            "cohort_icon" | "cohort" | "patients" => Some(Self::CohortIcon),
            "microscope" | "scope" => Some(Self::Microscope),
            _ => None,
        }
    }

    /// Canonical snake_case name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DnaHelix => "dna_helix",
            Self::Chromosome => "chromosome",
            Self::Cell => "cell",
            Self::PipelineNode => "pipeline_node",
            Self::Database => "database",
            Self::CohortIcon => "cohort_icon",
            Self::Microscope => "microscope",
        }
    }

    /// All 7 stencils in canonical order.
    #[must_use]
    pub fn all() -> [Self; 7] {
        [
            Self::DnaHelix,
            Self::Chromosome,
            Self::Cell,
            Self::PipelineNode,
            Self::Database,
            Self::CohortIcon,
            Self::Microscope,
        ]
    }
}

/// Alignment axis for multi-item layout alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignAxis {
    Left,
    CenterX,
    Right,
    Top,
    CenterY,
    Bottom,
}

/// One vector annotation item placed on an [`SvgCanvas`].
#[derive(Clone, Debug, PartialEq)]
pub enum AnnotationItem {
    Arrow {
        id: String,
        x1: f64,
        y1: f64,
        x2: f64,
        y2: f64,
        color: String,
        stroke_width: f64,
        label: Option<String>,
    },
    CubicBezier {
        id: String,
        x0: f64,
        y0: f64,
        cx1: f64,
        cy1: f64,
        cx2: f64,
        cy2: f64,
        x1: f64,
        y1: f64,
        color: String,
        stroke_width: f64,
        dashed: bool,
        arrow_end: bool,
    },
    TextLabel {
        id: String,
        x: f64,
        y: f64,
        text: String,
        font_size: f64,
        color: String,
        bold: bool,
    },
    PanelBadge {
        id: String,
        letter: char,
        x: f64,
        y: f64,
        size: f64,
        bg_color: String,
        fg_color: String,
    },
    Rect {
        id: String,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
        stroke: String,
        fill: String,
        rx: f64,
    },
    Ellipse {
        id: String,
        cx: f64,
        cy: f64,
        rx: f64,
        ry: f64,
        stroke: String,
        fill: String,
    },
    ScaleBar {
        id: String,
        x: f64,
        y: f64,
        length_px: f64,
        label: String,
        color: String,
    },
    Stencil {
        id: String,
        kind: ScientificStencil,
        x: f64,
        y: f64,
        scale: f64,
        color: String,
    },
}

impl AnnotationItem {
    #[must_use]
    pub fn id(&self) -> &str {
        match self {
            Self::Arrow { id, .. }
            | Self::CubicBezier { id, .. }
            | Self::TextLabel { id, .. }
            | Self::PanelBadge { id, .. }
            | Self::Rect { id, .. }
            | Self::Ellipse { id, .. }
            | Self::ScaleBar { id, .. }
            | Self::Stencil { id, .. } => id,
        }
    }

    /// Bounding box `(min_x, min_y, max_x, max_y)` for alignment & layout operations.
    #[must_use]
    pub fn bounds(&self) -> (f64, f64, f64, f64) {
        match self {
            Self::Arrow { x1, y1, x2, y2, .. } => (x1.min(*x2), y1.min(*y2), x1.max(*x2), y1.max(*y2)),
            Self::CubicBezier { x0, y0, x1, y1, .. } => {
                (x0.min(*x1), y0.min(*y1), x0.max(*x1), y0.max(*y1))
            }
            Self::TextLabel { x, y, text, font_size, .. } => {
                (
                    *x,
                    *y - *font_size,
                    *x + text.chars().count() as f64 * font_size * 0.6,
                    *y,
                )
            }
            Self::PanelBadge { x, y, size, .. } => (*x, *y, *x + *size, *y + *size),
            Self::Rect { x, y, width, height, .. } => (*x, *y, *x + *width, *y + *height),
            Self::Ellipse { cx, cy, rx, ry, .. } => (*cx - *rx, *cy - *ry, *cx + *rx, *cy + *ry),
            Self::ScaleBar { x, y, length_px, .. } => (*x, *y - 6.0, *x + *length_px, *y + 18.0),
            Self::Stencil { x, y, scale, .. } => (*x, *y, *x + 64.0 * *scale, *y + 64.0 * *scale),
        }
    }

    /// Translates the annotation item by `(dx, dy)`.
    pub fn translate(&mut self, dx: f64, dy: f64) {
        match self {
            Self::Arrow { x1, y1, x2, y2, .. } => {
                *x1 += dx;
                *y1 += dy;
                *x2 += dx;
                *y2 += dy;
            }
            Self::CubicBezier {
                x0, y0, cx1, cy1, cx2, cy2, x1, y1, ..
            } => {
                *x0 += dx;
                *y0 += dy;
                *cx1 += dx;
                *cy1 += dy;
                *cx2 += dx;
                *cy2 += dy;
                *x1 += dx;
                *y1 += dy;
            }
            Self::TextLabel { x, y, .. }
            | Self::PanelBadge { x, y, .. }
            | Self::Rect { x, y, .. }
            | Self::ScaleBar { x, y, .. }
            | Self::Stencil { x, y, .. } => {
                *x += dx;
                *y += dy;
            }
            Self::Ellipse { cx, cy, .. } => {
                *cx += dx;
                *cy += dy;
            }
        }
    }
}

/// Interactive SVG Figure Annotation Canvas.
#[derive(Clone, Debug)]
pub struct SvgCanvas {
    pub width: f64,
    pub height: f64,
    pub background: String,
    pub grid_size: f64,
    pub snap_to_grid: bool,
    pub base_svg_inner: Option<String>,
    pub items: Vec<AnnotationItem>,
    pub groups: BTreeMap<String, Vec<String>>,
}

impl Default for SvgCanvas {
    fn default() -> Self {
        Self::new(640.0, 400.0)
    }
}

impl SvgCanvas {
    /// Creates a clean white vector annotation canvas.
    #[must_use]
    pub fn new(width: f64, height: f64) -> Self {
        let w = if width.is_finite() { width.max(64.0) } else { 640.0 };
        let h = if height.is_finite() { height.max(64.0) } else { 400.0 };
        Self {
            width: w,
            height: h,
            background: "#ffffff".to_string(),
            grid_size: 10.0,
            snap_to_grid: false,
            base_svg_inner: None,
            items: Vec::new(),
            groups: BTreeMap::new(),
        }
    }

    /// Loads an existing base `<svg>` document so annotations overlay cleanly on top of it.
    ///
    /// Validates well-formed XML, prevents slice-inversion panics on malformed tags,
    /// strips active XSS vectors (`<script>`, `<foreignObject>`, `on*`, `javascript:`,
    /// external `<image>`/`<use>` hrefs), and preserves non-zero `viewBox` origins.
    pub fn from_base_svg(svg_xml: &str) -> Result<Self> {
        let lower_xml = svg_xml.to_ascii_lowercase();
        if lower_xml.contains("<!doctype") || lower_xml.contains("<!entity") {
            return Err(HeyHoError::SecurityViolation(
                "DOCTYPE/ENTITY declarations are forbidden in base SVG input".into(),
            ));
        }
        let Some(svg_start) = svg_xml.find("<svg") else {
            return Err(HeyHoError::InvalidFormat(
                "base SVG missing <svg> root element".into(),
            ));
        };
        let Some(open_gt) = svg_xml[svg_start..].find('>') else {
            return Err(HeyHoError::InvalidFormat("unterminated <svg> open tag".into()));
        };
        let content_start = svg_start + open_gt + 1;
        let open_tag = &svg_xml[svg_start..content_start];
        let close_pos = svg_xml
            .rfind("</svg>")
            .ok_or_else(|| HeyHoError::InvalidFormat("base SVG missing </svg> closing tag".into()))?;

        if close_pos < content_start
            || !svg_xml.is_char_boundary(content_start)
            || !svg_xml.is_char_boundary(close_pos)
        {
            return Err(HeyHoError::InvalidFormat(
                "malformed SVG structure: </svg> precedes <svg>".into(),
            ));
        }

        validate_well_formed_xml(svg_xml)?;

        let mut width = extract_attr(open_tag, "width")
            .and_then(|s| parse_svg_len(&s))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(640.0)
            .max(64.0);
        let mut height = extract_attr(open_tag, "height")
            .and_then(|s| parse_svg_len(&s))
            .filter(|v| v.is_finite() && *v > 0.0)
            .unwrap_or(400.0)
            .max(64.0);
        let mut vb_origin = (0.0f64, 0.0f64);
        if let Some(vb) = extract_attr(open_tag, "viewBox") {
            let nums: Vec<f64> = vb
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter_map(|p| p.parse::<f64>().ok())
                .filter(|v| v.is_finite())
                .collect();
            if nums.len() == 4 && nums[2] > 0.0 && nums[3] > 0.0 {
                vb_origin = (nums[0], nums[1]);
                width = nums[2].max(64.0);
                height = nums[3].max(64.0);
            }
        }

        let sanitized = sanitize_svg_fragment(svg_xml[content_start..close_pos].trim());
        let wrapped_check = format!("<svg>{sanitized}</svg>");
        validate_well_formed_xml(&wrapped_check)?;

        let inner = if vb_origin.0.abs() > 1e-6 || vb_origin.1.abs() > 1e-6 {
            format!(
                r#"<g transform="translate({:.2},{:.2})">{sanitized}</g>"#,
                -vb_origin.0, -vb_origin.1
            )
        } else {
            sanitized
        };

        Ok(Self {
            width,
            height,
            background: "#ffffff".to_string(),
            grid_size: 10.0,
            snap_to_grid: false,
            base_svg_inner: Some(inner),
            items: Vec::new(),
            groups: BTreeMap::new(),
        })
    }

    /// Snaps a coordinate to the active grid when `snap_to_grid` is enabled.
    #[must_use]
    pub fn snap(&self, v: f64) -> f64 {
        if self.snap_to_grid && self.grid_size > 0.0 {
            (v / self.grid_size).round() * self.grid_size
        } else {
            v
        }
    }

    /// Adds an annotation item, applying snap-to-grid if enabled.
    pub fn add_item(&mut self, mut item: AnnotationItem) {
        if self.snap_to_grid && self.grid_size > 0.0 {
            let (x0, y0, _, _) = item.bounds();
            let dx = self.snap(x0) - x0;
            let dy = self.snap(y0) - y0;
            item.translate(dx, dy);
        }
        self.items.push(item);
    }

    /// Groups named items under a semantic `<g id="...">` container.
    pub fn group_items(&mut self, group_id: &str, item_ids: Vec<String>) {
        self.groups.insert(group_id.to_string(), item_ids);
    }

    /// Aligns selected items along the chosen [`AlignAxis`].
    pub fn align_items(&mut self, item_ids: &[&str], axis: AlignAxis) {
        let targets: Vec<(usize, (f64, f64, f64, f64))> = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, it)| item_ids.contains(&it.id()))
            .map(|(idx, it)| (idx, it.bounds()))
            .collect();
        if targets.len() < 2 {
            return;
        }
        let anchor = match axis {
            AlignAxis::Left => targets.iter().map(|t| t.1 .0).fold(f64::INFINITY, f64::min),
            AlignAxis::Right => targets.iter().map(|t| t.1 .2).fold(f64::NEG_INFINITY, f64::max),
            AlignAxis::CenterX => {
                let sum: f64 = targets.iter().map(|t| (t.1 .0 + t.1 .2) * 0.5).sum();
                sum / targets.len() as f64
            }
            AlignAxis::Top => targets.iter().map(|t| t.1 .1).fold(f64::INFINITY, f64::min),
            AlignAxis::Bottom => targets.iter().map(|t| t.1 .3).fold(f64::NEG_INFINITY, f64::max),
            AlignAxis::CenterY => {
                let sum: f64 = targets.iter().map(|t| (t.1 .1 + t.1 .3) * 0.5).sum();
                sum / targets.len() as f64
            }
        };

        for (idx, (x0, y0, x1, y1)) in targets {
            let (dx, dy) = match axis {
                AlignAxis::Left => (anchor - x0, 0.0),
                AlignAxis::Right => (anchor - x1, 0.0),
                AlignAxis::CenterX => (anchor - (x0 + x1) * 0.5, 0.0),
                AlignAxis::Top => (0.0, anchor - y0),
                AlignAxis::Bottom => (0.0, anchor - y1),
                AlignAxis::CenterY => (0.0, anchor - (y0 + y1) * 0.5),
            };
            self.items[idx].translate(dx, dy);
        }
    }

    /// Parses a JSON annotation spec into an [`SvgCanvas`].
    pub fn from_json_str(raw: &str) -> Result<Self> {
        let v = parse_json(raw)?;
        let mut canvas = if let Some(base) = v.get("base_svg").and_then(JsonValue::as_str) {
            if base.trim().is_empty() {
                Self::new(
                    v.get("width").and_then(JsonValue::as_f64).unwrap_or(640.0),
                    v.get("height").and_then(JsonValue::as_f64).unwrap_or(400.0),
                )
            } else {
                Self::from_base_svg(base)?
            }
        } else {
            Self::new(
                v.get("width").and_then(JsonValue::as_f64).unwrap_or(640.0),
                v.get("height").and_then(JsonValue::as_f64).unwrap_or(400.0),
            )
        };
        if let Some(bg) = v.get("background").and_then(JsonValue::as_str) {
            canvas.background = bg.to_string();
        }
        if let Some(g) = v.get("grid_size").and_then(JsonValue::as_f64) {
            canvas.grid_size = g.max(1.0);
        }
        if let Some(snap) = v.get("snap_to_grid").and_then(JsonValue::as_bool) {
            canvas.snap_to_grid = snap;
        }
        if let Some(arr) = v.get("items").and_then(JsonValue::as_array) {
            for (idx, it) in arr.iter().enumerate() {
                let kind = it.get("type").and_then(JsonValue::as_str).unwrap_or("");
                let id = it
                    .get("id")
                    .and_then(JsonValue::as_str)
                    .map(ToString::to_string)
                    .unwrap_or_else(|| format!("item_{}", idx + 1));
                let f = |k: &str, d: f64| {
                    it.get(k)
                        .and_then(JsonValue::as_f64)
                        .filter(|v| v.is_finite())
                        .unwrap_or(d)
                };
                let s = |k: &str, d: &str| {
                    it.get(k)
                        .and_then(JsonValue::as_str)
                        .unwrap_or(d)
                        .to_string()
                };
                let item = match kind {
                    "arrow" => AnnotationItem::Arrow {
                        id,
                        x1: f("x1", 40.0),
                        y1: f("y1", 40.0),
                        x2: f("x2", 180.0),
                        y2: f("y2", 100.0),
                        color: s("color", "#0072B2"),
                        stroke_width: f("stroke_width", 2.2),
                        label: it
                            .get("label")
                            .and_then(JsonValue::as_str)
                            .map(ToString::to_string),
                    },
                    "bezier" | "cubic_bezier" => AnnotationItem::CubicBezier {
                        id,
                        x0: f("x0", 30.0),
                        y0: f("y0", 120.0),
                        cx1: f("cx1", 90.0),
                        cy1: f("cy1", 20.0),
                        cx2: f("cx2", 180.0),
                        cy2: f("cy2", 220.0),
                        x1: f("x1", 260.0),
                        y1: f("y1", 120.0),
                        color: s("color", "#D55E00"),
                        stroke_width: f("stroke_width", 2.0),
                        dashed: it.get("dashed").and_then(JsonValue::as_bool).unwrap_or(false),
                        arrow_end: it
                            .get("arrow_end")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(true),
                    },
                    "text" => AnnotationItem::TextLabel {
                        id,
                        x: f("x", 60.0),
                        y: f("y", 60.0),
                        text: s("text", "Annotation"),
                        font_size: f("font_size", 14.0),
                        color: s("color", "#1c2430"),
                        bold: it.get("bold").and_then(JsonValue::as_bool).unwrap_or(false),
                    },
                    "panel_badge" | "panel" => {
                        let letter = s("letter", "A").chars().next().unwrap_or('A');
                        AnnotationItem::PanelBadge {
                            id,
                            letter,
                            x: f("x", 12.0),
                            y: f("y", 12.0),
                            size: f("size", 28.0),
                            bg_color: s("bg_color", "#1c2430"),
                            fg_color: s("fg_color", "#ffffff"),
                        }
                    }
                    "rect" => AnnotationItem::Rect {
                        id,
                        x: f("x", 40.0),
                        y: f("y", 40.0),
                        width: f("width", 120.0),
                        height: f("height", 70.0),
                        stroke: s("stroke", "#0072B2"),
                        fill: s("fill", "none"),
                        rx: f("rx", 4.0),
                    },
                    "ellipse" => AnnotationItem::Ellipse {
                        id,
                        cx: f("cx", 120.0),
                        cy: f("cy", 120.0),
                        rx: f("rx", 50.0),
                        ry: f("ry", 30.0),
                        stroke: s("stroke", "#009E73"),
                        fill: s("fill", "none"),
                    },
                    "scale_bar" | "scalebar" => AnnotationItem::ScaleBar {
                        id,
                        x: f("x", 480.0),
                        y: f("y", 360.0),
                        length_px: f("length_px", 100.0),
                        label: s("label", "50 um"),
                        color: s("color", "#1c2430"),
                    },
                    "stencil" => {
                        let st_name = s("stencil", "dna_helix");
                        let st = ScientificStencil::parse(&st_name).ok_or_else(|| {
                            HeyHoError::InvalidFormat(format!("unknown stencil '{st_name}'"))
                        })?;
                        AnnotationItem::Stencil {
                            id,
                            kind: st,
                            x: f("x", 80.0),
                            y: f("y", 80.0),
                            scale: f("scale", 1.0),
                            color: s("color", "#0072B2"),
                        }
                    }
                    _ => continue,
                };
                canvas.add_item(item);
            }
        }
        if let Some(grps) = v.get("groups").and_then(JsonValue::as_object) {
            for (gid, members) in grps {
                if let Some(arr) = members.as_array() {
                    let ids: Vec<String> = arr
                        .iter()
                        .filter_map(JsonValue::as_str)
                        .map(ToString::to_string)
                        .collect();
                    canvas.group_items(gid, ids);
                }
            }
        }
        Ok(canvas)
    }

    /// Renders the complete annotated publication vector SVG.
    #[must_use]
    pub fn render_svg(&self) -> String {
        let mut body = String::new();
        if let Some(ref base) = self.base_svg_inner {
            body.push_str("  <g id=\"base-figure\">\n    ");
            body.push_str(base);
            body.push_str("\n  </g>\n");
        }

        let mut rendered_ids: HashSet<String> = HashSet::new();
        for (gid, member_ids) in &self.groups {
            body.push_str(&format!(r#"  <g id="{}">"#, xml_escape(gid)));
            body.push('\n');
            for it in &self.items {
                if member_ids.iter().any(|m| m == it.id())
                    && rendered_ids.insert(it.id().to_string())
                {
                    render_item_svg(it, &mut body);
                }
            }
            body.push_str("  </g>\n");
        }

        body.push_str("  <g id=\"annotations\">\n");
        for it in &self.items {
            if !rendered_ids.contains(it.id()) {
                render_item_svg(it, &mut body);
            }
        }
        body.push_str("  </g>\n");

        format!(
            concat!(
                r##"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">"##,
                "\n",
                r##"  <defs><marker id="hh-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#1c2430"/></marker></defs>"##,
                "\n",
                r#"  <rect width="{w}" height="{h}" fill="{bg}"/>"#,
                "\n{body}</svg>\n"
            ),
            w = self.width.clamp(64.0, 16384.0).round() as i32,
            h = self.height.clamp(64.0, 16384.0).round() as i32,
            bg = xml_escape(&self.background),
            body = body
        )
    }
}

fn render_item_svg(item: &AnnotationItem, out: &mut String) {
    match item {
        AnnotationItem::Arrow {
            id,
            x1,
            y1,
            x2,
            y2,
            color,
            stroke_width,
            label,
        } => {
            out.push_str(&format!(
                r#"    <line id="{}" x1="{x1:.1}" y1="{y1:.1}" x2="{x2:.1}" y2="{y2:.1}" stroke="{}" stroke-width="{stroke_width:.1}" marker-end="url(#hh-arrow)"/>"#,
                xml_escape(id),
                xml_escape(color)
            ));
            out.push('\n');
            if let Some(lbl) = label.as_deref().filter(|s| !s.is_empty()) {
                let mx = (x1 + x2) * 0.5;
                let my = (y1 + y2) * 0.5 - 6.0;
                out.push_str(&format!(
                    r#"    <text x="{mx:.1}" y="{my:.1}" text-anchor="middle" font-size="11" fill="{}">{}</text>"#,
                    xml_escape(color),
                    xml_escape(lbl)
                ));
                out.push('\n');
            }
        }
        AnnotationItem::CubicBezier {
            id,
            x0,
            y0,
            cx1,
            cy1,
            cx2,
            cy2,
            x1,
            y1,
            color,
            stroke_width,
            dashed,
            arrow_end,
        } => {
            let dash_attr = if *dashed {
                r#" stroke-dasharray="6,4""#
            } else {
                ""
            };
            let arrow_attr = if *arrow_end {
                r#" marker-end="url(#hh-arrow)""#
            } else {
                ""
            };
            out.push_str(&format!(
                r#"    <path id="{}" d="M {x0:.1} {y0:.1} C {cx1:.1} {cy1:.1}, {cx2:.1} {cy2:.1}, {x1:.1} {y1:.1}" fill="none" stroke="{}" stroke-width="{stroke_width:.1}"{dash_attr}{arrow_attr}/>"#,
                xml_escape(id),
                xml_escape(color)
            ));
            out.push('\n');
        }
        AnnotationItem::TextLabel {
            id,
            x,
            y,
            text,
            font_size,
            color,
            bold,
        } => {
            let fw = if *bold { "700" } else { "400" };
            out.push_str(&format!(
                r#"    <text id="{}" x="{x:.1}" y="{y:.1}" font-size="{font_size:.1}" font-weight="{fw}" fill="{}">{}</text>"#,
                xml_escape(id),
                xml_escape(color),
                xml_escape(text)
            ));
            out.push('\n');
        }
        AnnotationItem::PanelBadge {
            id,
            letter,
            x,
            y,
            size,
            bg_color,
            fg_color,
        } => {
            let cx = x + size * 0.5;
            let cy = y + size * 0.68;
            let fs = size * 0.62;
            out.push_str(&format!(
                r#"    <g id="{}"><rect x="{x:.1}" y="{y:.1}" width="{size:.1}" height="{size:.1}" rx="4" fill="{}"/><text x="{cx:.1}" y="{cy:.1}" text-anchor="middle" font-size="{fs:.1}" font-weight="800" fill="{}">{}</text></g>"#,
                xml_escape(id),
                xml_escape(bg_color),
                xml_escape(fg_color),
                xml_escape(&letter.to_string())
            ));
            out.push('\n');
        }
        AnnotationItem::Rect {
            id,
            x,
            y,
            width,
            height,
            stroke,
            fill,
            rx,
        } => {
            out.push_str(&format!(
                r#"    <rect id="{}" x="{x:.1}" y="{y:.1}" width="{width:.1}" height="{height:.1}" rx="{rx:.1}" stroke="{}" fill="{}" stroke-width="1.8"/>"#,
                xml_escape(id),
                xml_escape(stroke),
                xml_escape(fill)
            ));
            out.push('\n');
        }
        AnnotationItem::Ellipse {
            id,
            cx,
            cy,
            rx,
            ry,
            stroke,
            fill,
        } => {
            out.push_str(&format!(
                r#"    <ellipse id="{}" cx="{cx:.1}" cy="{cy:.1}" rx="{rx:.1}" ry="{ry:.1}" stroke="{}" fill="{}" stroke-width="1.8"/>"#,
                xml_escape(id),
                xml_escape(stroke),
                xml_escape(fill)
            ));
            out.push('\n');
        }
        AnnotationItem::ScaleBar {
            id,
            x,
            y,
            length_px,
            label,
            color,
        } => {
            let x2 = x + length_px;
            let mid = x + length_px * 0.5;
            let col = xml_escape(color);
            out.push_str(&format!(
                r#"    <g id="{}"><line x1="{x:.1}" y1="{y:.1}" x2="{x2:.1}" y2="{y:.1}" stroke="{col}" stroke-width="3"/><line x1="{x:.1}" y1="{:.1}" x2="{x:.1}" y2="{:.1}" stroke="{col}" stroke-width="2"/><line x1="{x2:.1}" y1="{:.1}" x2="{x2:.1}" y2="{:.1}" stroke="{col}" stroke-width="2"/><text x="{mid:.1}" y="{:.1}" text-anchor="middle" font-size="11" font-weight="600" fill="{col}">{}</text></g>"#,
                xml_escape(id),
                y - 5.0,
                y + 5.0,
                y - 5.0,
                y + 5.0,
                y + 16.0,
                xml_escape(label)
            ));
            out.push('\n');
        }
        AnnotationItem::Stencil {
            id,
            kind,
            x,
            y,
            scale,
            color,
        } => {
            out.push_str(&format!(
                r#"    <g id="{}" data-stencil="{}" transform="translate({x:.1},{y:.1}) scale({scale:.2})">{}</g>"#,
                xml_escape(id),
                kind.as_str(),
                render_stencil_paths(*kind, color)
            ));
            out.push('\n');
        }
    }
}

/// Renders MIT-licensed geometric SVG primitives for each of the 7 scientific stencils (64x64 viewBox).
#[must_use]
pub fn render_stencil_paths(kind: ScientificStencil, color: &str) -> String {
    let c = xml_escape(color);
    match kind {
        ScientificStencil::DnaHelix => format!(
            r##"<path d="M 16 6 C 48 18, 16 46, 48 58" fill="none" stroke="{c}" stroke-width="3"/><path d="M 48 6 C 16 18, 48 46, 16 58" fill="none" stroke="#E69F00" stroke-width="3"/><line x1="22" y1="14" x2="42" y2="14" stroke="{c}" stroke-width="2"/><line x1="20" y1="24" x2="44" y2="24" stroke="{c}" stroke-width="2"/><line x1="20" y1="40" x2="44" y2="40" stroke="{c}" stroke-width="2"/><line x1="22" y1="50" x2="42" y2="50" stroke="{c}" stroke-width="2"/>"##
        ),
        ScientificStencil::Chromosome => format!(
            r##"<path d="M 22 8 C 22 24, 28 28, 32 32 C 28 36, 22 40, 22 56" fill="none" stroke="{c}" stroke-width="7" stroke-linecap="round"/><path d="M 42 8 C 42 24, 36 28, 32 32 C 36 36, 42 40, 42 56" fill="none" stroke="{c}" stroke-width="7" stroke-linecap="round"/><circle cx="32" cy="32" r="4.5" fill="#E69F00"/>"##
        ),
        ScientificStencil::Cell => format!(
            r##"<ellipse cx="32" cy="32" rx="26" ry="20" fill="#eef6fc" stroke="{c}" stroke-width="2.5"/><circle cx="30" cy="31" r="9" fill="{c}" fill-opacity="0.35" stroke="{c}" stroke-width="2"/><circle cx="28" cy="30" r="3" fill="{c}"/><ellipse cx="45" cy="24" rx="5" ry="2.5" fill="#009E73"/>"##
        ),
        ScientificStencil::PipelineNode => format!(
            r##"<rect x="6" y="14" width="52" height="36" rx="8" fill="#f8fafc" stroke="{c}" stroke-width="2.5"/><circle cx="16" cy="32" r="4" fill="#009E73"/><line x1="25" y1="26" x2="48" y2="26" stroke="{c}" stroke-width="2.2"/><line x1="25" y1="36" x2="42" y2="36" stroke="#64748b" stroke-width="2"/>"##
        ),
        ScientificStencil::Database => format!(
            r##"<ellipse cx="32" cy="14" rx="20" ry="7" fill="#eef6fc" stroke="{c}" stroke-width="2.4"/><path d="M 12 14 L 12 48 C 12 52, 52 52, 52 48 L 52 14" fill="#eef6fc" stroke="{c}" stroke-width="2.4"/><path d="M 12 26 C 12 30, 52 30, 52 26" fill="none" stroke="{c}" stroke-width="1.8"/><path d="M 12 38 C 12 42, 52 42, 52 38" fill="none" stroke="{c}" stroke-width="1.8"/>"##
        ),
        ScientificStencil::CohortIcon => format!(
            r##"<circle cx="32" cy="18" r="7" fill="{c}"/><path d="M 20 44 C 20 33, 44 33, 44 44" fill="{c}"/><circle cx="15" cy="23" r="5" fill="#56B4E9"/><path d="M 7 44 C 7 36, 23 36, 23 44" fill="#56B4E9"/><circle cx="49" cy="23" r="5" fill="#009E73"/><path d="M 41 44 C 41 36, 57 36, 57 44" fill="#009E73"/>"##
        ),
        ScientificStencil::Microscope => format!(
            r##"<line x1="14" y1="54" x2="50" y2="54" stroke="{c}" stroke-width="4" stroke-linecap="round"/><path d="M 38 54 C 46 44, 46 28, 36 22" fill="none" stroke="{c}" stroke-width="3.5"/><line x1="24" y1="14" x2="36" y2="34" stroke="{c}" stroke-width="6" stroke-linecap="round"/><line x1="18" y1="42" x2="36" y2="42" stroke="#E69F00" stroke-width="3"/>"##
        ),
    }
}

fn parse_svg_len(s: &str) -> Option<f64> {
    let trimmed = s.trim().trim_end_matches("px").trim_end_matches("pt");
    trimmed.parse::<f64>().ok()
}

/// Strips active/dangerous SVG content (`<script>`, `<foreignObject>`, `<!DOCTYPE>`,
/// `on*` event attributes, `javascript:`/`vbscript:`/`data:text/html` URIs, and
/// external resource hrefs) from a base SVG body while preserving safe vector geometry.
fn sanitize_svg_fragment(inner: &str) -> String {
    let mut out = String::with_capacity(inner.len());
    let mut pos = 0usize;
    let bytes = inner.as_bytes();
    let mut skip_block_tag: Option<&'static str> = None;
    let mut skip_depth = 0usize;

    while pos < bytes.len() {
        let Some(lt_rel) = inner[pos..].find('<') else {
            if skip_block_tag.is_none() {
                out.push_str(&inner[pos..]);
            }
            break;
        };
        if skip_block_tag.is_none() {
            out.push_str(&inner[pos..pos + lt_rel]);
        }
        let tag_start = pos + lt_rel;

        // XML comments
        if inner[tag_start..].starts_with("<!--") {
            if let Some(end_rel) = inner[tag_start + 4..].find("-->") {
                pos = tag_start + 4 + end_rel + 3;
                continue;
            }
            break;
        }
        // CDATA
        if inner[tag_start..].starts_with("<![CDATA[") {
            if let Some(end_rel) = inner[tag_start + 9..].find("]]>") {
                let cdata_end = tag_start + 9 + end_rel + 3;
                if skip_block_tag.is_none() {
                    out.push_str(&inner[tag_start..cdata_end]);
                }
                pos = cdata_end;
                continue;
            }
            break;
        }
        // Locate quote-aware end '>' of tag
        let Some(tag_end) = find_tag_gt(inner, tag_start + 1) else {
            break;
        };
        let raw_tag = &inner[tag_start + 1..tag_end];
        let trimmed_tag = raw_tag.trim();
        pos = tag_end + 1;

        // Strip <!DOCTYPE ...>, <!ENTITY ...>, <?xml ...?>
        if trimmed_tag.starts_with('!') || trimmed_tag.starts_with('?') {
            continue;
        }

        let is_closing = trimmed_tag.starts_with('/');
        let is_self_closing = !is_closing && trimmed_tag.ends_with('/');
        let name_src = trimmed_tag
            .trim_start_matches('/')
            .trim_end_matches('/')
            .trim();
        let tag_name = name_src
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        let local_lower = tag_name
            .rsplit(':')
            .next()
            .unwrap_or(tag_name)
            .to_ascii_lowercase();

        if let Some(blocked) = skip_block_tag {
            if local_lower == blocked {
                if is_closing {
                    skip_depth = skip_depth.saturating_sub(1);
                    if skip_depth == 0 {
                        skip_block_tag = None;
                    }
                } else if !is_self_closing {
                    skip_depth += 1;
                }
            }
            continue;
        }

        if matches!(
            local_lower.as_str(),
            "script" | "foreignobject" | "iframe" | "object" | "embed" | "style"
        ) {
            if !is_closing && !is_self_closing {
                skip_block_tag = Some(match local_lower.as_str() {
                    "script" => "script",
                    "foreignobject" => "foreignobject",
                    "iframe" => "iframe",
                    "object" => "object",
                    "style" => "style",
                    _ => "embed",
                });
                skip_depth = 1;
            }
            continue;
        }

        if is_closing {
            out.push('<');
            out.push_str(trimmed_tag);
            out.push('>');
            continue;
        }

        let attrs_raw = name_src[tag_name.len()..].trim();
        let clean_attrs = sanitize_svg_attrs(&local_lower, attrs_raw);
        out.push('<');
        out.push_str(tag_name);
        if !clean_attrs.is_empty() {
            out.push(' ');
            out.push_str(&clean_attrs);
        }
        if is_self_closing {
            out.push_str("/>");
        } else {
            out.push('>');
        }
    }
    out
}

fn find_tag_gt(s: &str, start: usize) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (off, ch) in s[start..].char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(start + off),
            None => {}
        }
    }
    None
}

fn sanitize_svg_attrs(tag_local_lower: &str, attrs_raw: &str) -> String {
    let mut kept = Vec::new();
    let mut pos = 0usize;
    let bytes = attrs_raw.as_bytes();
    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let name_start = pos;
        while pos < bytes.len()
            && !bytes[pos].is_ascii_whitespace()
            && bytes[pos] != b'='
            && bytes[pos] != b'/'
        {
            pos += 1;
        }
        if pos == name_start {
            pos += 1;
            continue;
        }
        let attr_name = &attrs_raw[name_start..pos];
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let (val, next_pos) = if bytes[pos] == b'"' || bytes[pos] == b'\'' {
            let q = bytes[pos] as char;
            let v_start = pos + 1;
            if let Some(rel) = attrs_raw[v_start..].find(q) {
                (&attrs_raw[v_start..v_start + rel], v_start + rel + 1)
            } else {
                (&attrs_raw[v_start..], bytes.len())
            }
        } else {
            let v_start = pos;
            while pos < bytes.len() && !bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            (&attrs_raw[v_start..pos], pos)
        };
        pos = next_pos;

        let local_attr = attr_name
            .rsplit(':')
            .next()
            .unwrap_or(attr_name)
            .to_ascii_lowercase();
        // Strip all on* event handlers (onload, onclick, onerror, etc.)
        if local_attr.starts_with("on") {
            continue;
        }
        // Normalize value ignoring ASCII whitespace and control chars for scheme checks
        let compact_val: String = val
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && !c.is_control())
            .flat_map(char::to_lowercase)
            .collect();
        if compact_val.contains("javascript:")
            || compact_val.contains("vbscript:")
            || compact_val.contains("data:text/html")
            || compact_val.contains("expression(")
        {
            continue;
        }
        // Block external network/file hrefs on resource-loading elements
        if matches!(local_attr.as_str(), "href" | "src" | "action" | "formaction")
            && matches!(
                tag_local_lower,
                "image" | "use" | "feimage" | "a" | "animate" | "set"
            )
            && (compact_val.starts_with("http:")
                || compact_val.starts_with("https:")
                || compact_val.starts_with("//")
                || compact_val.starts_with("file:")
                || compact_val.starts_with("ftp:"))
        {
            continue;
        }
        kept.push(format!(r#"{attr_name}="{}""#, val.replace('"', "&quot;")));
    }
    kept.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn annotator_renders_all_primitives_stencils_snap_align_and_groups() {
        let base = r##"<svg xmlns="http://www.w3.org/2000/svg" width="600" height="360"><rect width="600" height="360" fill="#fff"/></svg>"##;
        let mut canvas = SvgCanvas::from_base_svg(base).unwrap();
        canvas.snap_to_grid = true;
        canvas.grid_size = 10.0;

        canvas.add_item(AnnotationItem::PanelBadge {
            id: "badgeA".into(),
            letter: 'A',
            x: 13.0,
            y: 14.0,
            size: 28.0,
            bg_color: "#1c2430".into(),
            fg_color: "#ffffff".into(),
        });
        canvas.add_item(AnnotationItem::Arrow {
            id: "arr1".into(),
            x1: 50.0,
            y1: 60.0,
            x2: 180.0,
            y2: 90.0,
            color: "#0072B2".into(),
            stroke_width: 2.2,
            label: Some("Signal < 0.05 & Q > 30".into()),
        });
        canvas.add_item(AnnotationItem::CubicBezier {
            id: "bez1".into(),
            x0: 40.0,
            y0: 200.0,
            cx1: 120.0,
            cy1: 140.0,
            cx2: 200.0,
            cy2: 260.0,
            x1: 280.0,
            y1: 200.0,
            color: "#D55E00".into(),
            stroke_width: 2.0,
            dashed: true,
            arrow_end: true,
        });
        canvas.add_item(AnnotationItem::TextLabel {
            id: "txt1".into(),
            x: 103.0,
            y: 44.0,
            text: "Chr17 <deletion> & gain".into(),
            font_size: 13.0,
            color: "#1c2430".into(),
            bold: true,
        });
        canvas.add_item(AnnotationItem::Rect {
            id: "r1".into(),
            x: 200.0,
            y: 80.0,
            width: 80.0,
            height: 40.0,
            stroke: "#0072B2".into(),
            fill: "none".into(),
            rx: 4.0,
        });
        canvas.add_item(AnnotationItem::Ellipse {
            id: "el1".into(),
            cx: 350.0,
            cy: 120.0,
            rx: 40.0,
            ry: 24.0,
            stroke: "#009E73".into(),
            fill: "none".into(),
        });
        canvas.add_item(AnnotationItem::ScaleBar {
            id: "sb1".into(),
            x: 460.0,
            y: 320.0,
            length_px: 100.0,
            label: "50 kb".into(),
            color: "#1c2430".into(),
        });

        for (i, st) in ScientificStencil::all().iter().enumerate() {
            canvas.add_item(AnnotationItem::Stencil {
                id: format!("st_{}", st.as_str()),
                kind: *st,
                x: 20.0 + (i as f64) * 75.0,
                y: 250.0,
                scale: 0.9,
                color: "#0072B2".into(),
            });
        }

        canvas.align_items(&["r1", "el1"], AlignAxis::Top);
        canvas.group_items("callout_group", vec!["arr1".into(), "txt1".into()]);

        let svg = canvas.render_svg();
        validate_well_formed_xml(&svg).unwrap();
        assert!(svg.contains("Chr17 &lt;deletion&gt; &amp; gain"));
        assert!(svg.contains(r#"id="callout_group""#));
        for st in ScientificStencil::all() {
            assert!(
                svg.contains(&format!(r#"data-stencil="{}""#, st.as_str())),
                "missing stencil {}",
                st.as_str()
            );
        }
    }

    #[test]
    fn from_base_svg_rejects_malformed_order_and_strips_xss() {
        assert!(SvgCanvas::from_base_svg("</svg><svg>").is_err());
        assert!(SvgCanvas::from_base_svg("<svg><rect></svg>").is_err());

        let hostile = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="10 20 300 200"><script>alert(1)</script><foreignObject width="100" height="50"><div>pwn</div></foreignObject><rect width="100" height="50" onload="alert(2)" fill="#0072B2"/><a href="javascript:alert(3)"><text x="10" y="20">Safe</text></a><image href="https://evil.example/track.png" width="10" height="10"/></svg>"##;
        let canvas = SvgCanvas::from_base_svg(hostile).unwrap();
        let rendered = canvas.render_svg();
        validate_well_formed_xml(&rendered).unwrap();
        assert!(!rendered.to_ascii_lowercase().contains("<script"));
        assert!(!rendered.to_ascii_lowercase().contains("foreignobject"));
        assert!(!rendered.to_ascii_lowercase().contains("onload"));
        assert!(!rendered.to_ascii_lowercase().contains("javascript:"));
        assert!(!rendered.contains("https://evil.example"));
        assert!(rendered.contains("translate(-10.00,-20.00)"));
        assert!(rendered.contains("Safe"));
    }
}
