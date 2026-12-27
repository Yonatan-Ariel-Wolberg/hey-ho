// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **FlowSketch** — Offline Mermaid-Syntax to Publication SVG Diagram Compiler.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero headless-browser or JS runtime required; strict `xml_escape` XSS sanitization on every node, edge, entity, and title; cycle-bounded Bellman-Ford topological layering.
//! - **Key Public APIs:** `MermaidTheme`, `compile_mermaid`
//!
//! Compiles Mermaid syntax (`flowchart`/`graph`, `sequenceDiagram`, `stateDiagram`,
//! `classDiagram`, `erDiagram`, `pie`) offline into crisp vector SVGs across `Light`, `Dark`,
//! and `Sepia` themes using colorblind-safe Okabe-Ito accents.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::sha256::sha256_hex;
use heyho_core::xml::xml_escape;
use std::collections::BTreeMap;

/// Visual theme for generated Mermaid SVGs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MermaidTheme {
    Light,
    Dark,
    Sepia,
}

impl MermaidTheme {
    /// Parses theme name (`light`, `dark`, `sepia`).
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "dark" => Self::Dark,
            "sepia" | "book-sepia" | "book_sepia" => Self::Sepia,
            _ => Self::Light,
        }
    }

    fn palette(self) -> ThemePalette {
        match self {
            Self::Light => ThemePalette {
                bg: "#ffffff",
                node_fill: "#eef5fb",
                node_stroke: "#0072b2",
                subgraph_fill: "#f6f8fa",
                subgraph_stroke: "#8c9bab",
                text: "#1c2430",
                edge: "#334155",
                accent: "#009e73",
            },
            Self::Dark => ThemePalette {
                bg: "#161b22",
                node_fill: "#1f2a38",
                node_stroke: "#56b4e9",
                subgraph_fill: "#1b212a",
                subgraph_stroke: "#48586e",
                text: "#e6edf5",
                edge: "#a5b4c7",
                accent: "#2bc49a",
            },
            Self::Sepia => ThemePalette {
                bg: "#faf4e6",
                node_fill: "#f1e5cd",
                node_stroke: "#8c4a1c",
                subgraph_fill: "#f4ecdc",
                subgraph_stroke: "#b59d7a",
                text: "#3a2e21",
                edge: "#5f4b34",
                accent: "#2e7d5b",
            },
        }
    }
}

#[derive(Clone, Copy)]
struct ThemePalette {
    bg: &'static str,
    node_fill: &'static str,
    node_stroke: &'static str,
    subgraph_fill: &'static str,
    subgraph_stroke: &'static str,
    text: &'static str,
    edge: &'static str,
    accent: &'static str,
}

const OKABE_ITO: &[&str] = &[
    "#0072B2", "#E69F00", "#009E73", "#D55E00", "#56B4E9", "#CC79A7", "#F0E442", "#4D4D4D",
];

/// Compiles Mermaid diagram source offline into a clean, XSS-escaped vector SVG string.
pub fn compile_mermaid(source: &str, theme: MermaidTheme) -> Result<String> {
    let first_line = source
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("%%"))
        .ok_or_else(|| HeyHoError::InvalidFormat("empty Mermaid source".into()))?;

    let pal = theme.palette();
    if first_line.starts_with("flowchart") || first_line.starts_with("graph") {
        Ok(render_flowchart(source, pal))
    } else if first_line.starts_with("sequenceDiagram") {
        Ok(render_sequence(source, pal))
    } else if first_line.starts_with("stateDiagram") {
        Ok(render_state(source, pal))
    } else if first_line.starts_with("classDiagram") {
        Ok(render_class(source, pal))
    } else if first_line.starts_with("erDiagram") {
        Ok(render_er(source, pal))
    } else if first_line.starts_with("pie") {
        render_pie(source, pal)
    } else {
        Err(HeyHoError::InvalidFormat(format!(
            "unsupported Mermaid diagram header: '{first_line}'"
        )))
    }
}

// Content-hashed `<marker>` ID prevents SVG `<defs>` ID collisions when multiple compiled
// diagrams are embedded inline in the same HTML or EPUB document.
fn marker_id_for(source: &str) -> String {
    let hex = sha256_hex(source.as_bytes());
    format!("hh-arrow-{}", &hex[..8])
}

fn body_lines_after_header<'a>(source: &'a str, prefixes: &[&str]) -> Vec<&'a str> {
    let mut seen_header = false;
    let mut out = Vec::new();
    for line in source.lines() {
        let t = line.trim();
        if !seen_header {
            if t.is_empty() || t.starts_with("%%") {
                continue;
            }
            if prefixes.iter().any(|p| t.starts_with(p)) {
                seen_header = true;
                continue;
            }
            seen_header = true;
        }
        out.push(line);
    }
    out
}

fn svg_header(width: f64, height: f64, pal: ThemePalette, marker_id: &str) -> String {
    format!(
        concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" preserveAspectRatio="xMidYMid meet" shape-rendering="geometricPrecision" font-family="-apple-system, BlinkMacSystemFont, Segoe UI, sans-serif">"#,
            "\n  <defs>\n",
            r#"    <marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="{edge}"/></marker>"#,
            "\n  </defs>\n",
            r#"  <rect width="{w}" height="{h}" fill="{bg}" rx="6"/>"#,
            "\n"
        ),
        w = width.round() as i32,
        h = height.round() as i32,
        mid = marker_id,
        edge = pal.edge,
        bg = pal.bg
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeShape {
    Rect,
    Rounded,
    Diamond,
    Stadium,
    Circle,
}

#[derive(Clone)]
struct FlowNode {
    id: String,
    label: String,
    shape: NodeShape,
    subgraph: Option<String>,
}

#[derive(Clone)]
struct FlowEdge {
    from: String,
    to: String,
    label: String,
    dashed: bool,
}

fn render_flowchart(source: &str, pal: ThemePalette) -> String {
    let mid = marker_id_for(source);
    let mut horizontal = false;
    let mut reversed = false;
    let mut nodes: Vec<FlowNode> = Vec::new();
    let mut node_idx: BTreeMap<String, usize> = BTreeMap::new();
    let mut edges: Vec<FlowEdge> = Vec::new();
    let mut sub_stack: Vec<String> = Vec::new();

    let mut ensure_node = |raw: &str, sub: &Option<String>| -> String {
        let (id, label, shape) = parse_node_token(raw);
        if let Some(&idx) = node_idx.get(&id) {
            if nodes[idx].label == nodes[idx].id && label != id {
                nodes[idx].label = label;
                nodes[idx].shape = shape;
            }
            if nodes[idx].subgraph.is_none() && sub.is_some() {
                nodes[idx].subgraph = sub.clone();
            }
        } else {
            let idx = nodes.len();
            node_idx.insert(id.clone(), idx);
            nodes.push(FlowNode {
                id: id.clone(),
                label,
                shape,
                subgraph: sub.clone(),
            });
        }
        id
    };

    for line in source.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("%%") {
            continue;
        }
        if t.starts_with("flowchart") || t.starts_with("graph") {
            if t.contains("LR") || t.contains("RL") {
                horizontal = true;
            }
            if t.contains("RL") || t.contains("BT") {
                reversed = true;
            }
            continue;
        }
        if let Some(rest) = t.strip_prefix("subgraph ") {
            let raw_sub = rest.trim();
            // Parse `subgraph ID ["Clean Label"]` or `subgraph ID["Clean Label"]`
            let clean_title = if let (Some(lb), Some(rb)) = (raw_sub.find('['), raw_sub.rfind(']'))
            {
                if rb > lb + 1 {
                    raw_sub[lb + 1..rb].trim().trim_matches('"').to_string()
                } else {
                    raw_sub.trim_matches('"').to_string()
                }
            } else {
                raw_sub.trim_matches('"').to_string()
            };
            sub_stack.push(clean_title);
            continue;
        }
        if t == "end" {
            sub_stack.pop();
            continue;
        }

        let cur_sub = sub_stack.last().cloned();
        let chain = split_flow_edges(t);
        if !chain.is_empty() {
            for (lhs, rhs, label, dashed) in chain {
                let from = ensure_node(lhs, &cur_sub);
                let to = ensure_node(rhs, &cur_sub);
                edges.push(FlowEdge {
                    from,
                    to,
                    label,
                    dashed,
                });
            }
        } else if !t.starts_with("style ") && !t.starts_with("classDef ") {
            let _ = ensure_node(t, &cur_sub);
        }
    }

    // Bellman-Ford longest-path layering assigns each node to `max(pred_layer) + 1`,
    // capped at `nodes.len() + 2` so back-edges in cyclic flowcharts terminate deterministically.
    let mut layer: BTreeMap<String, usize> = BTreeMap::new();
    for n in &nodes {
        layer.insert(n.id.clone(), 0);
    }
    for _ in 0..nodes.len().max(1) {
        let mut changed = false;
        for e in &edges {
            let lf = *layer.get(&e.from).unwrap_or(&0);
            let lt = *layer.get(&e.to).unwrap_or(&0);
            if lt <= lf && lf + 1 < nodes.len() + 2 {
                layer.insert(e.to.clone(), lf + 1);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut by_layer: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, n) in nodes.iter().enumerate() {
        let l = *layer.get(&n.id).unwrap_or(&0);
        by_layer.entry(l).or_default().push(idx);
    }

    let node_w = 224.0f64;
    let node_h = 68.0f64;
    let gap_x = 52.0f64;
    let gap_y = 60.0f64;
    let pad = 48.0f64;

    let mut coords: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    let max_in_layer = by_layer.values().map(Vec::len).max().unwrap_or(1);
    let num_layers = by_layer.len().max(1);
    // Reflow ultra-wide linear LR chains (>= 6 layers with <= 2 nodes/layer) to top-down
    // so thesis A4 diagrams stay legible rather than collapsing into a 10:1 panoramic strip.
    let horizontal = if horizontal && num_layers >= 6 && max_in_layer <= 2 {
        false
    } else {
        horizontal
    };

    for (l_ord_raw, (_, idxs)) in by_layer.iter().enumerate() {
        let l_ord = if reversed {
            num_layers.saturating_sub(1).saturating_sub(l_ord_raw)
        } else {
            l_ord_raw
        };
        for (slot, &n_idx) in idxs.iter().enumerate() {
            let (cx, cy) = if horizontal {
                let x = pad + (l_ord as f64) * (node_w + gap_x) + node_w / 2.0;
                let y = pad + (slot as f64) * (node_h + gap_y) + node_h / 2.0;
                (x, y)
            } else {
                let x = pad + (slot as f64) * (node_w + gap_x) + node_w / 2.0;
                let y = pad + (l_ord as f64) * (node_h + gap_y) + node_h / 2.0;
                (x, y)
            };
            coords.insert(nodes[n_idx].id.clone(), (cx, cy));
        }
    }

    let (width, height) = if horizontal {
        (
            pad * 2.0 + (num_layers as f64) * (node_w + gap_x) - gap_x,
            pad * 2.0 + (max_in_layer as f64) * (node_h + gap_y) - gap_y,
        )
    } else {
        (
            pad * 2.0 + (max_in_layer as f64) * (node_w + gap_x) - gap_x,
            pad * 2.0 + (num_layers as f64) * (node_h + gap_y) - gap_y,
        )
    };

    let mut svg = svg_header(width.max(360.0), height.max(200.0), pal, &mid);

    // Draw subgraphs
    let mut sub_bounds: BTreeMap<String, (f64, f64, f64, f64)> = BTreeMap::new();
    for n in &nodes {
        if let Some(sub) = &n.subgraph {
            if let Some(&(cx, cy)) = coords.get(&n.id) {
                let x0 = cx - node_w / 2.0 - 16.0;
                let y0 = cy - node_h / 2.0 - 26.0;
                let x1 = cx + node_w / 2.0 + 16.0;
                let y1 = cy + node_h / 2.0 + 14.0;
                sub_bounds
                    .entry(sub.clone())
                    .and_modify(|b| {
                        b.0 = b.0.min(x0);
                        b.1 = b.1.min(y0);
                        b.2 = b.2.max(x1);
                        b.3 = b.3.max(y1);
                    })
                    .or_insert((x0, y0, x1, y1));
            }
        }
    }
    for (title, (x0, y0, x1, y1)) in &sub_bounds {
        svg.push_str(&format!(
            r#"  <rect x="{x0:.1}" y="{y0:.1}" width="{:.1}" height="{:.1}" rx="8" fill="{}" stroke="{}" stroke-dasharray="6,4" stroke-width="1.5"/>"#,
            x1 - x0,
            y1 - y0,
            pal.subgraph_fill,
            pal.subgraph_stroke
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" font-size="11.5" font-weight="700" fill="{}">{}</text>"#,
            x0 + 10.0,
            y0 + 16.0,
            pal.text,
            xml_escape(title)
        ));
        svg.push('\n');
    }

    // Draw edges
    for e in &edges {
        if let (Some(&(x1, y1)), Some(&(x2, y2))) = (coords.get(&e.from), coords.get(&e.to)) {
            let (sx, sy, ex, ey) = if horizontal {
                if x2 >= x1 {
                    (x1 + node_w / 2.0, y1, x2 - node_w / 2.0, y2)
                } else {
                    (x1 - node_w / 2.0, y1, x2 + node_w / 2.0, y2)
                }
            } else if y2 >= y1 {
                (x1, y1 + node_h / 2.0, x2, y2 - node_h / 2.0)
            } else {
                (x1, y1 - node_h / 2.0, x2, y2 + node_h / 2.0)
            };
            let dash = if e.dashed {
                r#" stroke-dasharray="5,4""#
            } else {
                ""
            };
            svg.push_str(&format!(
                r#"  <line x1="{sx:.1}" y1="{sy:.1}" x2="{ex:.1}" y2="{ey:.1}" stroke="{}" stroke-width="1.8"{dash} marker-end="url(#{mid})"/>"#,
                pal.edge
            ));
            svg.push('\n');
            // Explicit vector arrowhead polygon so PDF/PNG renderers without SVG <marker> support draw crisp arrows.
            let dx_e = ex - sx;
            let dy_e = ey - sy;
            let len_e = (dx_e * dx_e + dy_e * dy_e).sqrt();
            if len_e > 1.0 {
                let ux = dx_e / len_e;
                let uy = dy_e / len_e;
                let bx = ex - ux * 8.5;
                let by = ey - uy * 8.5;
                let px = -uy * 4.2;
                let py = ux * 4.2;
                svg.push_str(&format!(
                    r#"  <polygon points="{ex:.1},{ey:.1} {:.1},{:.1} {:.1},{:.1}" fill="{}"/>"#,
                    bx + px,
                    by + py,
                    bx - px,
                    by - py,
                    pal.edge
                ));
                svg.push('\n');
            }
            if !e.label.is_empty() {
                let mx = (sx + ex) / 2.0;
                let my = (sy + ey) / 2.0 - 4.0;
                svg.push_str(&format!(
                    r#"  <text x="{mx:.1}" y="{my:.1}" text-anchor="middle" font-size="11" fill="{}">{}</text>"#,
                    pal.text,
                    xml_escape(&e.label)
                ));
                svg.push('\n');
            }
        }
    }

    // Draw nodes
    for n in &nodes {
        let &(cx, cy) = coords.get(&n.id).unwrap_or(&(100.0, 100.0));
        let x = cx - node_w / 2.0;
        let y = cy - node_h / 2.0;
        match n.shape {
            NodeShape::Diamond => {
                svg.push_str(&format!(
                    r#"  <polygon points="{cx:.1},{:.1} {:.1},{cy:.1} {cx:.1},{:.1} {:.1},{cy:.1}" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
                    y - 4.0,
                    x + node_w + 6.0,
                    y + node_h + 4.0,
                    x - 6.0,
                    pal.node_fill,
                    pal.node_stroke
                ));
            }
            NodeShape::Circle => {
                svg.push_str(&format!(
                    r#"  <ellipse cx="{cx:.1}" cy="{cy:.1}" rx="{:.1}" ry="{:.1}" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
                    node_w / 2.2,
                    node_h / 1.7,
                    pal.node_fill,
                    pal.node_stroke
                ));
            }
            NodeShape::Rounded | NodeShape::Stadium => {
                let rx = if n.shape == NodeShape::Stadium {
                    22
                } else {
                    10
                };
                svg.push_str(&format!(
                    r#"  <rect x="{x:.1}" y="{y:.1}" width="{node_w:.1}" height="{node_h:.1}" rx="{rx}" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
                    pal.node_fill, pal.node_stroke
                ));
            }
            NodeShape::Rect => {
                svg.push_str(&format!(
                    r#"  <rect x="{x:.1}" y="{y:.1}" width="{node_w:.1}" height="{node_h:.1}" rx="3" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
                    pal.node_fill, pal.node_stroke
                ));
            }
        }
        svg.push('\n');
        // Multi-line wrapped node label (up to 4 lines x 28 chars) avoiding truncation with `...`.
        let wrapped_lines = wrap_flow_label(&n.label, 28, 4);
        let lh = 13.0f64;
        let first_y = cy - ((wrapped_lines.len().saturating_sub(1)) as f64 * lh) * 0.5 + 4.0;
        svg.push_str(&format!(
            r#"  <text x="{cx:.1}" y="{first_y:.1}" text-anchor="middle" font-size="11.5" font-weight="600" fill="{}">"#,
            pal.text
        ));
        for (li, line) in wrapped_lines.iter().enumerate() {
            let dy = if li == 0 { 0.0 } else { lh };
            svg.push_str(&format!(
                r#"<tspan x="{cx:.1}" dy="{dy:.1}">{}</tspan>"#,
                xml_escape(line)
            ));
        }
        svg.push_str("</text>\n");
    }

    svg.push_str("</svg>\n");
    svg
}

fn wrap_flow_label(label: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut cur = String::new();
    for word in label.split_whitespace() {
        if cur.is_empty() {
            cur.push_str(word);
        } else if cur.chars().count() + 1 + word.chars().count() <= max_chars {
            cur.push(' ');
            cur.push_str(word);
        } else {
            lines.push(std::mem::take(&mut cur));
            if lines.len() >= max_lines {
                break;
            }
            cur.push_str(word);
        }
    }
    if !cur.is_empty() && lines.len() < max_lines {
        lines.push(cur);
    }
    if lines.is_empty() {
        lines.push(label.to_string());
    }
    lines
}

fn parse_node_token(raw: &str) -> (String, String, NodeShape) {
    let t = raw.trim();
    // Match earliest opening delimiter (breaking ties by longest token, e.g. `([` over `(`)
    // so inner brackets inside labels like `A(Step [1])` never misparse as the outer shape.
    let candidates = [
        ("([", "])", NodeShape::Stadium),
        ("((", "))", NodeShape::Circle),
        ("[", "]", NodeShape::Rect),
        ("(", ")", NodeShape::Rounded),
        ("{", "}", NodeShape::Diamond),
    ];
    let best = candidates
        .iter()
        .filter_map(|&(open, close, shape)| t.find(open).map(|pos| (pos, open, close, shape)))
        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.len().cmp(&a.1.len())));

    if let Some((pos, open, close, shape)) = best {
        let id = t[..pos].trim().to_string();
        let label = t[pos + open.len()..]
            .trim_end_matches(close)
            .trim()
            .trim_matches('"')
            .to_string();
        if !id.is_empty() {
            return (id, label, shape);
        }
    }
    (t.to_string(), t.to_string(), NodeShape::Rect)
}

fn find_first_flow_op(line: &str) -> Option<(usize, &'static str, bool)> {
    let ops = [
        ("-.->", true),
        ("==>", false),
        ("-->", false),
        ("---", false),
    ];
    ops.iter()
        .filter_map(|&(op, dashed)| line.find(op).map(|pos| (pos, op, dashed)))
        .min_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.len().cmp(&a.1.len())))
}

fn split_flow_edges(line: &str) -> Vec<(&str, &str, String, bool)> {
    let mut out = Vec::new();
    let mut cur = line.trim();
    while let Some((pos, op, dashed)) = find_first_flow_op(cur) {
        let lhs = cur[..pos].trim();
        let after_op = cur[pos + op.len()..].trim();
        let (label, rhs_and_rest) = if let Some(after_pipe) = after_op.strip_prefix('|') {
            if let Some(close_pipe) = after_pipe.find('|') {
                (
                    after_pipe[..close_pipe].trim().to_string(),
                    after_pipe[close_pipe + 1..].trim(),
                )
            } else {
                (String::new(), after_op)
            }
        } else {
            (String::new(), after_op)
        };
        if let Some((next_pos, _, _)) = find_first_flow_op(rhs_and_rest) {
            let rhs = rhs_and_rest[..next_pos].trim();
            out.push((lhs, rhs, label, dashed));
            cur = rhs_and_rest;
        } else {
            out.push((lhs, rhs_and_rest.trim(), label, dashed));
            break;
        }
    }
    out
}

fn render_sequence(source: &str, pal: ThemePalette) -> String {
    let mid = marker_id_for(source);
    let mut participants: Vec<String> = Vec::new();
    let mut messages: Vec<(String, String, String, bool)> = Vec::new();

    let mut add_p = |p: &str| {
        let s = p.trim().to_string();
        if !s.is_empty() && !participants.contains(&s) {
            participants.push(s);
        }
    };

    for line in body_lines_after_header(source, &["sequenceDiagram"]) {
        let t = line.trim();
        if t.is_empty() || t.starts_with("%%") {
            continue;
        }
        if let Some(rest) = t
            .strip_prefix("participant ")
            .or_else(|| t.strip_prefix("actor "))
        {
            let name = rest.split(" as ").next().unwrap_or(rest).trim();
            add_p(name);
            continue;
        }
        for (arrow, dashed) in [("-->>", true), ("->>", false), ("-->", true), ("->", false)] {
            if let Some(pos) = t.find(arrow) {
                let from = t[..pos].trim();
                let rest = &t[pos + arrow.len()..];
                let (to, msg) = rest.split_once(':').unwrap_or((rest, ""));
                add_p(from);
                add_p(to.trim());
                messages.push((
                    from.to_string(),
                    to.trim().to_string(),
                    msg.trim().to_string(),
                    dashed,
                ));
                break;
            }
        }
    }

    let col_w = 190.0f64;
    let width = (participants.len().max(2) as f64) * col_w + 80.0;
    let height = 110.0 + (messages.len().max(1) as f64) * 52.0 + 40.0;
    let mut svg = svg_header(width, height, pal, &mid);

    let mut x_map: BTreeMap<String, f64> = BTreeMap::new();
    for (idx, p) in participants.iter().enumerate() {
        let cx = 40.0 + (idx as f64) * col_w + col_w / 2.0;
        x_map.insert(p.clone(), cx);
        svg.push_str(&format!(
            r#"  <line x1="{cx:.1}" y1="62" x2="{cx:.1}" y2="{:.1}" stroke="{}" stroke-dasharray="5,5" stroke-width="1.3"/>"#,
            height - 25.0,
            pal.subgraph_stroke
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <rect x="{:.1}" y="22" width="140" height="38" rx="6" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
            cx - 70.0,
            pal.node_fill,
            pal.node_stroke
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <text x="{cx:.1}" y="45" text-anchor="middle" font-size="12.5" font-weight="700" fill="{}">{}</text>"#,
            pal.text,
            xml_escape(p)
        ));
        svg.push('\n');
    }

    for (idx, (from, to, msg, dashed)) in messages.iter().enumerate() {
        let y = 102.0 + (idx as f64) * 52.0;
        let x1 = *x_map.get(from).unwrap_or(&100.0);
        let x2 = *x_map.get(to).unwrap_or(&260.0);
        let dash = if *dashed {
            r#" stroke-dasharray="6,4""#
        } else {
            ""
        };
        if (x2 - x1).abs() < 1e-6 {
            // Self-message loop
            svg.push_str(&format!(
                r#"  <path d="M {x1:.1} {y:.1} C {:.1} {y:.1}, {:.1} {:.1}, {x1:.1} {:.1}" fill="none" stroke="{}" stroke-width="1.8"{dash} marker-end="url(#{mid})"/>"#,
                x1 + 48.0,
                x1 + 48.0,
                y + 24.0,
                y + 24.0,
                pal.edge
            ));
            svg.push('\n');
            svg.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="start" font-size="11.5" fill="{}">{}</text>"#,
                x1 + 52.0,
                y + 16.0,
                pal.text,
                xml_escape(msg)
            ));
            svg.push('\n');
        } else {
            svg.push_str(&format!(
                r#"  <line x1="{x1:.1}" y1="{y:.1}" x2="{x2:.1}" y2="{y:.1}" stroke="{}" stroke-width="1.8"{dash} marker-end="url(#{mid})"/>"#,
                pal.edge
            ));
            svg.push('\n');
            svg.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11.5" fill="{}">{}</text>"#,
                (x1 + x2) / 2.0,
                y - 7.0,
                pal.text,
                xml_escape(msg)
            ));
            svg.push('\n');
        }
    }

    svg.push_str("</svg>\n");
    svg
}

fn render_state(source: &str, pal: ThemePalette) -> String {
    let mid = marker_id_for(source);
    let mut states: Vec<String> = Vec::new();
    let mut transitions: Vec<(String, String, String)> = Vec::new();

    let mut add_s = |s: &str| {
        let clean = s.trim().to_string();
        if !clean.is_empty() && !states.contains(&clean) {
            states.push(clean);
        }
    };

    for line in body_lines_after_header(source, &["stateDiagram"]) {
        let t = line.trim();
        if t.is_empty() || t.starts_with("%%") {
            continue;
        }
        if let Some((lhs, rhs)) = t.split_once("-->") {
            let (to_raw, label) = rhs.split_once(':').unwrap_or((rhs, ""));
            let from = if lhs.trim() == "[*]" {
                "__start__"
            } else {
                lhs.trim()
            };
            let to = if to_raw.trim() == "[*]" {
                "__end__"
            } else {
                to_raw.trim()
            };
            add_s(from);
            add_s(to);
            transitions.push((from.to_string(), to.to_string(), label.trim().to_string()));
        }
    }

    let step = 180.0f64;
    let width = (states.len().max(2) as f64) * step + 60.0;
    let height = 220.0;
    let mut svg = svg_header(width, height, pal, &mid);

    let mut coords: BTreeMap<String, (f64, f64)> = BTreeMap::new();
    for (idx, st) in states.iter().enumerate() {
        let cx = 70.0 + (idx as f64) * step;
        let cy = 110.0;
        coords.insert(st.clone(), (cx, cy));
        if st == "__start__" {
            svg.push_str(&format!(
                r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="12" fill="{}" stroke="{}" stroke-width="2"/>"#,
                pal.node_stroke, pal.text
            ));
        } else if st == "__end__" {
            svg.push_str(&format!(
                r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="14" fill="none" stroke="{}" stroke-width="2"/><circle cx="{cx:.1}" cy="{cy:.1}" r="8" fill="{}"/>"#,
                pal.text, pal.node_stroke
            ));
        } else {
            svg.push_str(&format!(
                r#"  <rect x="{:.1}" y="{:.1}" width="128" height="44" rx="14" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
                cx - 64.0,
                cy - 22.0,
                pal.node_fill,
                pal.node_stroke
            ));
            svg.push('\n');
            svg.push_str(&format!(
                r#"  <text x="{cx:.1}" y="{:.1}" text-anchor="middle" font-size="12.5" font-weight="600" fill="{}">{}</text>"#,
                cy + 4.0,
                pal.text,
                xml_escape(st)
            ));
        }
        svg.push('\n');
    }

    for (from, to, label) in &transitions {
        if let (Some(&(x1, y1)), Some(&(x2, y2))) = (coords.get(from), coords.get(to)) {
            let r_from = if from == "__start__" || from == "__end__" {
                14.0
            } else {
                64.0
            };
            let r_to = if to == "__start__" || to == "__end__" {
                14.0
            } else {
                64.0
            };
            let sx = x1 + r_from;
            let ex = x2 - r_to;
            svg.push_str(&format!(
                r#"  <line x1="{sx:.1}" y1="{y1:.1}" x2="{ex:.1}" y2="{y2:.1}" stroke="{}" stroke-width="1.8" marker-end="url(#{mid})"/>"#,
                pal.edge
            ));
            svg.push('\n');
            if !label.is_empty() {
                svg.push_str(&format!(
                    r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11" fill="{}">{}</text>"#,
                    (sx + ex) / 2.0,
                    y1 - 10.0,
                    pal.text,
                    xml_escape(label)
                ));
                svg.push('\n');
            }
        }
    }

    svg.push_str("</svg>\n");
    svg
}

fn render_class(source: &str, pal: ThemePalette) -> String {
    let mid = marker_id_for(source);
    let mut classes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rels: Vec<(String, String, String)> = Vec::new();
    let mut current_class: Option<String> = None;

    for line in body_lines_after_header(source, &["classDiagram"]) {
        let t = line.trim();
        if t.is_empty() || t.starts_with("%%") {
            continue;
        }
        if t == "}" {
            current_class = None;
            continue;
        }
        if let Some(rest) = t.strip_prefix("class ") {
            let name = rest.trim_end_matches('{').trim().to_string();
            classes.entry(name.clone()).or_default();
            if t.ends_with('{') {
                current_class = Some(name);
            }
            continue;
        }
        if let Some(cls) = &current_class {
            classes.entry(cls.clone()).or_default().push(t.to_string());
            continue;
        }
        for op in ["<|--", "*--", "o--", "-->", "--"] {
            if let Some((a, b)) = t.split_once(op) {
                let (b_name, lbl) = b.split_once(':').unwrap_or((b, op));
                let a = a.trim().to_string();
                let b_name = b_name.trim().to_string();
                classes.entry(a.clone()).or_default();
                classes.entry(b_name.clone()).or_default();
                rels.push((a, b_name, lbl.trim().to_string()));
                break;
            }
        }
    }

    let box_w = 200.0f64;
    let gap = 60.0f64;
    let width = (classes.len().max(1) as f64) * (box_w + gap) + 40.0;
    let max_members = classes.values().map(Vec::len).max().unwrap_or(1);
    let box_h = 46.0 + (max_members as f64) * 20.0;
    let height = box_h + 100.0;

    let mut svg = svg_header(width.max(360.0), height, pal, &mid);
    let mut centers: BTreeMap<String, (f64, f64)> = BTreeMap::new();

    for (idx, (name, members)) in classes.iter().enumerate() {
        let x = 40.0 + (idx as f64) * (box_w + gap);
        let y = 40.0;
        centers.insert(name.clone(), (x + box_w / 2.0, y + box_h / 2.0));
        svg.push_str(&format!(
            r#"  <rect x="{x:.1}" y="{y:.1}" width="{box_w:.1}" height="{box_h:.1}" rx="6" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
            pal.node_fill, pal.node_stroke
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <line x1="{x:.1}" y1="{:.1}" x2="{:.1}" y2="{:.1}" stroke="{}" stroke-width="1.2"/>"#,
            y + 30.0,
            x + box_w,
            y + 30.0,
            pal.node_stroke
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="13" font-weight="700" fill="{}">{}</text>"#,
            x + box_w / 2.0,
            y + 20.0,
            pal.text,
            xml_escape(name)
        ));
        svg.push('\n');
        for (mi, m) in members.iter().enumerate() {
            svg.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" font-size="11.5" font-family="monospace" fill="{}">{}</text>"#,
                x + 10.0,
                y + 48.0 + (mi as f64) * 19.0,
                pal.text,
                xml_escape(&truncate_label(m, 28))
            ));
            svg.push('\n');
        }
    }

    for (a, b, lbl) in &rels {
        if let (Some(&(x1, y1)), Some(&(x2, y2))) = (centers.get(a), centers.get(b)) {
            let sx = x1 + box_w / 2.0;
            let ex = x2 - box_w / 2.0;
            svg.push_str(&format!(
                r#"  <line x1="{sx:.1}" y1="{y1:.1}" x2="{ex:.1}" y2="{y2:.1}" stroke="{}" stroke-width="1.8" marker-end="url(#{mid})"/>"#,
                pal.edge
            ));
            svg.push('\n');
            svg.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="11" fill="{}">{}</text>"#,
                (sx + ex) / 2.0,
                y1 - 8.0,
                pal.text,
                xml_escape(lbl)
            ));
            svg.push('\n');
        }
    }

    svg.push_str("</svg>\n");
    svg
}

fn render_er(source: &str, pal: ThemePalette) -> String {
    let mid = marker_id_for(source);
    let mut entities: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rels: Vec<(String, String, String)> = Vec::new();
    let mut current_ent: Option<String> = None;

    for line in body_lines_after_header(source, &["erDiagram"]) {
        let t = line.trim();
        if t.is_empty() || t.starts_with("%%") {
            continue;
        }
        if t == "}" {
            current_ent = None;
            continue;
        }
        if t.ends_with('{') && !t.contains("--") {
            let name = t.trim_end_matches('{').trim().to_string();
            entities.entry(name.clone()).or_default();
            current_ent = Some(name);
            continue;
        }
        if let Some(ent) = &current_ent {
            entities.entry(ent.clone()).or_default().push(t.to_string());
            continue;
        }
        if t.contains("--") {
            let (rel_part, label) = t.split_once(':').unwrap_or((t, ""));
            let parts: Vec<&str> = rel_part.split_whitespace().collect();
            if parts.len() >= 3 {
                let left = parts[0].to_string();
                let card = parts[1];
                let right = parts[2].to_string();
                entities.entry(left.clone()).or_default();
                entities.entry(right.clone()).or_default();
                rels.push((left, right, format!("{card} {}", label.trim())));
            }
        }
    }

    let box_w = 190.0f64;
    let gap = 90.0f64;
    let width = (entities.len().max(1) as f64) * (box_w + gap) + 40.0;
    let max_attrs = entities.values().map(Vec::len).max().unwrap_or(1);
    let box_h = 46.0 + (max_attrs as f64) * 19.0;
    let height = box_h + 90.0;

    let mut svg = svg_header(width.max(360.0), height, pal, &mid);
    let mut centers: BTreeMap<String, (f64, f64)> = BTreeMap::new();

    for (idx, (ent, attrs)) in entities.iter().enumerate() {
        let x = 40.0 + (idx as f64) * (box_w + gap);
        let y = 36.0;
        centers.insert(ent.clone(), (x + box_w / 2.0, y + box_h / 2.0));
        svg.push_str(&format!(
            r#"  <rect x="{x:.1}" y="{y:.1}" width="{box_w:.1}" height="{box_h:.1}" rx="4" fill="{}" stroke="{}" stroke-width="1.8"/>"#,
            pal.node_fill, pal.accent
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="13" font-weight="700" fill="{}">{}</text>"#,
            x + box_w / 2.0,
            y + 21.0,
            pal.text,
            xml_escape(ent)
        ));
        svg.push('\n');
        for (ai, attr) in attrs.iter().enumerate() {
            svg.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" font-size="11" font-family="monospace" fill="{}">{}</text>"#,
                x + 10.0,
                y + 44.0 + (ai as f64) * 18.0,
                pal.text,
                xml_escape(&truncate_label(attr, 26))
            ));
            svg.push('\n');
        }
    }

    for (a, b, lbl) in &rels {
        if let (Some(&(x1, y1)), Some(&(x2, y2))) = (centers.get(a), centers.get(b)) {
            let sx = x1 + box_w / 2.0;
            let ex = x2 - box_w / 2.0;
            svg.push_str(&format!(
                r#"  <line x1="{sx:.1}" y1="{y1:.1}" x2="{ex:.1}" y2="{y2:.1}" stroke="{}" stroke-width="1.8"/>"#,
                pal.edge
            ));
            svg.push('\n');
            svg.push_str(&format!(
                r#"  <text x="{:.1}" y="{:.1}" text-anchor="middle" font-size="10.5" fill="{}">{}</text>"#,
                (sx + ex) / 2.0,
                y1 - 8.0,
                pal.text,
                xml_escape(lbl)
            ));
            svg.push('\n');
        }
    }

    svg.push_str("</svg>\n");
    svg
}

fn render_pie(source: &str, pal: ThemePalette) -> Result<String> {
    let mut title = String::from("Distribution");
    let mut slices: Vec<(String, f64)> = Vec::new();

    for line in source.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with("%%") {
            continue;
        }
        if let Some(rest) = t.strip_prefix("pie") {
            let r = rest.trim();
            if let Some(ti) = r.strip_prefix("title ") {
                title = ti.trim().to_string();
            }
            continue;
        }
        if let Some(ti) = t.strip_prefix("title ") {
            title = ti.trim().to_string();
            continue;
        }
        if let Some((lhs, rhs)) = t.split_once(':') {
            let label = lhs.trim().trim_matches('"').to_string();
            if let Ok(val) = rhs.trim().parse::<f64>() {
                if val > 0.0 && val.is_finite() {
                    slices.push((label, val));
                }
            }
        }
    }

    if slices.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "pie diagram has no positive slices".into(),
        ));
    }
    let total: f64 = slices.iter().map(|(_, v)| *v).sum();
    let width = 560.0f64;
    let height = 300.0_f64.max(92.0 + (slices.len() as f64) * 26.0);
    let cx = 165.0f64;
    let cy = 165.0f64;
    let r = 105.0f64;
    let mid = marker_id_for(source);

    let mut svg = svg_header(width, height, pal, &mid);
    svg.push_str(&format!(
        r#"  <text x="{:.1}" y="30" text-anchor="middle" font-size="15" font-weight="700" fill="{}">{}</text>"#,
        width / 2.0,
        pal.text,
        xml_escape(&title)
    ));
    svg.push('\n');

    let mut start_angle = -std::f64::consts::FRAC_PI_2;
    for (idx, (label, val)) in slices.iter().enumerate() {
        let frac = val / total;
        let sweep = frac * std::f64::consts::TAU;
        let end_angle = start_angle + sweep;
        let color = OKABE_ITO[idx % OKABE_ITO.len()];

        if slices.len() == 1 {
            svg.push_str(&format!(
                r#"  <circle cx="{cx:.1}" cy="{cy:.1}" r="{r:.1}" fill="{color}" stroke="{}" stroke-width="1.5"/>"#,
                pal.bg
            ));
        } else {
            let x1 = cx + r * start_angle.cos();
            let y1 = cy + r * start_angle.sin();
            let x2 = cx + r * end_angle.cos();
            let y2 = cy + r * end_angle.sin();
            // SVG elliptical arc `large-arc-flag` switches to `1` for slices > 180 deg (`pi` rad).
            let large_arc = if sweep > std::f64::consts::PI { 1 } else { 0 };
            svg.push_str(&format!(
                r#"  <path d="M {cx:.1} {cy:.1} L {x1:.1} {y1:.1} A {r:.1} {r:.1} 0 {large_arc} 1 {x2:.1} {y2:.1} Z" fill="{color}" stroke="{}" stroke-width="1.5"/>"#,
                pal.bg
            ));
        }
        svg.push('\n');

        let ly = 72.0 + (idx as f64) * 26.0;
        svg.push_str(&format!(
            r#"  <rect x="310" y="{:.1}" width="14" height="14" rx="2" fill="{color}"/>"#,
            ly - 11.0
        ));
        svg.push('\n');
        svg.push_str(&format!(
            r#"  <text x="332" y="{ly:.1}" font-size="12" fill="{}">{} ({:.1}%)</text>"#,
            pal.text,
            xml_escape(label),
            frac * 100.0
        ));
        svg.push('\n');

        start_angle = end_angle;
    }

    svg.push_str("</svg>\n");
    Ok(svg)
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn compiles_all_six_diagram_families_and_escapes_xss() {
        let cases = [
            "flowchart TD\n  subgraph Core\n    A[<script>alert(1)</script>] -->|ok| B(Done)\n  end\n",
            "sequenceDiagram\n  Alice->>Bob: Hello & welcome\n  Bob-->>Alice: Ack\n",
            "stateDiagram-v2\n  [*] --> Idle\n  Idle --> Running: start\n",
            "classDiagram\n  class Engine {\n    +run()\n  }\n  Engine --> Core\n",
            "erDiagram\n  SAMPLE ||--o{ VARIANT : has\n",
            "pie title Callers\n  \"ExomeDepth\" : 45\n  \"GATK-gCNV\" : 55\n",
        ];
        for (i, src) in cases.iter().enumerate() {
            let theme = match i % 3 {
                0 => MermaidTheme::Light,
                1 => MermaidTheme::Dark,
                _ => MermaidTheme::Sepia,
            };
            let svg = compile_mermaid(src, theme).unwrap();
            validate_well_formed_xml(&svg).unwrap();
            assert!(!svg.contains("<script>"));
        }

        // Leading comments/blank lines, chained edges, nested brackets, self-message
        let seq = "\n%% comment\nsequenceDiagram\n  Alice->>Alice: SelfPing\n  Alice->>Bob: Hi\n";
        let seq_svg = compile_mermaid(seq, MermaidTheme::Light).unwrap();
        validate_well_formed_xml(&seq_svg).unwrap();
        assert!(seq_svg.contains("SelfPing"));

        let chain = "flowchart RL\n  A(Step [1]) --> B --> C\n";
        let chain_svg = compile_mermaid(chain, MermaidTheme::Dark).unwrap();
        validate_well_formed_xml(&chain_svg).unwrap();
        assert!(chain_svg.contains("Step [1]"));
    }
}
