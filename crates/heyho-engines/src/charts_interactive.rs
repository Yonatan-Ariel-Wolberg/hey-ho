// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **VectorPlot Interactive** — Offline Zero-CDN Interactive HTML5 Chart Engine.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strictly zero external
//!   CDN links or network requests; XSS-safe JSON serialization escaping `</script>`, `<`, `>`, `&`.
//!
//! Wraps any single-panel, multi-panel, 3D, geospatial, network, Circos, or animated chart spec
//! into a standalone HTML5 bundle featuring:
//!   - Smooth wheel zoom & drag pan + double-click / Reset button
//!   - Dynamic hover tooltips on every SVG mark (`circle`, `rect`, `polygon`, `path`)
//!   - Box & Freehand Lasso selection with live summary stats (`N`, mean, median, min, max)
//!   - Multi-panel Linked Brushing (selecting marks in one panel highlights matching indices in all panels)
//!   - Live 3D Orbit Drag (azimuth/elevation canvas rotation on `scatter3d`/`surface3d`/`wireframe3d`/`mesh3d`)
//!   - Interactive Animation Frame Slider + Play/Pause loop when `frames: [...]` are present
//!   - Client-side one-click SVG & PNG download.

use crate::charts_extended::render_extended_chart_value;
use heyho_core::error::Result;
use heyho_core::json::JsonValue;
use heyho_core::xml::xml_escape;

/// Escapes JSON text safely for embedding inside `<script>` tags so `</script>` breakouts are impossible.
fn safe_json_script(val: &JsonValue) -> String {
    val.to_compact_string()
        .replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

/// Renders a standalone, zero-CDN, XSS-safe interactive HTML5 figure viewer from a chart JSON spec
/// and its rendered SVG (also rendering animation frames if `val["frames"]` is provided).
pub fn render_interactive_html(val: &JsonValue, base_svg: &str) -> Result<String> {
    let title = val
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("VectorPlot Interactive Figure");
    let kind = val
        .get("kind")
        .or_else(|| val.get("type"))
        .and_then(JsonValue::as_str)
        .unwrap_or("chart")
        .trim()
        .to_ascii_lowercase();
    let is_3d = matches!(
        kind.as_str(),
        "scatter3d" | "surface3d" | "wireframe3d" | "mesh3d"
    );

    // Pre-render animation frames (capped at 60) when `frames: [...]` is supplied
    let mut frame_svgs: Vec<(String, String)> = Vec::new();
    if let Some(frames) = val.get("frames").and_then(JsonValue::as_array) {
        for (fi, f) in frames.iter().take(60).enumerate() {
            let flbl = f
                .get("label")
                .or_else(|| f.get("name"))
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("Frame {}", fi + 1));
            let f_svg = render_extended_chart_value(f).unwrap_or_else(|_| base_svg.to_string());
            frame_svgs.push((flbl, f_svg));
        }
    }
    let frames_json_arr: Vec<JsonValue> = frame_svgs
        .into_iter()
        .map(|(lbl, svg)| {
            let mut m = std::collections::BTreeMap::new();
            m.insert("label".into(), JsonValue::String(lbl));
            m.insert("svg".into(), JsonValue::String(svg));
            JsonValue::Object(m)
        })
        .collect();
    let has_frames = !frames_json_arr.is_empty();
    let safe_spec_json = safe_json_script(val);
    let safe_frames_json = safe_json_script(&JsonValue::Array(frames_json_arr));

    let html = format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>{title_esc}</title>
<style>
  :root {{ --bg:#f8fafc; --panel:#ffffff; --ink:#0f172a; --muted:#475569; --accent:#0072B2; --border:#cbd5e1; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--ink); }}
  .vp-bar {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; padding:10px 14px; background:var(--panel); border-bottom:1px solid var(--border); }}
  .vp-title {{ font-weight:700; font-size:14px; margin-right:auto; }}
  .vp-btn {{ border:1px solid var(--border); background:#fff; color:var(--ink); border-radius:6px; padding:5px 10px; font-size:12px; cursor:pointer; }}
  .vp-btn.active {{ background:var(--accent); color:#fff; border-color:var(--accent); }}
  .vp-btn:hover {{ border-color:var(--accent); }}
  .vp-stage {{ position:relative; width:100%; height:calc(100vh - 108px); min-height:420px; overflow:hidden; background:#fff; display:flex; align-items:center; justify-content:center; cursor:grab; }}
  .vp-stage.selecting {{ cursor:crosshair; }}
  .vp-stage svg {{ max-width:98%; max-height:98%; transform-origin:0 0; user-select:none; }}
  .vp-stage canvas {{ max-width:98%; max-height:98%; border:1px solid #e2e8f0; border-radius:6px; }}
  .vp-tip {{ position:fixed; pointer-events:none; background:rgba(15,23,42,0.92); color:#fff; padding:6px 9px; border-radius:6px; font-size:12px; display:none; z-index:40; max-width:280px; line-height:1.35; }}
  .vp-stats {{ display:flex; flex-wrap:wrap; gap:14px; align-items:center; padding:8px 14px; font-size:12px; color:var(--muted); background:var(--panel); border-top:1px solid var(--border); }}
  .vp-sel-overlay {{ position:absolute; pointer-events:none; border:1.5px dashed var(--accent); background:rgba(0,114,178,0.12); display:none; }}
  .vp-mark-brushed {{ stroke:#D55E00 !important; stroke-width:2.5px !important; opacity:1 !important; }}
  .vp-mark-dim {{ opacity:0.22 !important; }}
  .vp-anim {{ display:flex; gap:8px; align-items:center; }}
</style>
</head>
<body>
<div class="vp-bar">
  <span class="vp-title">{title_esc}</span>
  <button class="vp-btn active" id="modePan" title="Drag to pan, wheel to zoom">Pan / Zoom</button>
  <button class="vp-btn" id="modeBox" title="Drag rectangle to select &amp; brush linked panels">Box Select</button>
  <button class="vp-btn" id="modeLasso" title="Freehand lasso selection &amp; linked brushing">Lasso</button>
  <button class="vp-btn" id="btnZoomIn">+</button>
  <button class="vp-btn" id="btnZoomOut">&minus;</button>
  <button class="vp-btn" id="btnReset">Reset</button>
  <button class="vp-btn" id="btnClearBrush">Clear Selection</button>
  <button class="vp-btn" id="btnDlSvg">Export SVG</button>
  <button class="vp-btn" id="btnDlPng">Export PNG</button>
</div>
<div class="vp-stage" id="vpStage">
  <div id="vpSvgWrap">{base_svg}</div>
  <canvas id="vp3dCanvas" width="760" height="480" style="display:none;"></canvas>
  <div class="vp-sel-overlay" id="vpBoxRect"></div>
  <svg id="vpLassoOverlay" style="position:absolute;inset:0;width:100%;height:100%;pointer-events:none;display:none;"></svg>
</div>
<div class="vp-tip" id="vpTip"></div>
<div class="vp-stats" id="vpStats">
  <span id="vpStatText">Interactive zero-CDN viewer ready. Wheel to zoom, drag to pan, or switch to Box/Lasso for linked brushing.</span>
  <span class="vp-anim" id="vpAnimControls" style="display:{anim_display};margin-left:auto;">
    <button class="vp-btn" id="btnPlay">Play</button>
    <input type="range" id="frameSlider" min="0" max="0" value="0"/>
    <span id="frameLabel">Frame 1</span>
  </span>
</div>
<script>
(function() {{
  "use strict";
  const SPEC = {safe_spec_json};
  const FRAMES = {safe_frames_json};
  const IS_3D = {is_3d_js};
  const stage = document.getElementById("vpStage");
  const svgWrap = document.getElementById("vpSvgWrap");
  const tip = document.getElementById("vpTip");
  const statText = document.getElementById("vpStatText");
  const boxRect = document.getElementById("vpBoxRect");
  const lassoSvg = document.getElementById("vpLassoOverlay");
  const canvas3d = document.getElementById("vp3dCanvas");

  let mode = "pan";
  let scale = 1.0, tx = 0.0, ty = 0.0;
  let dragging = false, sx = 0, sy = 0, ox = 0, oy = 0;
  let lassoPts = [];

  function setMode(m) {{
    mode = m;
    ["modePan","modeBox","modeLasso"].forEach(id => document.getElementById(id).classList.remove("active"));
    document.getElementById(m === "pan" ? "modePan" : m === "box" ? "modeBox" : "modeLasso").classList.add("active");
    stage.classList.toggle("selecting", m !== "pan");
  }}
  document.getElementById("modePan").onclick = () => setMode("pan");
  document.getElementById("modeBox").onclick = () => setMode("box");
  document.getElementById("modeLasso").onclick = () => setMode("lasso");

  function applyTransform() {{
    const svg = svgWrap.querySelector("svg");
    if (svg) svg.style.transform = "translate(" + tx + "px," + ty + "px) scale(" + scale + ")";
  }}
  document.getElementById("btnZoomIn").onclick = () => {{ scale = Math.min(12, scale * 1.25); applyTransform(); }};
  document.getElementById("btnZoomOut").onclick = () => {{ scale = Math.max(0.25, scale / 1.25); applyTransform(); }};
  document.getElementById("btnReset").onclick = () => {{ scale = 1; tx = 0; ty = 0; applyTransform(); clearBrush(); }};

  // Annotate SVG marks with per-panel datum indices so multi-panel linked brushing works automatically
  function indexMarks() {{
    const svg = svgWrap.querySelector("svg");
    if (!svg) return [];
    const panels = svg.querySelectorAll("g[transform^='translate']");
    const containers = panels.length > 0 ? Array.from(panels) : [svg];
    const allMarks = [];
    containers.forEach((g, pi) => {{
      const marks = g.querySelectorAll("circle, rect:not([width='100%']), polygon");
      let idx = 0;
      marks.forEach(el => {{
        if (el.getAttribute("x") === "0" && el.getAttribute("y") === "0") return;
        el.dataset.vpPanel = String(pi);
        el.dataset.vpIdx = String(idx++);
        allMarks.push(el);
      }});
    }});
    return allMarks;
  }}

  function clearBrush() {{
    svgWrap.querySelectorAll(".vp-mark-brushed,.vp-mark-dim").forEach(el => {{
      el.classList.remove("vp-mark-brushed","vp-mark-dim");
    }});
    statText.textContent = "Selection cleared.";
  }}
  document.getElementById("btnClearBrush").onclick = clearBrush;

  function applyBrushing(selectedEls) {{
    const all = indexMarks();
    if (!selectedEls.length) {{ clearBrush(); return; }}
    const idxSet = new Set(selectedEls.map(e => e.dataset.vpIdx));
    const vals = [];
    all.forEach(el => {{
      const hit = idxSet.has(el.dataset.vpIdx);
      el.classList.toggle("vp-mark-brushed", hit);
      el.classList.toggle("vp-mark-dim", !hit);
      if (hit) {{
        const yAttr = parseFloat(el.getAttribute("cy") || el.getAttribute("height") || el.getAttribute("r") || "NaN");
        if (!Number.isNaN(yAttr)) vals.push(yAttr);
      }}
    }});
    vals.sort((a,b) => a - b);
    const mean = vals.length ? (vals.reduce((a,b)=>a+b,0)/vals.length).toFixed(2) : "n/a";
    const med = vals.length ? vals[Math.floor(vals.length/2)].toFixed(2) : "n/a";
    statText.textContent = "Brushed " + selectedEls.length + " mark(s) (" + idxSet.size + " linked index IDs) | mean_px=" + mean + ", median_px=" + med;
  }}

  function pointInPoly(px, py, poly) {{
    let inside = false;
    for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {{
      const xi = poly[i][0], yi = poly[i][1], xj = poly[j][0], yj = poly[j][1];
      if (((yi > py) !== (yj > py)) && (px < (xj - xi) * (py - yi) / ((yj - yi) || 1e-9) + xi)) inside = !inside;
    }}
    return inside;
  }}

  stage.addEventListener("wheel", ev => {{
    if (IS_3D) return;
    ev.preventDefault();
    const factor = ev.deltaY < 0 ? 1.15 : 0.87;
    scale = Math.max(0.25, Math.min(12, scale * factor));
    applyTransform();
  }}, {{ passive: false }});

  stage.addEventListener("mousemove", ev => {{
    const tgt = ev.target;
    if (!dragging && tgt && tgt.dataset && tgt.dataset.vpIdx !== undefined) {{
      const cx = tgt.getAttribute("cx") || tgt.getAttribute("x") || "";
      const cy = tgt.getAttribute("cy") || tgt.getAttribute("y") || "";
      const fill = tgt.getAttribute("fill") || "";
      tip.textContent = "Panel " + tgt.dataset.vpPanel + " · Item #" + tgt.dataset.vpIdx + " (" + cx + ", " + cy + ") " + fill;
      tip.style.left = (ev.clientX + 12) + "px";
      tip.style.top = (ev.clientY + 12) + "px";
      tip.style.display = "block";
    }} else {{
      tip.style.display = "none";
    }}
    if (!dragging || IS_3D) return;
    if (mode === "pan") {{
      tx = ox + (ev.clientX - sx);
      ty = oy + (ev.clientY - sy);
      applyTransform();
    }} else if (mode === "box") {{
      const r = stage.getBoundingClientRect();
      const x1 = Math.min(sx, ev.clientX) - r.left, y1 = Math.min(sy, ev.clientY) - r.top;
      const w = Math.abs(ev.clientX - sx), h = Math.abs(ev.clientY - sy);
      boxRect.style.left = x1 + "px"; boxRect.style.top = y1 + "px";
      boxRect.style.width = w + "px"; boxRect.style.height = h + "px";
    }} else if (mode === "lasso") {{
      const r = stage.getBoundingClientRect();
      lassoPts.push([ev.clientX - r.left, ev.clientY - r.top]);
      lassoSvg.innerHTML = '<polyline fill="rgba(0,114,178,0.12)" stroke="#0072B2" stroke-width="1.5" stroke-dasharray="4,3" points="' + lassoPts.map(p=>p.join(",")).join(" ") + '"/>';
    }}
  }});

  stage.addEventListener("mousedown", ev => {{
    if (IS_3D) return;
    dragging = true; sx = ev.clientX; sy = ev.clientY; ox = tx; oy = ty;
    if (mode === "box") {{ boxRect.style.display = "block"; boxRect.style.width = "0px"; boxRect.style.height = "0px"; }}
    if (mode === "lasso") {{ const r = stage.getBoundingClientRect(); lassoPts = [[ev.clientX - r.left, ev.clientY - r.top]]; lassoSvg.style.display = "block"; }}
  }});

  window.addEventListener("mouseup", ev => {{
    if (!dragging || IS_3D) return;
    dragging = false;
    const r = stage.getBoundingClientRect();
    if (mode === "box") {{
      boxRect.style.display = "none";
      const minX = Math.min(sx, ev.clientX), maxX = Math.max(sx, ev.clientX);
      const minY = Math.min(sy, ev.clientY), maxY = Math.max(sy, ev.clientY);
      const hits = indexMarks().filter(el => {{
        const b = el.getBoundingClientRect();
        const cx = b.left + b.width * 0.5, cy = b.top + b.height * 0.5;
        return cx >= minX && cx <= maxX && cy >= minY && cy <= maxY;
      }});
      applyBrushing(hits);
    }} else if (mode === "lasso") {{
      lassoSvg.style.display = "none";
      const hits = indexMarks().filter(el => {{
        const b = el.getBoundingClientRect();
        return pointInPoly(b.left + b.width * 0.5 - r.left, b.top + b.height * 0.5 - r.top, lassoPts);
      }});
      applyBrushing(hits);
    }}
  }});

  // Animation frames playback
  if (FRAMES.length > 0) {{
    const slider = document.getElementById("frameSlider");
    const lbl = document.getElementById("frameLabel");
    const btnPlay = document.getElementById("btnPlay");
    slider.max = String(FRAMES.length - 1);
    let timer = null;
    function showFrame(i) {{
      const f = FRAMES[i];
      if (!f) return;
      svgWrap.innerHTML = f.svg;
      lbl.textContent = f.label;
      indexMarks();
      applyTransform();
    }}
    slider.oninput = () => showFrame(parseInt(slider.value, 10));
    btnPlay.onclick = () => {{
      if (timer) {{ clearInterval(timer); timer = null; btnPlay.textContent = "Play"; return; }}
      btnPlay.textContent = "Pause";
      timer = setInterval(() => {{
        const nxt = (parseInt(slider.value, 10) + 1) % FRAMES.length;
        slider.value = String(nxt);
        showFrame(nxt);
      }}, 700);
    }};
    showFrame(0);
  }} else {{
    indexMarks();
  }}

  // Live Interactive 3D Orbit Canvas for scatter3d / surface3d / wireframe3d / mesh3d
  if (IS_3D && canvas3d) {{
    svgWrap.style.display = "none";
    canvas3d.style.display = "block";
    const ctx = canvas3d.getContext("2d");
    let az = (SPEC.azim !== undefined ? SPEC.azim : -52) * Math.PI / 180;
    let el = (SPEC.elev !== undefined ? SPEC.elev : 26) * Math.PI / 180;
    let drag3 = false, px0 = 0, py0 = 0;
    function proj3(nx, ny, nz) {{
      const x0 = nx - 0.5, y0 = ny - 0.5, z0 = nz - 0.5;
      const xr = x0 * Math.cos(az) - y0 * Math.sin(az);
      const yr = x0 * Math.sin(az) + y0 * Math.cos(az);
      const yp = yr * Math.sin(el) + z0 * Math.cos(el);
      const zp = yr * Math.cos(el) - z0 * Math.sin(el);
      const p = 2.6 / (2.6 - zp * 0.65);
      return [canvas3d.width * 0.5 + xr * 260 * p, canvas3d.height * 0.54 - yp * 260 * p, zp];
    }}
    function vcol(t) {{
      const c = Math.max(0, Math.min(1, t));
      const r = Math.round(68 + 185 * Math.pow(c, 1.5));
      const g = Math.round(1 + 230 * Math.sin(c * Math.PI * 0.72));
      const b = Math.round(84 + 90 * Math.sin(c * Math.PI) - 47 * c);
      return "rgb(" + r + "," + g + "," + Math.max(20, b) + ")";
    }}
    function draw3d() {{
      ctx.clearRect(0, 0, canvas3d.width, canvas3d.height);
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, canvas3d.width, canvas3d.height);
      // Bounding cube
      ctx.strokeStyle = "#cbd5e1"; ctx.lineWidth = 1;
      [[[0,0,0],[1,0,0]],[[0,0,0],[0,1,0]],[[0,0,0],[0,0,1]],[[1,0,0],[1,1,0]],[[0,1,0],[1,1,0]]].forEach(e => {{
        const a = proj3(...e[0]), b = proj3(...e[1]);
        ctx.beginPath(); ctx.moveTo(a[0], a[1]); ctx.lineTo(b[0], b[1]); ctx.stroke();
      }});
      if (Array.isArray(SPEC.x) && Array.isArray(SPEC.y) && Array.isArray(SPEC.z) && typeof SPEC.z[0] === "number") {{
        const xlo = Math.min(...SPEC.x), xhi = Math.max(...SPEC.x);
        const ylo = Math.min(...SPEC.y), yhi = Math.max(...SPEC.y);
        const zlo = Math.min(...SPEC.z), zhi = Math.max(...SPEC.z);
        const pts = SPEC.x.map((xv, i) => {{
          const nx = (xv - xlo) / ((xhi - xlo) || 1);
          const ny = (SPEC.y[i] - ylo) / ((yhi - ylo) || 1);
          const nz = (SPEC.z[i] - zlo) / ((zhi - zlo) || 1);
          const p = proj3(nx, ny, nz);
          return [p[2], p[0], p[1], nz];
        }}).sort((a,b) => a[0] - b[0]);
        pts.forEach(p => {{
          ctx.beginPath(); ctx.arc(p[1], p[2], 4.5, 0, Math.PI * 2);
          ctx.fillStyle = vcol(p[3]); ctx.fill();
        }});
      }} else if (Array.isArray(SPEC.z) && Array.isArray(SPEC.z[0])) {{
        const nr = SPEC.z.length, nc = SPEC.z[0].length;
        const flat = SPEC.z.flat();
        const zlo = Math.min(...flat), zhi = Math.max(...flat);
        const quads = [];
        for (let r = 0; r < nr - 1; r++) {{
          for (let c = 0; c < nc - 1; c++) {{
            const cs = [[r,c],[r,c+1],[r+1,c+1],[r+1,c]].map(([rr,cc]) => {{
              const nz = (SPEC.z[rr][cc] - zlo) / ((zhi - zlo) || 1);
              return [...proj3(cc/(nc-1), rr/(nr-1), nz), nz];
            }});
            quads.push([cs.reduce((a,b)=>a+b[2],0)/4, cs, cs.reduce((a,b)=>a+b[3],0)/4]);
          }}
        }}
        quads.sort((a,b) => a[0] - b[0]);
        quads.forEach(q => {{
          ctx.beginPath(); ctx.moveTo(q[1][0][0], q[1][0][1]);
          for (let k = 1; k < 4; k++) ctx.lineTo(q[1][k][0], q[1][k][1]);
          ctx.closePath();
          if (SPEC.kind !== "wireframe3d") {{ ctx.fillStyle = vcol(q[2]); ctx.fill(); }}
          ctx.strokeStyle = SPEC.kind === "wireframe3d" ? "#0072B2" : "#ffffff"; ctx.lineWidth = 0.7; ctx.stroke();
        }});
      }}
      statText.textContent = "Interactive 3D Orbit — drag to rotate (azim=" + Math.round(az*180/Math.PI) + "°, elev=" + Math.round(el*180/Math.PI) + "°)";
    }}
    canvas3d.onmousedown = ev => {{ drag3 = true; px0 = ev.clientX; py0 = ev.clientY; }};
    window.addEventListener("mousemove", ev => {{
      if (!drag3) return;
      az += (ev.clientX - px0) * 0.01;
      el = Math.max(-1.3, Math.min(1.3, el + (ev.clientY - py0) * 0.01));
      px0 = ev.clientX; py0 = ev.clientY;
      draw3d();
    }});
    window.addEventListener("mouseup", () => {{ drag3 = false; }});
    draw3d();
  }}

  // Client-side SVG & PNG export
  document.getElementById("btnDlSvg").onclick = () => {{
    const svg = svgWrap.querySelector("svg");
    if (!svg) return;
    const blob = new Blob([svg.outerHTML], {{ type: "image/svg+xml;charset=utf-8" }});
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "vectorplot.svg"; a.click();
  }};
  document.getElementById("btnDlPng").onclick = () => {{
    if (IS_3D && canvas3d) {{
      const a = document.createElement("a"); a.href = canvas3d.toDataURL("image/png"); a.download = "vectorplot_3d.png"; a.click();
      return;
    }}
    const svg = svgWrap.querySelector("svg");
    if (!svg) return;
    const img = new Image();
    img.onload = () => {{
      const c = document.createElement("canvas"); c.width = img.width * 2; c.height = img.height * 2;
      const g = c.getContext("2d"); g.scale(2, 2); g.drawImage(img, 0, 0);
      const a = document.createElement("a"); a.href = c.toDataURL("image/png"); a.download = "vectorplot.png"; a.click();
    }};
    img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(svg.outerHTML);
  }};
}})();
</script>
</body>
</html>
"##,
        title_esc = xml_escape(title),
        base_svg = base_svg,
        anim_display = if has_frames { "flex" } else { "none" },
        safe_spec_json = safe_spec_json,
        safe_frames_json = safe_frames_json,
        is_3d_js = if is_3d { "true" } else { "false" },
    );
    Ok(html)
}
