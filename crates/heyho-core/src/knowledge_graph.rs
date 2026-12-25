//! **`NexusGraph`** — Bidirectional Personal Knowledge Management (PKM) & SVG Knowledge Graph Engine.
//!
//! - **Crate / Layer:** `heyho-core` (Exclusive `hey-ho` Knowledge-Graph Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-level `#![forbid(unsafe_code)]`; recursive directory
//!   scanning skips `.git`/`target`/`node_modules`/`.heyho` and jails paths via `safe_join`
//!   (blocking symlink escapes), while emitted SVG graphs pass `xml_escape` + `validate_well_formed_xml`.
//! - **Key Public APIs:** `NexusGraph` (`KnowledgeGraph`), `NoteInput`, `WikiLink`, `NoteNode`,
//!   `UnlinkedMention`, `HubNote`, `SvgGraphOptions`, `generate_zettelkasten_uid`,
//!   `generate_zettelkasten_uid_at`, `generate_unique_zettelkasten_uid`, `extract_wikilinks`,
//!   `extract_inline_tags`.
//!
//! Parses `[[wikilinks]]` (aliases, headings, `![[embeds]]`), `#nested/tags`, and YAML frontmatter
//! to compute backlinks, word-boundary unlinked mentions, hubs/orphans, BFS shortest paths,
//! Zettelkasten UTC timestamp UIDs, and interactive standalone SVG knowledge maps.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::fs_safe::safe_join;
use crate::xml::{validate_well_formed_xml, xml_escape};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Locked product alias for [`KnowledgeGraph`].
pub type NexusGraph = KnowledgeGraph;

/// Raw note input used to construct a [`KnowledgeGraph`] in memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteInput {
    pub id: String,
    pub path: String,
    pub content: String,
}

/// One parsed `[[wikilink]]` reference inside a note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WikiLink {
    pub raw_target: String,
    pub heading: Option<String>,
    pub alias: Option<String>,
    pub is_embed: bool,
    pub resolved_id: Option<String>,
    pub line_number: usize,
}

/// Parsed note vertex in [`KnowledgeGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteNode {
    pub id: String,
    pub path: String,
    pub title: String,
    pub uid: Option<String>,
    pub aliases: Vec<String>,
    pub tags: Vec<String>,
    pub outgoing_links: Vec<WikiLink>,
    pub body: String,
}

/// An unlinked textual mention of another note's title or alias.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlinkedMention {
    pub source_note_id: String,
    pub target_note_id: String,
    pub matched_term: String,
    pub line_number: usize,
    pub snippet: String,
}

/// Centrality metrics for a high-connectivity hub note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubNote {
    pub note_id: String,
    pub title: String,
    pub in_degree: usize,
    pub out_degree: usize,
    pub total_degree: usize,
}

/// Configuration for [`KnowledgeGraph::render_svg`].
#[derive(Clone, Debug, PartialEq)]
pub struct SvgGraphOptions {
    pub title: String,
    pub width: usize,
    pub height: usize,
    pub iterations: usize,
    pub interactive: bool,
}

impl Default for SvgGraphOptions {
    fn default() -> Self {
        Self {
            title: "NexusGraph Knowledge Map".to_string(),
            width: 960,
            height: 640,
            iterations: 80,
            interactive: true,
        }
    }
}

/// Bidirectional workspace knowledge graph (**NexusGraph**).
#[derive(Clone, Debug, Default)]
pub struct KnowledgeGraph {
    pub notes: BTreeMap<String, NoteNode>,
    backlinks: BTreeMap<String, Vec<String>>,
    tag_index: BTreeMap<String, Vec<String>>,
}

impl KnowledgeGraph {
    /// Builds a [`KnowledgeGraph`] from an in-memory slice of [`NoteInput`] records.
    #[must_use]
    pub fn from_notes(inputs: &[NoteInput]) -> Self {
        let mut notes: BTreeMap<String, NoteNode> = BTreeMap::new();
        // Lookup map: normalized key -> canonical note ID
        let mut lookup: BTreeMap<String, String> = BTreeMap::new();

        for input in inputs {
            let (fm, body) = parse_yaml_frontmatter(&input.content);
            let title = fm
                .title
                .clone()
                .or_else(|| first_markdown_heading(&body))
                .unwrap_or_else(|| input.id.clone());

            let mut tag_set: BTreeSet<String> = BTreeSet::new();
            for t in fm.tags {
                let norm = normalize_tag(&t);
                if !norm.is_empty() {
                    tag_set.insert(norm);
                }
            }
            for t in extract_inline_tags(&body) {
                tag_set.insert(t);
            }

            let raw_links = extract_wikilinks(&body);
            let node = NoteNode {
                id: input.id.clone(),
                path: input.path.clone(),
                title: title.clone(),
                uid: fm.uid,
                aliases: fm.aliases.clone(),
                tags: tag_set.into_iter().collect(),
                outgoing_links: raw_links,
                body,
            };

            // Deterministic resolution precedence: explicit note ID wins first (`insert`), then
            // path without extension, path stem, title, Zettelkasten UID, and frontmatter aliases
            // (`or_insert_with`) so ambiguous aliases never hijack canonical note IDs.
            lookup.insert(normalize_key(&input.id), input.id.clone());
            let path_no_ext = strip_markdown_ext(&input.path);
            lookup
                .entry(normalize_key(path_no_ext))
                .or_insert_with(|| input.id.clone());
            if let Some(stem) = path_no_ext.rsplit('/').next() {
                lookup
                    .entry(normalize_key(stem))
                    .or_insert_with(|| input.id.clone());
            }
            lookup
                .entry(normalize_key(&title))
                .or_insert_with(|| input.id.clone());
            if let Some(ref uid) = node.uid {
                lookup
                    .entry(normalize_key(uid))
                    .or_insert_with(|| input.id.clone());
            }
            for alias in &fm.aliases {
                let k = normalize_key(alias);
                if !k.is_empty() {
                    lookup.entry(k).or_insert_with(|| input.id.clone());
                }
            }

            notes.insert(input.id.clone(), node);
        }

        // Resolve wikilinks and populate backlinks & tag index
        let mut backlink_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut tag_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

        for id in notes.keys() {
            backlink_sets.insert(id.clone(), BTreeSet::new());
        }

        for (source_id, node) in &mut notes {
            for link in &mut node.outgoing_links {
                let target_norm = normalize_key(strip_markdown_ext(&link.raw_target));
                let resolved = lookup.get(&target_norm).cloned().or_else(|| {
                    link.raw_target
                        .rsplit('/')
                        .next()
                        .and_then(|s| lookup.get(&normalize_key(strip_markdown_ext(s))).cloned())
                });
                if let Some(ref target_id) = resolved {
                    if let Some(set) = backlink_sets.get_mut(target_id) {
                        set.insert(source_id.clone());
                    }
                }
                link.resolved_id = resolved;
            }
            for tag in &node.tags {
                tag_sets
                    .entry(tag.clone())
                    .or_default()
                    .insert(source_id.clone());
            }
        }

        let backlinks = backlink_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let tag_index = tag_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();

        Self {
            notes,
            backlinks,
            tag_index,
        }
    }

    /// Recursively scans `root` for Markdown/plain-text notes and constructs a [`KnowledgeGraph`].
    /// Skips `.git`, `target`, `node_modules`, `.heyho`, and blocks symlink escapes outside `root`.
    pub fn scan_dir(root: &Path) -> Result<Self> {
        if !root.exists() || !root.is_dir() {
            return Err(HeyHoError::NotFound(format!(
                "knowledge graph directory not found: {}",
                root.display()
            )));
        }
        let mut inputs = Vec::new();
        collect_notes_recursive(root, root, &mut inputs)?;
        inputs.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(Self::from_notes(&inputs))
    }

    /// Returns the complete backlinks map (`target_note_id -> sorted list of linking source note IDs`).
    #[must_use]
    pub fn backlinks_map(&self) -> &BTreeMap<String, Vec<String>> {
        &self.backlinks
    }

    /// Returns all note IDs that link to `note_id`.
    #[must_use]
    pub fn backlinks(&self, note_id: &str) -> &[String] {
        self.backlinks
            .get(note_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Returns deduplicated resolved outgoing target IDs for `note_id`.
    #[must_use]
    pub fn outgoing_targets(&self, note_id: &str) -> Vec<String> {
        let Some(node) = self.notes.get(note_id) else {
            return Vec::new();
        };
        let mut set = BTreeSet::new();
        for link in &node.outgoing_links {
            if let Some(ref tid) = link.resolved_id {
                if tid != note_id {
                    set.insert(tid.clone());
                }
            }
        }
        set.into_iter().collect()
    }

    /// Returns all note IDs matching `tag` OR any nested descendant tag (`#tag/...`).
    #[must_use]
    pub fn notes_with_tag(&self, tag: &str) -> Vec<String> {
        let norm = normalize_tag(tag);
        if norm.is_empty() {
            return Vec::new();
        }
        let prefix = format!("{norm}/");
        let mut matched = BTreeSet::new();
        for (indexed_tag, ids) in &self.tag_index {
            if indexed_tag == &norm || indexed_tag.starts_with(&prefix) {
                for id in ids {
                    matched.insert(id.clone());
                }
            }
        }
        matched.into_iter().collect()
    }

    /// Returns the full exact tag-to-notes index.
    #[must_use]
    pub fn tag_index(&self) -> &BTreeMap<String, Vec<String>> {
        &self.tag_index
    }

    /// Returns all orphan notes (zero resolved incoming links AND zero resolved outgoing links).
    #[must_use]
    pub fn orphan_notes(&self) -> Vec<String> {
        self.notes
            .keys()
            .filter(|id| {
                let in_deg = self
                    .backlinks
                    .get(*id)
                    .map(|v| v.iter().filter(|src| *src != *id).count())
                    .unwrap_or(0);
                let out_deg = self.outgoing_targets(id).len();
                in_deg == 0 && out_deg == 0
            })
            .cloned()
            .collect()
    }

    /// Detects high-connectivity hub notes with `in_degree + out_degree >= min_degree`,
    /// ranked descending by total degree.
    #[must_use]
    pub fn hub_notes(&self, min_degree: usize) -> Vec<HubNote> {
        let mut hubs: Vec<HubNote> = self
            .notes
            .iter()
            .filter_map(|(id, node)| {
                let in_degree = self
                    .backlinks
                    .get(id)
                    .map(|v| v.iter().filter(|src| *src != id).count())
                    .unwrap_or(0);
                let out_degree = self.outgoing_targets(id).len();
                let total_degree = in_degree + out_degree;
                if total_degree >= min_degree {
                    Some(HubNote {
                        note_id: id.clone(),
                        title: node.title.clone(),
                        in_degree,
                        out_degree,
                        total_degree,
                    })
                } else {
                    None
                }
            })
            .collect();
        hubs.sort_by(|a, b| {
            b.total_degree
                .cmp(&a.total_degree)
                .then_with(|| b.in_degree.cmp(&a.in_degree))
                .then_with(|| a.note_id.cmp(&b.note_id))
        });
        hubs
    }

    /// Finds unlinked textual mentions of `target_note_id`'s title or aliases across all other notes.
    #[must_use]
    pub fn unlinked_mentions(&self, target_note_id: &str) -> Vec<UnlinkedMention> {
        let Some(target) = self.notes.get(target_note_id) else {
            return Vec::new();
        };
        let mut terms: Vec<String> = Vec::new();
        if target.title.chars().count() >= 2 {
            terms.push(target.title.clone());
        }
        for alias in &target.aliases {
            if alias.chars().count() >= 2 && !terms.iter().any(|t| t.eq_ignore_ascii_case(alias)) {
                terms.push(alias.clone());
            }
        }
        // Match longer terms first so phrases take precedence over short aliases
        terms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));

        let mut mentions = Vec::new();
        for (source_id, source) in &self.notes {
            if source_id == target_note_id {
                continue;
            }
            // Skip notes that already explicitly link to target_note_id
            let already_linked = source
                .outgoing_links
                .iter()
                .any(|l| l.resolved_id.as_deref() == Some(target_note_id));
            if already_linked {
                continue;
            }

            let mut in_fence = false;
            for (idx, line) in source.body.lines().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
                    in_fence = !in_fence;
                    continue;
                }
                if in_fence {
                    continue;
                }
                let cleaned = mask_code_and_wikilinks(line);
                for term in &terms {
                    if contains_whole_phrase_ci(&cleaned, term) {
                        mentions.push(UnlinkedMention {
                            source_note_id: source_id.clone(),
                            target_note_id: target_note_id.to_string(),
                            matched_term: term.clone(),
                            line_number: idx + 1,
                            snippet: line.trim().to_string(),
                        });
                        break;
                    }
                }
            }
        }
        mentions
    }

    /// Computes all unlinked mentions across every note in the graph.
    #[must_use]
    pub fn all_unlinked_mentions(&self) -> Vec<UnlinkedMention> {
        let mut all = Vec::new();
        for id in self.notes.keys() {
            all.extend(self.unlinked_mentions(id));
        }
        all
    }

    /// Finds the shortest path of note IDs from `from_id` to `to_id` via deterministic BFS.
    /// Set `undirected = true` to traverse both outgoing links and backlinks.
    #[must_use]
    pub fn shortest_path(
        &self,
        from_id: &str,
        to_id: &str,
        undirected: bool,
    ) -> Option<Vec<String>> {
        if !self.notes.contains_key(from_id) || !self.notes.contains_key(to_id) {
            return None;
        }
        if from_id == to_id {
            return Some(vec![from_id.to_string()]);
        }

        let mut queue: VecDeque<String> = VecDeque::new();
        let mut parent: BTreeMap<String, String> = BTreeMap::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();

        visited.insert(from_id.to_string());
        queue.push_back(from_id.to_string());

        while let Some(curr) = queue.pop_front() {
            let mut neighbors: BTreeSet<String> =
                self.outgoing_targets(&curr).into_iter().collect();
            if undirected {
                for bl in self.backlinks(&curr) {
                    if bl != &curr {
                        neighbors.insert(bl.clone());
                    }
                }
            }
            for next in neighbors {
                if visited.insert(next.clone()) {
                    parent.insert(next.clone(), curr.clone());
                    if next == to_id {
                        let mut path = vec![to_id.to_string()];
                        let mut p = to_id;
                        while let Some(prev) = parent.get(p) {
                            path.push(prev.clone());
                            p = prev.as_str();
                        }
                        path.reverse();
                        return Some(path);
                    }
                    queue.push_back(next);
                }
            }
        }
        None
    }

    /// Renders an interactive standalone SVG knowledge graph using a deterministic
    /// Fruchterman-Reingold force-directed layout (100% offline, zero external assets).
    pub fn render_svg(&self, opts: &SvgGraphOptions) -> Result<String> {
        let width = opts.width.max(320) as f64;
        let height = opts.height.max(240) as f64;
        let ids: Vec<String> = self.notes.keys().cloned().collect();
        let n = ids.len();

        // Build unique directed edges
        let mut edges: Vec<(usize, usize)> = Vec::new();
        let id_to_idx: BTreeMap<&str, usize> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| (id.as_str(), i))
            .collect();

        for (i, id) in ids.iter().enumerate() {
            for target in self.outgoing_targets(id) {
                if let Some(&j) = id_to_idx.get(target.as_str()) {
                    edges.push((i, j));
                }
            }
        }

        // Deterministic circular initial placement
        let cx = width / 2.0;
        let cy = height / 2.0;
        let radius = (width.min(height) * 0.34).max(40.0);
        let mut pos: Vec<(f64, f64)> = (0..n)
            .map(|i| {
                if n <= 1 {
                    (cx, cy)
                } else {
                    let angle = (2.0 * std::f64::consts::PI * (i as f64)) / (n as f64);
                    (cx + radius * angle.cos(), cy + radius * angle.sin())
                }
            })
            .collect();

        // Fruchterman-Reingold force-directed layout
        if n > 1 {
            let area = (width - 120.0).max(200.0) * (height - 120.0).max(160.0);
            let k = (area / (n as f64)).sqrt().max(24.0);
            let mut temp = (width.min(height) * 0.12).max(12.0);
            let iters = opts.iterations.clamp(1, 300);

            for _ in 0..iters {
                let mut disp = vec![(0.0f64, 0.0f64); n];

                // Repulsive forces
                for i in 0..n {
                    for j in (i + 1)..n {
                        let dx = pos[i].0 - pos[j].0;
                        let dy = pos[i].1 - pos[j].1;
                        let dist = (dx * dx + dy * dy).sqrt().max(0.5);
                        let force = (k * k) / dist;
                        let fx = (dx / dist) * force;
                        let fy = (dy / dist) * force;
                        disp[i].0 += fx;
                        disp[i].1 += fy;
                        disp[j].0 -= fx;
                        disp[j].1 -= fy;
                    }
                }

                // Attractive forces along edges
                for &(u, v) in &edges {
                    let dx = pos[u].0 - pos[v].0;
                    let dy = pos[u].1 - pos[v].1;
                    let dist = (dx * dx + dy * dy).sqrt().max(0.5);
                    let force = (dist * dist) / k;
                    let fx = (dx / dist) * force;
                    let fy = (dy / dist) * force;
                    disp[u].0 -= fx;
                    disp[u].1 -= fy;
                    disp[v].0 += fx;
                    disp[v].1 += fy;
                }

                // Gentle gravity toward center so disconnected orphans stay inside frame
                for i in 0..n {
                    disp[i].0 += (cx - pos[i].0) * 0.04;
                    disp[i].1 += (cy - pos[i].1) * 0.04;

                    let d_len = (disp[i].0 * disp[i].0 + disp[i].1 * disp[i].1)
                        .sqrt()
                        .max(0.001);
                    let step = d_len.min(temp);
                    pos[i].0 = (pos[i].0 + (disp[i].0 / d_len) * step).clamp(64.0, width - 64.0);
                    pos[i].1 = (pos[i].1 + (disp[i].1 / d_len) * step).clamp(68.0, height - 48.0);
                }
                temp *= 0.94;
            }
        }

        let orphans: BTreeSet<String> = self.orphan_notes().into_iter().collect();

        let mut svg = String::with_capacity(4096);
        svg.push_str(&format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {} {}\" width=\"{}\" height=\"{}\" role=\"img\" aria-label=\"{}\">\n",
            opts.width.max(320),
            opts.height.max(240),
            opts.width.max(320),
            opts.height.max(240),
            xml_escape(&opts.title)
        ));
        svg.push_str("  <defs>\n");
        svg.push_str("    <marker id=\"ng-arrow\" viewBox=\"0 0 10 10\" refX=\"18\" refY=\"5\" markerWidth=\"6\" markerHeight=\"6\" orient=\"auto-start-reverse\">\n");
        svg.push_str("      <path d=\"M 0 0 L 10 5 L 0 10 z\" fill=\"#94a3b8\"/>\n");
        svg.push_str("    </marker>\n");
        svg.push_str("  </defs>\n");
        svg.push_str("  <style>\n");
        svg.push_str(
            "    text { font-family: system-ui, -apple-system, 'Segoe UI', sans-serif; }\n",
        );
        svg.push_str("    .ng-title { font-size: 16px; font-weight: 700; fill: #0f172a; }\n");
        svg.push_str("    .ng-node { cursor: pointer; transition: opacity 0.15s ease; }\n");
        svg.push_str("    .ng-node.dimmed, .ng-edge.dimmed { opacity: 0.18; }\n");
        svg.push_str("    .ng-edge.active { stroke: #2563eb; stroke-width: 2.2; opacity: 1; }\n");
        svg.push_str("    .ng-label { font-size: 11px; font-weight: 600; fill: #1e293b; text-anchor: middle; }\n");
        svg.push_str("    .ng-legend { font-size: 10px; fill: #475569; }\n");
        svg.push_str("  </style>\n");
        svg.push_str(&format!(
            "  <rect x=\"0\" y=\"0\" width=\"{}\" height=\"{}\" fill=\"#f8fafc\"/>\n",
            opts.width.max(320),
            opts.height.max(240)
        ));
        svg.push_str(&format!(
            "  <text x=\"20\" y=\"28\" class=\"ng-title\">{}</text>\n",
            xml_escape(&opts.title)
        ));
        svg.push_str(&format!(
            "  <text x=\"20\" y=\"46\" class=\"ng-legend\">Notes: {n} | Links: {} | Orphans: {}</text>\n",
            edges.len(),
            orphans.len()
        ));

        // Edges
        svg.push_str("  <g id=\"ng-edges\">\n");
        for &(u, v) in &edges {
            let (x1, y1) = pos[u];
            let (x2, y2) = pos[v];
            svg.push_str(&format!(
                "    <line class=\"ng-edge\" data-src=\"{}\" data-dst=\"{}\" x1=\"{x1:.1}\" y1=\"{y1:.1}\" x2=\"{x2:.1}\" y2=\"{y2:.1}\" stroke=\"#cbd5e1\" stroke-width=\"1.4\" marker-end=\"url(#ng-arrow)\"/>\n",
                xml_escape(&ids[u]),
                xml_escape(&ids[v])
            ));
        }
        svg.push_str("  </g>\n");

        // Nodes
        svg.push_str("  <g id=\"ng-nodes\">\n");
        for (i, id) in ids.iter().enumerate() {
            let node = &self.notes[id];
            let in_deg = self.backlinks(id).len();
            let out_deg = self.outgoing_targets(id).len();
            let deg = in_deg + out_deg;
            let r = (9.0 + (deg as f64) * 2.2).min(24.0);
            let fill = if orphans.contains(id) {
                "#f59e0b"
            } else if deg >= 3 {
                "#2563eb"
            } else {
                "#0d9488"
            };
            let (x, y) = pos[i];
            let tooltip = format!(
                "{} (in: {}, out: {}, tags: {})",
                node.title,
                in_deg,
                out_deg,
                if node.tags.is_empty() {
                    "none".to_string()
                } else {
                    node.tags.join(", ")
                }
            );
            svg.push_str(&format!(
                "    <g class=\"ng-node\" data-id=\"{}\">\n",
                xml_escape(id)
            ));
            svg.push_str(&format!("      <title>{}</title>\n", xml_escape(&tooltip)));
            svg.push_str(&format!(
                "      <circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"{r:.1}\" fill=\"{fill}\" stroke=\"#ffffff\" stroke-width=\"2\"/>\n"
            ));
            svg.push_str(&format!(
                "      <text x=\"{x:.1}\" y=\"{:.1}\" class=\"ng-label\">{}</text>\n",
                y + r + 13.0,
                xml_escape(&truncate_text(&node.title, 22))
            ));
            svg.push_str("    </g>\n");
        }
        svg.push_str("  </g>\n");

        if opts.interactive {
            svg.push_str("  <script><![CDATA[\n");
            svg.push_str("    (function(){\n");
            svg.push_str("      var nodes = document.querySelectorAll('.ng-node');\n");
            svg.push_str("      var edges = document.querySelectorAll('.ng-edge');\n");
            svg.push_str("      function focusNode(id){\n");
            svg.push_str("        var linked = {}; linked[id] = true;\n");
            svg.push_str("        edges.forEach(function(e){\n");
            svg.push_str(
                "          var s = e.getAttribute('data-src'), d = e.getAttribute('data-dst');\n",
            );
            svg.push_str("          if(s === id || d === id){ linked[s]=true; linked[d]=true; e.classList.add('active'); e.classList.remove('dimmed'); }\n");
            svg.push_str(
                "          else { e.classList.remove('active'); e.classList.add('dimmed'); }\n",
            );
            svg.push_str("        });\n");
            svg.push_str("        nodes.forEach(function(nd){\n");
            svg.push_str("          if(linked[nd.getAttribute('data-id')]){ nd.classList.remove('dimmed'); } else { nd.classList.add('dimmed'); }\n");
            svg.push_str("        });\n");
            svg.push_str("      }\n");
            svg.push_str("      function clearFocus(){\n");
            svg.push_str(
                "        nodes.forEach(function(nd){ nd.classList.remove('dimmed'); });\n",
            );
            svg.push_str("        edges.forEach(function(e){ e.classList.remove('dimmed'); e.classList.remove('active'); });\n");
            svg.push_str("      }\n");
            svg.push_str("      nodes.forEach(function(nd){\n");
            svg.push_str("        nd.addEventListener('mouseenter', function(){ focusNode(nd.getAttribute('data-id')); });\n");
            svg.push_str("        nd.addEventListener('mouseleave', clearFocus);\n");
            svg.push_str("      });\n");
            svg.push_str("    })();\n");
            svg.push_str("  ]]></script>\n");
        }

        svg.push_str("</svg>\n");
        validate_well_formed_xml(&svg)?;
        Ok(svg)
    }
}

/// Generates a 14-digit UTC Zettelkasten timestamp UID (`YYYYMMDDHHMMSS`) from current system clock.
#[must_use]
pub fn generate_zettelkasten_uid() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    generate_zettelkasten_uid_at(secs)
}

/// Generates a deterministic 14-digit UTC Zettelkasten timestamp UID (`YYYYMMDDHHMMSS`)
/// for a given Unix timestamp in seconds (pure-Rust civil calendar conversion).
#[must_use]
pub fn generate_zettelkasten_uid_at(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}")
}

/// Generates a collision-free Zettelkasten UID by incrementing seconds until unused in `existing`.
#[must_use]
pub fn generate_unique_zettelkasten_uid(unix_secs: u64, existing: &BTreeSet<String>) -> String {
    let mut ts = unix_secs;
    loop {
        let candidate = generate_zettelkasten_uid_at(ts);
        if !existing.contains(&candidate) {
            return candidate;
        }
        ts = ts.saturating_add(1);
    }
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> `(year, month, day)`).
pub(crate) fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Frontmatter {
    title: Option<String>,
    uid: Option<String>,
    aliases: Vec<String>,
    tags: Vec<String>,
}

fn parse_yaml_frontmatter(raw: &str) -> (Frontmatter, String) {
    let normalized = raw.replace("\r\n", "\n");
    let mut fm = Frontmatter::default();

    let Some(rest) = normalized.strip_prefix("---\n") else {
        return (fm, normalized);
    };
    let mut end_offset = None;
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            end_offset = Some((offset, offset + line.len()));
            break;
        }
        offset += line.len();
    }
    let Some((fm_end, body_start)) = end_offset else {
        return (fm, normalized);
    };

    let block = &rest[..fm_end];
    let body = rest[body_start..].to_string();

    let mut active_list: Option<&str> = None;
    for line in block.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item) = trimmed.strip_prefix("- ") {
            let clean = unquote_yaml(item.trim());
            match active_list {
                Some("aliases") if !clean.is_empty() => fm.aliases.push(clean),
                Some("tags") if !clean.is_empty() => fm.tags.push(clean),
                _ => {}
            }
            continue;
        }
        active_list = None;
        if let Some((key, val)) = trimmed.split_once(':') {
            let key_l = key.trim().to_ascii_lowercase();
            let val_t = val.trim();
            match key_l.as_str() {
                "title" => {
                    let v = unquote_yaml(val_t);
                    if !v.is_empty() {
                        fm.title = Some(v);
                    }
                }
                "id" | "uid" => {
                    let v = unquote_yaml(val_t);
                    if !v.is_empty() {
                        fm.uid = Some(v);
                    }
                }
                "aliases" | "alias" => {
                    if val_t.is_empty() {
                        active_list = Some("aliases");
                    } else {
                        fm.aliases.extend(parse_yaml_inline_list(val_t));
                    }
                }
                "tags" | "tag" => {
                    if val_t.is_empty() {
                        active_list = Some("tags");
                    } else {
                        fm.tags.extend(parse_yaml_inline_list(val_t));
                    }
                }
                _ => {}
            }
        }
    }

    (fm, body)
}

fn unquote_yaml(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_yaml_inline_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(unquote_yaml)
        .filter(|s| !s.is_empty())
        .collect()
}

fn first_markdown_heading(body: &str) -> Option<String> {
    for line in body.lines() {
        if let Some(rest) = line.trim().strip_prefix("# ") {
            let h = rest.trim();
            if !h.is_empty() {
                return Some(h.to_string());
            }
        }
    }
    None
}

/// Extracts all `[[wikilinks]]`, `[[Target|Alias]]`, `[[Target#Heading]]`, and `![[Embed]]` links
/// outside fenced code blocks and inline code spans.
#[must_use]
pub fn extract_wikilinks(body: &str) -> Vec<WikiLink> {
    let mut links = Vec::new();
    let mut in_fence = false;

    for (line_idx, line) in body.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut in_code = false;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                in_code = !in_code;
                i += 1;
                continue;
            }
            if !in_code && bytes[i..].starts_with(b"[[") {
                let is_embed = i > 0 && bytes[i - 1] == b'!';
                if let Some(rel_end) = line[i + 2..].find("]]") {
                    let inner = &line[i + 2..i + 2 + rel_end];
                    if !inner.is_empty() && !inner.contains('[') && !inner.contains('\n') {
                        let (target_and_heading, alias) = match inner.split_once('|') {
                            Some((left, right)) => (left.trim(), Some(right.trim().to_string())),
                            None => (inner.trim(), None),
                        };
                        let (raw_target, heading) = match target_and_heading.split_once('#') {
                            Some((t, h)) => (
                                t.trim().to_string(),
                                if h.trim().is_empty() {
                                    None
                                } else {
                                    Some(h.trim().to_string())
                                },
                            ),
                            None => (target_and_heading.to_string(), None),
                        };
                        if !raw_target.is_empty() {
                            links.push(WikiLink {
                                raw_target,
                                heading,
                                alias,
                                is_embed,
                                resolved_id: None,
                                line_number: line_idx + 1,
                            });
                        }
                    }
                    i = i + 2 + rel_end + 2;
                    continue;
                }
                // No closing `]]` remains on this line; abort wikilink scan in O(1).
                break;
            }
            i += 1;
        }
    }

    links
}

/// Extracts `#tag` and `#nested/tag/path` tokens outside code fences and inline code spans.
#[must_use]
pub fn extract_inline_tags(body: &str) -> Vec<String> {
    let mut tags = BTreeSet::new();
    let mut in_fence = false;

    for line in body.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let chars: Vec<char> = line.chars().collect();
        let mut i = 0usize;
        let mut in_code = false;
        while i < chars.len() {
            if chars[i] == '`' {
                in_code = !in_code;
                i += 1;
                continue;
            }
            if !in_code && chars[i] == '#' {
                let prev_ok = i == 0
                    || chars[i - 1].is_whitespace()
                    || matches!(chars[i - 1], '(' | '[' | ',' | ';' | ':');
                if prev_ok && i + 1 < chars.len() && chars[i + 1].is_alphabetic() {
                    let start = i + 1;
                    let mut end = start;
                    while end < chars.len()
                        && (chars[end].is_alphanumeric() || matches!(chars[end], '/' | '-' | '_'))
                    {
                        end += 1;
                    }
                    let raw: String = chars[start..end].iter().collect();
                    let norm = normalize_tag(&raw);
                    if !norm.is_empty() {
                        tags.insert(norm);
                    }
                    i = end;
                    continue;
                }
            }
            i += 1;
        }
    }

    tags.into_iter().collect()
}

fn normalize_tag(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('#')
        .trim_matches('/')
        .to_ascii_lowercase()
}

fn normalize_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase()
}

fn strip_markdown_ext(path: &str) -> &str {
    path.strip_suffix(".markdown")
        .or_else(|| path.strip_suffix(".md"))
        .or_else(|| path.strip_suffix(".txt"))
        .unwrap_or(path)
}

fn mask_code_and_wikilinks(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_code = false;
    let mut no_close_bracket = false;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            in_code = !in_code;
            out.push(' ');
            i += 1;
            continue;
        }
        if !in_code && !no_close_bracket && bytes[i..].starts_with(b"[[") {
            if let Some(rel_end) = line[i + 2..].find("]]") {
                out.push(' ');
                i = i + 2 + rel_end + 2;
                continue;
            }
            no_close_bracket = true;
        }
        if in_code {
            out.push(' ');
            i += 1;
        } else {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn contains_whole_phrase_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.to_ascii_lowercase();
    let n = needle.to_ascii_lowercase();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    let mut start = 0usize;
    while let Some(rel) = h[start..].find(&n) {
        let idx = start + rel;
        let end = idx + n.len();
        let before_ok = idx == 0
            || !h[..idx]
                .chars()
                .next_back()
                .map(char::is_alphanumeric)
                .unwrap_or(false);
        let after_ok = end == h.len()
            || !h[end..]
                .chars()
                .next()
                .map(char::is_alphanumeric)
                .unwrap_or(false);
        if before_ok && after_ok {
            return true;
        }
        start = idx + 1;
        while start < h.len() && !h.is_char_boundary(start) {
            start += 1;
        }
    }
    false
}

fn collect_notes_recursive(root: &Path, dir: &Path, out: &mut Vec<NoteInput>) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name().to_string_lossy().to_string();
        if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".heyho") {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_notes_recursive(root, &path, out)?;
        } else if meta.is_file() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".md") || lower.ends_with(".markdown") || lower.ends_with(".txt") {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| {
                        HeyHoError::SecurityViolation("scanned path escaped workspace root".into())
                    })?
                    .to_string_lossy()
                    .replace('\\', "/");
                let safe_path = safe_join(root, &rel)?;
                let content = fs::read_to_string(&safe_path)?;
                let id = strip_markdown_ext(&rel).to_string();
                out.push(NoteInput {
                    id,
                    path: rel,
                    content,
                });
            }
        }
    }
    Ok(())
}

fn truncate_text(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = chars[..max_chars.saturating_sub(1)].iter().collect();
        out.push('…');
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_safe::atomic_write;

    #[test]
    fn nexusgraph_wikilinks_aliases_nested_tags_backlinks_hubs_orphans_and_shortest_path() {
        let notes = vec![
            NoteInput {
                id: "methods/consensus".into(),
                path: "methods/consensus.md".into(),
                content: "---\ntitle: Consensus Merging\naliases:\n  - Ensemble Voting\n  - Multi-Caller Consensus\ntags: [research/genomics, methods]\n---\nUses [[Exome Depth#Bayes Factor|ExomeDepth BF]] and [[CatBoost Prioritization]].\n#pipeline/phase3\n".into(),
            },
            NoteInput {
                id: "callers/exome_depth".into(),
                path: "callers/exome_depth.md".into(),
                content: "---\ntitle: Exome Depth\n---\nBeta-binomial read-depth caller. Connects to [[Consensus Merging]].\n#research/genomics/callers\n".into(),
            },
            NoteInput {
                id: "ml/catboost".into(),
                path: "ml/catboost.md".into(),
                content: "---\ntitle: CatBoost Prioritization\naliases: [GBDT Ranker]\n---\nTrained on features from [[Clinical Interpretation]].\nNotice Ensemble Voting improves precision without a bracketed link here.\n".into(),
            },
            NoteInput {
                id: "clinical/interpretation".into(),
                path: "clinical/interpretation.md".into(),
                content: "# Clinical Interpretation\nACMG guidelines and tiering.\n".into(),
            },
            NoteInput {
                id: "scratch/orphan".into(),
                path: "scratch/orphan.md".into(),
                content: "# Lonely Note\nNo links here, only `[[FakeCodeLink]]` in code.\n".into(),
            },
        ];

        let graph = KnowledgeGraph::from_notes(&notes);

        // Wikilink resolution with Heading + Alias
        let consensus = &graph.notes["methods/consensus"];
        assert_eq!(consensus.outgoing_links.len(), 2);
        assert_eq!(
            consensus.outgoing_links[0].heading.as_deref(),
            Some("Bayes Factor")
        );
        assert_eq!(
            consensus.outgoing_links[0].alias.as_deref(),
            Some("ExomeDepth BF")
        );
        assert_eq!(
            consensus.outgoing_links[0].resolved_id.as_deref(),
            Some("callers/exome_depth")
        );

        // Backlinks map
        assert_eq!(graph.backlinks("ml/catboost"), &["methods/consensus"]);
        assert_eq!(
            graph.backlinks("methods/consensus"),
            &["callers/exome_depth"]
        );

        // Nested tags hierarchical query
        let genomics_notes = graph.notes_with_tag("research/genomics");
        assert_eq!(
            genomics_notes,
            vec![
                "callers/exome_depth".to_string(),
                "methods/consensus".to_string()
            ]
        );
        assert_eq!(
            graph.notes_with_tag("#pipeline/phase3"),
            vec!["methods/consensus"]
        );

        // Orphan detection (code span [[FakeCodeLink]] ignored!)
        assert_eq!(graph.orphan_notes(), vec!["scratch/orphan"]);

        // Hub notes
        let hubs = graph.hub_notes(2);
        assert_eq!(hubs[0].note_id, "methods/consensus");
        assert!(hubs[0].total_degree >= 3);

        // Unlinked mentions via YAML frontmatter alias ("Ensemble Voting" inside ml/catboost)
        let mentions = graph.unlinked_mentions("methods/consensus");
        assert_eq!(mentions.len(), 1);
        assert_eq!(mentions[0].source_note_id, "ml/catboost");
        assert_eq!(mentions[0].matched_term, "Ensemble Voting");

        // Shortest path (directed & undirected)
        assert_eq!(
            graph.shortest_path("callers/exome_depth", "clinical/interpretation", false),
            Some(vec![
                "callers/exome_depth".into(),
                "methods/consensus".into(),
                "ml/catboost".into(),
                "clinical/interpretation".into(),
            ])
        );
        assert_eq!(
            graph.shortest_path("clinical/interpretation", "callers/exome_depth", false),
            None
        );
        assert_eq!(
            graph.shortest_path("clinical/interpretation", "callers/exome_depth", true),
            Some(vec![
                "clinical/interpretation".into(),
                "ml/catboost".into(),
                "methods/consensus".into(),
                "callers/exome_depth".into(),
            ])
        );

        // Interactive standalone SVG rendering passes strict XML validation
        let svg = graph.render_svg(&SvgGraphOptions::default()).unwrap();
        assert!(svg.contains("<svg"));
        assert!(svg.contains("Consensus Merging"));
        assert!(svg.contains("addEventListener"));
    }

    #[test]
    fn zettelkasten_uid_and_scan_dir_work_deterministically() {
        // 2024-02-29 13:45:09 UTC = 1709214309
        assert_eq!(
            generate_zettelkasten_uid_at(1_709_214_309),
            "20240229134509"
        );
        let existing = BTreeSet::from(["20240229134509".to_string()]);
        assert_eq!(
            generate_unique_zettelkasten_uid(1_709_214_309, &existing),
            "20240229134510"
        );
        assert_eq!(generate_zettelkasten_uid().len(), 14);

        // scan_dir test
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("heyho_nexus_{nanos}"));
        fs::create_dir_all(dir.join("sub")).unwrap();
        atomic_write(&dir.join("index.md"), "# Index\nLinks to [[sub/alpha]].\n").unwrap();
        atomic_write(
            &dir.join("sub/alpha.md"),
            "# Alpha\nBack to [[index]].\n#topic/core\n",
        )
        .unwrap();

        let scanned = KnowledgeGraph::scan_dir(&dir).unwrap();
        assert_eq!(scanned.notes.len(), 2);
        assert_eq!(scanned.backlinks("sub/alpha"), &["index"]);
        assert!(scanned.orphan_notes().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unlinked_mentions_respects_word_boundaries_embeds_and_empty_graph_svg() {
        let notes = vec![
            NoteInput {
                id: "ai".into(),
                path: "ai.md".into(),
                content: "---\ntitle: AI\n---\nArtificial intelligence overview.\n".into(),
            },
            NoteInput {
                id: "story".into(),
                path: "story.md".into(),
                content: "She said rain fell daily, and `AI` in code is ignored.\nMeanwhile, modern AI transforms workflows.\n![[ai#Overview|Embedded AI]]\n".into(),
            },
            NoteInput {
                id: "other".into(),
                path: "other.md".into(),
                content: "Plain rain and said do not match, only standalone AI does.\n".into(),
            },
        ];

        let graph = KnowledgeGraph::from_notes(&notes);
        assert!(graph.notes["story"].outgoing_links[0].is_embed);
        // "story" already links to "ai" via ![[ai#Overview|Embedded AI]], so only "other" is an unlinked mention!
        let mentions = graph.unlinked_mentions("ai");
        assert_eq!(mentions.len(), 1);
        assert_eq!(mentions[0].source_note_id, "other");
        assert_eq!(mentions[0].matched_term, "AI");

        // Empty graph still produces valid well-formed SVG
        let empty = KnowledgeGraph::from_notes(&[]);
        let svg = empty.render_svg(&SvgGraphOptions::default()).unwrap();
        assert!(svg.contains("Notes: 0"));
    }

    #[test]
    fn rt2_knowledge_graph_linear_on_100k_unclosed_wikilinks() {
        let hostile = "[[".repeat(100_000);
        let t0 = std::time::Instant::now();
        let links = extract_wikilinks(&hostile);
        let masked = mask_code_and_wikilinks(&hostile);
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(links.is_empty());
        assert_eq!(masked.len(), hostile.len());
        let limit_ms: u128 = if cfg!(debug_assertions) { 500 } else { 100 };
        assert!(
            elapsed_ms < limit_ms,
            "100k unclosed `[[` took {elapsed_ms} ms (expected < {limit_ms} ms)"
        );

        // Full KnowledgeGraph construction + unlinked_mentions on hostile note stays linear
        let notes = vec![
            NoteInput {
                id: "target".into(),
                path: "target.md".into(),
                content: "# Target\n".into(),
            },
            NoteInput {
                id: "hostile".into(),
                path: "hostile.md".into(),
                content: format!("{hostile} Target `Target`"),
            },
        ];
        let t1 = std::time::Instant::now();
        let graph = KnowledgeGraph::from_notes(&notes);
        let mentions = graph.unlinked_mentions("target");
        assert_eq!(mentions.len(), 1);
        assert!(
            t1.elapsed().as_millis() < 2_000,
            "KnowledgeGraph::from_notes + unlinked_mentions on 100k `[[` took {:?}",
            t1.elapsed()
        );
    }
}
