//! **SceneScript** & **SlideCraft** — `.fountain` screenplay engine and `.qmd` / Markdown slide deck compiler.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; 100% offline zero-CDN HTML5 output; SVG XSS sanitization via `sanitize_and_validate_svg`; strict URL scheme allowlist; `\end{lstlisting}` breakout neutralization in Beamer `.tex` export
//! - **Key Public APIs:** `FountainScript`, `FountainElement`, `DialogueBlock`, `DialogueItem`, `parse_fountain`, `export_fountain_html`, `export_fountain_markdown`, `export_fountain_latex`, `fountain_to_document`, `export_fountain_docx_bytes`, `SlideDeck`, `CraftSlide`, `SlideBlock`, `SlidePacing`, `DeckPacingReport`, `parse_slide_deck`, `export_beamer_tex`, `export_reveal_html`, `export_slides_pptx`
//!
//! Parses Fountain 1.1 `.fountain` screenplays (title page, scenes, dual dialogue, boneyard/notes) to HTML/Markdown/LaTeX/`.docx`, and compiles `.qmd`/Markdown slide decks with 125–135 wpm presenter pacing into LaTeX Beamer, zero-CDN HTML5, and OOXML `.pptx` with `<asvg:svgBlip>` figures and 10 pt code blocks.

use crate::docx::{export_docx_bytes, sanitize_and_validate_svg, DocxOptions};
use crate::ir::{Block, Document, Inline, Slide, Table};
use crate::latex::latex_escape;
use crate::markdown::{parse_inlines, parse_markdown};
use heyho_core::error::Result;
use heyho_core::json::JsonValue;
use heyho_core::xml::xml_escape;
use heyho_core::zip::ZipWriter;
use std::collections::BTreeMap;

/// Valid 1x1 transparent PNG fallback paired with `<asvg:svgBlip>` inside PPTX slides.
const PPTX_FALLBACK_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
    0x42, 0x60, 0x82,
];

// ============================================================================
// SceneScript — Fountain Screenplay Parser & Exporters
// ============================================================================

/// Individual item inside a structured character dialogue block (used for dual dialogue).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DialogueItem {
    Parenthetical(String),
    Line(String),
}

/// Complete character cue + parenthetical/dialogue lines for side-by-side dual dialogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DialogueBlock {
    pub character: String,
    pub items: Vec<DialogueItem>,
}

/// AST element parsed from a Fountain screenplay by `SceneScript`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FountainElement {
    SceneHeading {
        text: String,
        scene_number: Option<String>,
    },
    Action(String),
    Character {
        name: String,
        dual: bool,
    },
    Parenthetical(String),
    Dialogue(String),
    DualDialogue {
        left: DialogueBlock,
        right: DialogueBlock,
    },
    Transition(String),
    Centered(String),
    Lyric(String),
    PageBreak,
    Section {
        depth: u8,
        text: String,
    },
    Synopsis(String),
    Note(String),
}

/// Complete parsed `SceneScript` Fountain screenplay.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FountainScript {
    /// Ordered Fountain Title Page key/value entries (e.g., `Title`, `Credit`, `Author`, `Draft date`).
    pub title_page: BTreeMap<String, Vec<String>>,
    /// Ordered sequence of screenplay elements.
    pub elements: Vec<FountainElement>,
    /// All standalone and inline `[[notes]]` extracted across the screenplay.
    pub notes: Vec<String>,
    /// Number of `/* ... */` boneyard blocks stripped during parsing.
    pub boneyard_count: usize,
}

impl FountainScript {
    /// Returns the joined title from the Fountain title page (if present).
    #[must_use]
    pub fn title(&self) -> String {
        self.get_meta("Title")
            .unwrap_or_else(|| "Untitled Screenplay".to_string())
    }

    /// Returns the joined author(s) from the Fountain title page (if present).
    #[must_use]
    pub fn author(&self) -> String {
        self.get_meta("Author")
            .or_else(|| self.get_meta("Authors"))
            .unwrap_or_default()
    }

    /// Case-insensitive lookup of a title-page key.
    #[must_use]
    pub fn get_meta(&self, key: &str) -> Option<String> {
        self.title_page
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, vals)| vals.join(" / "))
            .filter(|s| !s.trim().is_empty())
    }

    /// Counts scene headings (`INT.`/`EXT.`/forced `.`).
    #[must_use]
    pub fn scene_count(&self) -> usize {
        self.elements
            .iter()
            .filter(|e| matches!(e, FountainElement::SceneHeading { .. }))
            .count()
    }

    /// Returns sorted unique speaking character names.
    #[must_use]
    pub fn character_list(&self) -> Vec<String> {
        let mut names = std::collections::BTreeSet::new();
        for el in &self.elements {
            match el {
                FountainElement::Character { name, .. } => {
                    names.insert(strip_character_extension(name));
                }
                FountainElement::DualDialogue { left, right } => {
                    names.insert(strip_character_extension(&left.character));
                    names.insert(strip_character_extension(&right.character));
                }
                _ => {}
            }
        }
        names.into_iter().collect()
    }

    /// Estimates Hollywood page count (~55 screenplay lines per page, 1 page ≈ 1 minute).
    #[must_use]
    pub fn estimated_pages(&self) -> f64 {
        let mut lines = 0usize;
        for el in &self.elements {
            match el {
                FountainElement::SceneHeading { .. } | FountainElement::Transition(_) => lines += 3,
                FountainElement::Action(t) | FountainElement::Centered(t) => {
                    lines += (t.chars().count() / 60).max(1) + 1;
                }
                FountainElement::Character { .. } => lines += 2,
                FountainElement::Parenthetical(_) => lines += 1,
                FountainElement::Dialogue(t) | FountainElement::Lyric(t) => {
                    lines += (t.chars().count() / 35).max(1);
                }
                FountainElement::DualDialogue { left, right } => {
                    let l_h = left.items.len() + 2;
                    let r_h = right.items.len() + 2;
                    lines += l_h.max(r_h);
                }
                FountainElement::PageBreak => lines += 10,
                FountainElement::Section { .. }
                | FountainElement::Synopsis(_)
                | FountainElement::Note(_) => {}
            }
        }
        ((lines as f64 / 55.0) * 10.0).round() / 10.0
    }

    /// Serializes screenplay metadata and structural statistics to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("SceneScript".into()));
        m.insert("title".into(), JsonValue::String(self.title()));
        m.insert("author".into(), JsonValue::String(self.author()));
        m.insert(
            "scene_count".into(),
            JsonValue::Number(self.scene_count() as f64),
        );
        m.insert(
            "element_count".into(),
            JsonValue::Number(self.elements.len() as f64),
        );
        m.insert(
            "note_count".into(),
            JsonValue::Number(self.notes.len() as f64),
        );
        m.insert(
            "estimated_pages".into(),
            JsonValue::Number(self.estimated_pages()),
        );
        m.insert(
            "characters".into(),
            JsonValue::Array(
                self.character_list()
                    .into_iter()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        JsonValue::Object(m)
    }
}

/// Parses a Fountain 1.1 screenplay into a structured [`FountainScript`] (`SceneScript`).
#[must_use]
pub fn parse_fountain(input: &str) -> FountainScript {
    let normalized = input
        .strip_prefix('\u{FEFF}')
        .unwrap_or(input)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    // 1. Strip /* boneyard */ comments
    let (without_boneyard, boneyard_count) = strip_fountain_boneyard(&normalized);

    let all_lines: Vec<&str> = without_boneyard.lines().collect();
    let mut script = FountainScript {
        boneyard_count,
        ..FountainScript::default()
    };

    // 2. Parse optional Title Page at very start of document
    let mut i = parse_fountain_title_page(&all_lines, &mut script.title_page);

    // 3. Parse screenplay body elements
    while i < all_lines.len() {
        let raw_line = all_lines[i];
        let trimmed = raw_line.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Standalone single-line or multi-line `[[note]]`
        if trimmed.starts_with("[[") {
            let mut note_buf = String::from(trimmed);
            let mut has_close = trimmed.contains("]]");
            while !has_close && i + 1 < all_lines.len() {
                i += 1;
                note_buf.push('\n');
                note_buf.push_str(all_lines[i]);
                if all_lines[i].contains("]]") {
                    has_close = true;
                }
            }
            if let Some(end_idx) = note_buf.find("]]") {
                let inner = note_buf[2..end_idx].trim().to_string();
                let after = note_buf[end_idx + 2..].trim().to_string();
                if !inner.is_empty() {
                    script.notes.push(inner.clone());
                    script.elements.push(FountainElement::Note(inner));
                }
                i += 1;
                if !after.is_empty() {
                    let (clean, inline_notes) = extract_inline_fountain_notes(&after);
                    script.notes.extend(inline_notes);
                    if !clean.is_empty() {
                        script.elements.push(FountainElement::Action(clean));
                    }
                }
                continue;
            } else {
                // Unclosed `[[` note: emit as plain Action and advance so the parser always terminates.
                script.elements.push(FountainElement::Action(note_buf));
                i += 1;
                continue;
            }
        }

        let prev_blank = i == 0 || all_lines[i - 1].trim().is_empty();
        let next_blank = i + 1 >= all_lines.len() || all_lines[i + 1].trim().is_empty();

        // Page break: `===` (3 or more `=`)
        if trimmed.len() >= 3 && trimmed.chars().all(|c| c == '=') {
            script.elements.push(FountainElement::PageBreak);
            i += 1;
            continue;
        }

        // Section: `# ...`
        if trimmed.starts_with('#') {
            let depth = trimmed.chars().take_while(|&c| c == '#').count().min(6) as u8;
            let rest = trimmed[usize::from(depth)..].trim();
            if !rest.is_empty() {
                let (clean, inline_notes) = extract_inline_fountain_notes(rest);
                script.notes.extend(inline_notes);
                script
                    .elements
                    .push(FountainElement::Section { depth, text: clean });
            } else {
                script
                    .elements
                    .push(FountainElement::Action(trimmed.to_string()));
            }
            i += 1;
            continue;
        }

        // Synopsis: `= ...`
        if let Some(syn) = trimmed.strip_prefix('=') {
            if !syn.starts_with('=') {
                let (clean, inline_notes) = extract_inline_fountain_notes(syn.trim());
                script.notes.extend(inline_notes);
                script.elements.push(FountainElement::Synopsis(clean));
                i += 1;
                continue;
            }
        }

        // Centered: `>TEXT<`
        if trimmed.starts_with('>') && trimmed.ends_with('<') && trimmed.len() >= 2 {
            let inner = trimmed[1..trimmed.len() - 1].trim();
            let (clean, inline_notes) = extract_inline_fountain_notes(inner);
            script.notes.extend(inline_notes);
            script.elements.push(FountainElement::Centered(clean));
            i += 1;
            continue;
        }

        // Forced Transition: `>TEXT` (not ending with `<`)
        if let Some(forced_trans) = trimmed.strip_prefix('>') {
            let (clean, inline_notes) = extract_inline_fountain_notes(forced_trans.trim());
            script.notes.extend(inline_notes);
            script
                .elements
                .push(FountainElement::Transition(clean.to_uppercase()));
            i += 1;
            continue;
        }

        // Lyric: `~TEXT`
        if let Some(lyric) = trimmed.strip_prefix('~') {
            let (clean, inline_notes) = extract_inline_fountain_notes(lyric.trim());
            script.notes.extend(inline_notes);
            script.elements.push(FountainElement::Lyric(clean));
            i += 1;
            continue;
        }

        // Forced Action: `!TEXT`
        if let Some(forced_act) = trimmed.strip_prefix('!') {
            let (clean, inline_notes) = extract_inline_fountain_notes(forced_act.trim_start());
            script.notes.extend(inline_notes);
            script.elements.push(FountainElement::Action(clean));
            i += 1;
            continue;
        }

        // Scene Heading: forced `.HEADING` (not `..`) or `INT.`/`EXT.`/`INT./EXT.`/`I/E`/`EST.`
        if prev_blank && is_fountain_scene_heading(trimmed) {
            let heading_raw = if let Some(stripped) = trimmed.strip_prefix('.') {
                stripped.trim()
            } else {
                trimmed
            };
            let (clean, inline_notes) = extract_inline_fountain_notes(heading_raw);
            script.notes.extend(inline_notes);
            let (text, scene_number) = extract_fountain_scene_number(&clean);
            script.elements.push(FountainElement::SceneHeading {
                text: text.to_uppercase(),
                scene_number,
            });
            i += 1;
            continue;
        }

        // Standard Transition (ALL-CAPS ending in `TO:` or `FADE OUT.` / `FADE IN:`)
        if prev_blank && next_blank && is_fountain_transition(trimmed) {
            let (clean, inline_notes) = extract_inline_fountain_notes(trimmed);
            script.notes.extend(inline_notes);
            script
                .elements
                .push(FountainElement::Transition(clean.to_uppercase()));
            i += 1;
            continue;
        }

        // Character cue + Dialogue / Parenthetical block (including Dual Dialogue `^`)
        if prev_blank && !next_blank && is_fountain_character_cue(trimmed) {
            let (char_name, is_dual) = parse_character_cue(trimmed);
            let mut items: Vec<DialogueItem> = Vec::new();
            i += 1;

            while i < all_lines.len() {
                let d_raw = all_lines[i];
                let d_trim = d_raw.trim();
                if d_trim.is_empty() {
                    // Per Fountain spec, two spaces (`  `) keeps dialogue open across an empty line
                    if d_raw == "  "
                        && i + 1 < all_lines.len()
                        && !all_lines[i + 1].trim().is_empty()
                    {
                        items.push(DialogueItem::Line(String::new()));
                        i += 1;
                        continue;
                    }
                    break;
                }
                let (clean, inline_notes) = extract_inline_fountain_notes(d_trim);
                script.notes.extend(inline_notes);
                if clean.is_empty() {
                    i += 1;
                    continue;
                }
                if clean.starts_with('(') && clean.ends_with(')') && clean.len() >= 2 {
                    items.push(DialogueItem::Parenthetical(clean));
                } else {
                    items.push(DialogueItem::Line(clean));
                }
                i += 1;
            }

            if is_dual {
                if let Some(left_block) = pop_previous_dialogue_block(&mut script.elements) {
                    script.elements.push(FountainElement::DualDialogue {
                        left: left_block,
                        right: DialogueBlock {
                            character: char_name,
                            items,
                        },
                    });
                    continue;
                }
            }

            script.elements.push(FountainElement::Character {
                name: char_name,
                dual: is_dual,
            });
            for item in items {
                match item {
                    DialogueItem::Parenthetical(p) => {
                        script.elements.push(FountainElement::Parenthetical(p));
                    }
                    DialogueItem::Line(l) => {
                        script.elements.push(FountainElement::Dialogue(l));
                    }
                }
            }
            continue;
        }

        // Default: Action paragraph (collect contiguous non-empty action lines)
        let action_start = i;
        let mut act_lines = Vec::new();
        while i < all_lines.len() {
            let cur = all_lines[i].trim();
            if cur.is_empty()
                || cur.starts_with("[[")
                || cur.starts_with('#')
                || (cur.len() >= 3 && cur.chars().all(|c| c == '='))
                || (cur.starts_with('>') && cur.ends_with('<'))
            {
                break;
            }
            let (clean, inline_notes) = extract_inline_fountain_notes(cur);
            script.notes.extend(inline_notes);
            if !clean.is_empty() {
                act_lines.push(clean);
            }
            i += 1;
        }
        if !act_lines.is_empty() {
            script
                .elements
                .push(FountainElement::Action(act_lines.join("\n")));
        } else if i == action_start {
            // Defensive progress guarantee: never stall if a line bypassed earlier branches.
            script
                .elements
                .push(FountainElement::Action(trimmed.to_string()));
            i += 1;
        }
    }

    script
}

fn strip_fountain_boneyard(input: &str) -> (String, usize) {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let mut count = 0usize;
    while let Some(rel) = input[pos..].find("/*") {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some(end_rel) = input[start + 2..].find("*/") {
            count += 1;
            pos = start + 2 + end_rel + 2;
        } else {
            count += 1;
            return (out, count);
        }
    }
    out.push_str(&input[pos..]);
    (out, count)
}

fn parse_fountain_title_page(lines: &[&str], out: &mut BTreeMap<String, Vec<String>>) -> usize {
    if lines.is_empty() {
        return 0;
    }
    let first = lines[0];
    let Some((k0, _)) = split_title_page_kv(first) else {
        return 0;
    };
    if !is_valid_title_page_key(k0) {
        return 0;
    }

    let mut idx = 0usize;
    let mut current_key: Option<String> = None;
    while idx < lines.len() {
        let line = lines[idx];
        if line.trim().is_empty() {
            return idx + 1;
        }
        if line.starts_with("   ") || line.starts_with('\t') {
            if let Some(ref key) = current_key {
                let val = line.trim().to_string();
                if !val.is_empty() {
                    out.entry(key.clone()).or_default().push(val);
                }
                idx += 1;
                continue;
            }
        }
        if let Some((k, v)) = split_title_page_kv(line) {
            if is_valid_title_page_key(k) {
                let key = k.trim().to_string();
                let entry = out.entry(key.clone()).or_default();
                let val = v.trim().to_string();
                if !val.is_empty() {
                    entry.push(val);
                }
                current_key = Some(key);
                idx += 1;
                continue;
            }
        }
        // Not a title page after all if we hit a non-KV line before first blank line
        if idx == 0 {
            out.clear();
            return 0;
        }
        break;
    }
    idx
}

fn split_title_page_kv(line: &str) -> Option<(&str, &str)> {
    let colon = line.find(':')?;
    let key = &line[..colon];
    if key.is_empty() || key.starts_with(' ') || key.starts_with('\t') {
        return None;
    }
    Some((key, &line[colon + 1..]))
}

fn is_valid_title_page_key(key: &str) -> bool {
    let k = key.trim();
    if k.is_empty() || k.len() > 32 {
        return false;
    }
    let upper = k.to_ascii_uppercase();
    // Avoid confusing `CUT TO:` or `FADE IN:` with a title page key
    if upper.ends_with(" TO") || upper == "FADE IN" || upper == "FADE OUT" {
        return false;
    }
    k.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_'))
}

fn extract_inline_fountain_notes(line: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(line.len());
    let mut notes = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = line[pos..].find("[[") {
        let start = pos + rel;
        out.push_str(&line[pos..start]);
        if let Some(end_rel) = line[start + 2..].find("]]") {
            let note = line[start + 2..start + 2 + end_rel].trim().to_string();
            if !note.is_empty() {
                notes.push(note);
            }
            pos = start + 2 + end_rel + 2;
        } else {
            out.push_str(&line[start..]);
            return (out.trim().to_string(), notes);
        }
    }
    out.push_str(&line[pos..]);
    (out.trim().to_string(), notes)
}

fn is_fountain_scene_heading(line: &str) -> bool {
    if line.starts_with('.') && !line.starts_with("..") && line.len() > 1 {
        return true;
    }
    let upper = line.to_ascii_uppercase();
    for prefix in [
        "INT./EXT. ",
        "INT./EXT.",
        "INT/EXT. ",
        "INT/EXT ",
        "I/E. ",
        "I/E ",
        "INT. ",
        "INT ",
        "EXT. ",
        "EXT ",
        "EST. ",
        "EST ",
    ] {
        if upper.starts_with(prefix) {
            return true;
        }
    }
    false
}

fn extract_fountain_scene_number(heading: &str) -> (String, Option<String>) {
    let trimmed = heading.trim();
    if let Some(without_trailing) = trimmed.strip_suffix('#') {
        if let Some(open) = without_trailing.rfind('#') {
            let num = without_trailing[open + 1..].trim();
            if !num.is_empty()
                && num
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            {
                return (
                    without_trailing[..open].trim().to_string(),
                    Some(num.to_string()),
                );
            }
        }
    }
    (trimmed.to_string(), None)
}

fn is_fountain_transition(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    let has_upper = t.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = t.chars().any(|c| c.is_ascii_lowercase());
    if !has_upper || has_lower {
        return false;
    }
    t.ends_with("TO:") || matches!(t, "FADE OUT." | "FADE IN:" | "FADE TO BLACK.")
}

fn is_fountain_character_cue(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    if t.starts_with('@') && t.len() > 1 {
        return true;
    }
    if is_fountain_scene_heading(t) || is_fountain_transition(t) {
        return false;
    }
    let body = t.strip_suffix('^').unwrap_or(t).trim();
    // Strip optional parenthetical character extension like `(V.O.)` or `(O.S.)` or `(CONT'D)`
    let core = if let Some(p_idx) = body.find('(') {
        body[..p_idx].trim()
    } else {
        body
    };
    if core.is_empty() {
        return false;
    }
    let has_upper = core.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = core.chars().any(|c| c.is_ascii_lowercase());
    has_upper && !has_lower
}

fn parse_character_cue(line: &str) -> (String, bool) {
    let mut t = line.trim();
    if let Some(forced) = t.strip_prefix('@') {
        t = forced.trim();
    }
    let is_dual = t.ends_with('^');
    let name = if is_dual { t[..t.len() - 1].trim() } else { t };
    (name.to_uppercase(), is_dual)
}

fn strip_character_extension(name: &str) -> String {
    if let Some(p) = name.find('(') {
        name[..p].trim().to_string()
    } else {
        name.trim().to_string()
    }
}

fn pop_previous_dialogue_block(elements: &mut Vec<FountainElement>) -> Option<DialogueBlock> {
    // Dual dialogue (`^`) pairs the current cue with the immediately preceding character block;
    // if no prior cue is found, restore popped items verbatim so dialogue is never dropped.
    let mut items_rev = Vec::new();
    while let Some(last) = elements.last() {
        match last {
            FountainElement::Dialogue(_) | FountainElement::Parenthetical(_) => {
                match elements.pop().unwrap() {
                    FountainElement::Dialogue(l) => items_rev.push(DialogueItem::Line(l)),
                    FountainElement::Parenthetical(p) => {
                        items_rev.push(DialogueItem::Parenthetical(p));
                    }
                    _ => {}
                }
            }
            FountainElement::Character { .. } => {
                if let Some(FountainElement::Character { name, .. }) = elements.pop() {
                    items_rev.reverse();
                    return Some(DialogueBlock {
                        character: name,
                        items: items_rev,
                    });
                }
            }
            _ => break,
        }
    }
    // Restore popped items if no matching character cue was found
    items_rev.reverse();
    for item in items_rev {
        match item {
            DialogueItem::Line(l) => elements.push(FountainElement::Dialogue(l)),
            DialogueItem::Parenthetical(p) => elements.push(FountainElement::Parenthetical(p)),
        }
    }
    None
}

fn render_inlines_html_local(inlines: &[Inline]) -> String {
    let mut out = String::new();
    for inl in inlines {
        match inl {
            Inline::Text(s) => out.push_str(&xml_escape(s)),
            Inline::Bold(s) => out.push_str(&format!("<strong>{}</strong>", xml_escape(s))),
            Inline::Italic(s) => out.push_str(&format!("<em>{}</em>", xml_escape(s))),
            Inline::Code(s) => out.push_str(&format!("<code>{}</code>", xml_escape(s))),
            Inline::Strike(s) => out.push_str(&format!("<del>{}</del>", xml_escape(s))),
            Inline::Subscript(s) => out.push_str(&format!("<sub>{}</sub>", xml_escape(s))),
            Inline::Superscript(s) => out.push_str(&format!("<sup>{}</sup>", xml_escape(s))),
            Inline::Math(m) => out.push_str(&format!(
                "<span class=\"sc-inline-math\">{}</span>",
                xml_escape(&pretty_offline_math(m))
            )),
            Inline::Link { text, url } => {
                let u = url.trim();
                let lower = u.to_ascii_lowercase();
                if lower.starts_with("http://")
                    || lower.starts_with("https://")
                    || lower.starts_with("mailto:")
                    || u.starts_with('#')
                {
                    out.push_str(&format!(
                        "<a href=\"{}\">{}</a>",
                        xml_escape(u),
                        xml_escape(text)
                    ));
                } else {
                    out.push_str(&xml_escape(text));
                }
            }
            Inline::Citation(keys) => {
                out.push_str(&xml_escape(&format!("[{}]", keys.join("; "))));
            }
            Inline::CriticInsert(s) => out.push_str(&format!("<ins>{}</ins>", xml_escape(s))),
            Inline::CriticDelete(s) => out.push_str(&format!("<del>{}</del>", xml_escape(s))),
            Inline::CriticSub { old, new } => out.push_str(&format!(
                "<del>{}</del><ins>{}</ins>",
                xml_escape(old),
                xml_escape(new)
            )),
            Inline::CriticComment(_) => {}
            Inline::CriticHighlight(s) => out.push_str(&format!("<mark>{}</mark>", xml_escape(s))),
        }
    }
    out
}

fn render_fountain_inline_html(text: &str) -> String {
    let inlines = parse_inlines(text);
    render_inlines_html_local(&inlines)
}

/// Exports a [`FountainScript`] to Hollywood-standard screenplay HTML5 (`SceneScript`, zero CDN).
#[must_use]
pub fn export_fountain_html(script: &FountainScript, standalone: bool) -> String {
    let mut body = String::new();

    if !script.title_page.is_empty() {
        body.push_str("<section class=\"scenescript-title-page\">\n");
        if let Some(title) = script.get_meta("Title") {
            body.push_str(&format!(
                "  <h1 class=\"sp-title\">{}</h1>\n",
                render_fountain_inline_html(&title)
            ));
        }
        if let Some(credit) = script.get_meta("Credit") {
            body.push_str(&format!(
                "  <p class=\"sp-credit\">{}</p>\n",
                xml_escape(&credit)
            ));
        }
        if !script.author().is_empty() {
            body.push_str(&format!(
                "  <p class=\"sp-author\">{}</p>\n",
                xml_escape(&script.author())
            ));
        }
        for (k, vals) in &script.title_page {
            if k.eq_ignore_ascii_case("Title")
                || k.eq_ignore_ascii_case("Credit")
                || k.eq_ignore_ascii_case("Author")
                || k.eq_ignore_ascii_case("Authors")
            {
                continue;
            }
            body.push_str(&format!(
                "  <p class=\"sp-meta\"><strong>{}:</strong> {}</p>\n",
                xml_escape(k),
                xml_escape(&vals.join(" · "))
            ));
        }
        body.push_str("</section>\n");
    }

    body.push_str("<article class=\"scenescript-body\">\n");
    for el in &script.elements {
        match el {
            FountainElement::SceneHeading { text, scene_number } => {
                if let Some(num) = scene_number {
                    body.push_str(&format!(
                        "<h2 class=\"sp-scene\"><span class=\"sp-scene-num\">{}</span> {}</h2>\n",
                        xml_escape(num),
                        xml_escape(text)
                    ));
                } else {
                    body.push_str(&format!(
                        "<h2 class=\"sp-scene\">{}</h2>\n",
                        xml_escape(text)
                    ));
                }
            }
            FountainElement::Action(a) => {
                body.push_str(&format!(
                    "<p class=\"sp-action\">{}</p>\n",
                    render_fountain_inline_html(a).replace('\n', "<br/>")
                ));
            }
            FountainElement::Character { name, .. } => {
                body.push_str(&format!(
                    "<p class=\"sp-character\">{}</p>\n",
                    xml_escape(name)
                ));
            }
            FountainElement::Parenthetical(p) => {
                body.push_str(&format!("<p class=\"sp-paren\">{}</p>\n", xml_escape(p)));
            }
            FountainElement::Dialogue(d) => {
                body.push_str(&format!(
                    "<p class=\"sp-dialogue\">{}</p>\n",
                    render_fountain_inline_html(d)
                ));
            }
            FountainElement::DualDialogue { left, right } => {
                body.push_str("<div class=\"sp-dual\">\n");
                for side in [left, right] {
                    body.push_str("  <div class=\"sp-dual-col\">\n");
                    body.push_str(&format!(
                        "    <p class=\"sp-character\">{}</p>\n",
                        xml_escape(&side.character)
                    ));
                    for item in &side.items {
                        match item {
                            DialogueItem::Parenthetical(p) => body.push_str(&format!(
                                "    <p class=\"sp-paren\">{}</p>\n",
                                xml_escape(p)
                            )),
                            DialogueItem::Line(l) => body.push_str(&format!(
                                "    <p class=\"sp-dialogue\">{}</p>\n",
                                render_fountain_inline_html(l)
                            )),
                        }
                    }
                    body.push_str("  </div>\n");
                }
                body.push_str("</div>\n");
            }
            FountainElement::Transition(t) => {
                body.push_str(&format!(
                    "<p class=\"sp-transition\">{}</p>\n",
                    xml_escape(t)
                ));
            }
            FountainElement::Centered(c) => {
                body.push_str(&format!(
                    "<p class=\"sp-centered\">{}</p>\n",
                    render_fountain_inline_html(c)
                ));
            }
            FountainElement::Lyric(l) => {
                body.push_str(&format!(
                    "<p class=\"sp-lyric\"><em>{}</em></p>\n",
                    xml_escape(l)
                ));
            }
            FountainElement::PageBreak => {
                body.push_str("<hr class=\"sp-pagebreak\"/>\n");
            }
            FountainElement::Section { depth, text } => {
                let h = (*depth).clamp(1, 6);
                body.push_str(&format!(
                    "<h{h} class=\"sp-section\">{}</h{h}>\n",
                    xml_escape(text)
                ));
            }
            FountainElement::Synopsis(s) => {
                body.push_str(&format!(
                    "<aside class=\"sp-synopsis\">{}</aside>\n",
                    xml_escape(s)
                ));
            }
            FountainElement::Note(n) => {
                body.push_str(&format!(
                    "<aside class=\"sp-note\">Note: {}</aside>\n",
                    xml_escape(n)
                ));
            }
        }
    }
    body.push_str("</article>\n");

    if !standalone {
        return body;
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en-GB">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta name="generator" content="SceneScript (Hey-Ho Pure Rust)"/>
  <title>{title}</title>
  <style>
    body {{ max-width: 720px; margin: 2rem auto; padding: 0 1.5rem; font-family: "Courier Prime", "Courier New", Courier, monospace; font-size: 12pt; line-height: 1.35; color: #111827; background: #ffffff; }}
    .scenescript-title-page {{ text-align: center; padding: 3rem 0; border-bottom: 1px solid #cbd5e1; margin-bottom: 2rem; }}
    .sp-title {{ text-transform: uppercase; letter-spacing: 0.08em; font-size: 16pt; margin-bottom: 1rem; }}
    .sp-scene {{ font-size: 12pt; font-weight: 700; text-transform: uppercase; margin: 1.4rem 0 0.6rem; }}
    .sp-scene-num {{ color: #475569; margin-right: 0.75rem; }}
    .sp-action {{ margin: 0.6rem 0; }}
    .sp-character {{ margin: 1rem 0 0 36%; font-weight: 700; text-transform: uppercase; }}
    .sp-paren {{ margin: 0 0 0 28%; color: #334155; }}
    .sp-dialogue {{ margin: 0 18% 0.25rem 20%; }}
    .sp-dual {{ display: grid; grid-template-columns: 1fr 1fr; gap: 1.5rem; margin: 1rem 0; }}
    .sp-dual .sp-character, .sp-dual .sp-paren, .sp-dual .sp-dialogue {{ margin-left: 0; margin-right: 0; }}
    .sp-transition {{ text-align: right; font-weight: 700; text-transform: uppercase; margin: 1rem 0; }}
    .sp-centered {{ text-align: center; margin: 0.8rem 0; }}
    .sp-lyric {{ margin: 0.25rem 18% 0.25rem 20%; }}
    .sp-note, .sp-synopsis {{ background: #fef9c3; border-left: 3px solid #ca8a04; padding: 0.4rem 0.75rem; font-size: 10pt; margin: 0.6rem 0; color: #713f12; }}
    .sp-pagebreak {{ border: none; border-top: 1px dashed #94a3b8; margin: 1.5rem 0; page-break-after: always; }}
  </style>
</head>
<body>
{body}
</body>
</html>
"#,
        title = xml_escape(&script.title())
    )
}

/// Exports a [`FountainScript`] to clean structured Markdown (`SceneScript`).
#[must_use]
pub fn export_fountain_markdown(script: &FountainScript) -> String {
    let mut out = String::new();
    if !script.title_page.is_empty() {
        out.push_str("---\n");
        for (k, vals) in &script.title_page {
            out.push_str(&format!("{k}: {}\n", vals.join(" / ")));
        }
        out.push_str("---\n\n");
    }
    if let Some(title) = script.get_meta("Title") {
        out.push_str(&format!("# {title}\n\n"));
    }

    for el in &script.elements {
        match el {
            FountainElement::SceneHeading { text, scene_number } => {
                if let Some(num) = scene_number {
                    out.push_str(&format!("### [{num}] {text}\n\n"));
                } else {
                    out.push_str(&format!("### {text}\n\n"));
                }
            }
            FountainElement::Action(a) => out.push_str(&format!("{a}\n\n")),
            FountainElement::Character { name, .. } => out.push_str(&format!("**{name}**\n")),
            FountainElement::Parenthetical(p) => out.push_str(&format!("*{p}*\n")),
            FountainElement::Dialogue(d) => out.push_str(&format!("> {d}\n\n")),
            FountainElement::DualDialogue { left, right } => {
                let fmt_block = |b: &DialogueBlock| -> String {
                    let lines: Vec<String> = b
                        .items
                        .iter()
                        .map(|it| match it {
                            DialogueItem::Parenthetical(p) => format!("*{p}*"),
                            DialogueItem::Line(l) => l.clone(),
                        })
                        .collect();
                    lines.join(" ")
                };
                out.push_str(&format!(
                    "| {} | {} |\n| --- | --- |\n| {} | {} |\n\n",
                    left.character,
                    right.character,
                    fmt_block(left).replace('|', "\\|"),
                    fmt_block(right).replace('|', "\\|")
                ));
            }
            FountainElement::Transition(t) => out.push_str(&format!("*{t}*\n\n")),
            FountainElement::Centered(c) => out.push_str(&format!("**{c}**\n\n")),
            FountainElement::Lyric(l) => out.push_str(&format!("*{l}*\n\n")),
            FountainElement::PageBreak => out.push_str("---\n\n"),
            FountainElement::Section { depth, text } => {
                let hashes = "#".repeat(usize::from((*depth).clamp(1, 6)));
                out.push_str(&format!("{hashes} {text}\n\n"));
            }
            FountainElement::Synopsis(s) => out.push_str(&format!("> Synopsis: {s}\n\n")),
            FountainElement::Note(n) => out.push_str(&format!("> Note: {n}\n\n")),
        }
    }
    out
}

/// Exports a [`FountainScript`] to publication-ready LaTeX (`SceneScript`).
#[must_use]
pub fn export_fountain_latex(script: &FountainScript, standalone: bool) -> String {
    let mut body = String::new();
    if !script.title_page.is_empty() {
        body.push_str("\\begin{center}\n");
        body.push_str(&format!(
            "\\textbf{{\\MakeUppercase{{{}}}}}\\\\[1em]\n",
            latex_escape(&script.title())
        ));
        if let Some(credit) = script.get_meta("Credit") {
            body.push_str(&format!("{}\\\\[0.5em]\n", latex_escape(&credit)));
        }
        if !script.author().is_empty() {
            body.push_str(&format!("{}\\\\[1em]\n", latex_escape(&script.author())));
        }
        body.push_str("\\end{center}\n\\clearpage\n\n");
    }

    for el in &script.elements {
        match el {
            FountainElement::SceneHeading { text, scene_number } => {
                if let Some(num) = scene_number {
                    body.push_str(&format!(
                        "\\noindent\\textbf{{{}\\quad {}}}\\\\[0.5em]\n",
                        latex_escape(num),
                        latex_escape(text)
                    ));
                } else {
                    body.push_str(&format!(
                        "\\noindent\\textbf{{{}}}\\\\[0.5em]\n",
                        latex_escape(text)
                    ));
                }
            }
            FountainElement::Action(a) => {
                body.push_str(&format!("{}\n\n", latex_escape(a)));
            }
            FountainElement::Character { name, .. } => {
                body.push_str(&format!(
                    "\\begin{{center}}\\textbf{{{}}}\\end{{center}}\n",
                    latex_escape(name)
                ));
            }
            FountainElement::Parenthetical(p) => {
                body.push_str(&format!(
                    "\\begin{{center}}\\textit{{{}}}\\end{{center}}\n",
                    latex_escape(p)
                ));
            }
            FountainElement::Dialogue(d) => {
                body.push_str(&format!(
                    "\\begin{{quote}}\n{}\n\\end{{quote}}\n\n",
                    latex_escape(d)
                ));
            }
            FountainElement::DualDialogue { left, right } => {
                let render_col = |b: &DialogueBlock| -> String {
                    let mut col = format!("\\textbf{{{}}}\\\\\n", latex_escape(&b.character));
                    for it in &b.items {
                        match it {
                            DialogueItem::Parenthetical(p) => {
                                col.push_str(&format!("\\textit{{{}}}\\\\\n", latex_escape(p)));
                            }
                            DialogueItem::Line(l) => {
                                col.push_str(&format!("{}\\\\\n", latex_escape(l)));
                            }
                        }
                    }
                    col
                };
                body.push_str("\\noindent\\begin{minipage}[t]{0.47\\linewidth}\n");
                body.push_str(&render_col(left));
                body.push_str("\\end{minipage}\\hfill\\begin{minipage}[t]{0.47\\linewidth}\n");
                body.push_str(&render_col(right));
                body.push_str("\\end{minipage}\n\n");
            }
            FountainElement::Transition(t) => {
                body.push_str(&format!(
                    "\\hfill\\textbf{{{}}}\\\\[0.8em]\n\n",
                    latex_escape(t)
                ));
            }
            FountainElement::Centered(c) => {
                body.push_str(&format!(
                    "\\begin{{center}}{}\\end{{center}}\n\n",
                    latex_escape(c)
                ));
            }
            FountainElement::Lyric(l) => {
                body.push_str(&format!(
                    "\\begin{{quote}}\\textit{{{}}}\\end{{quote}}\n\n",
                    latex_escape(l)
                ));
            }
            FountainElement::PageBreak => body.push_str("\\clearpage\n\n"),
            FountainElement::Section { depth, text } => {
                let cmd = match depth {
                    1 => "section*",
                    2 => "subsection*",
                    _ => "subsubsection*",
                };
                body.push_str(&format!("\\{cmd}{{{}}}\n\n", latex_escape(text)));
            }
            FountainElement::Synopsis(s) => {
                body.push_str(&format!("% Synopsis: {}\n", s.replace('\n', " ")));
            }
            FountainElement::Note(n) => {
                body.push_str(&format!("% Note: {}\n", n.replace('\n', " ")));
            }
        }
    }

    if !standalone {
        return body;
    }

    format!(
        concat!(
            "% Generated by SceneScript (Hey-Ho Pure Rust)\n",
            "\\documentclass[12pt,letterpaper]{{article}}\n",
            "\\usepackage[margin=1in,left=1.5in]{{geometry}}\n",
            "\\usepackage{{courier}}\n",
            "\\renewcommand{{\\familydefault}}{{\\ttdefault}}\n",
            "\\usepackage{{parskip}}\n",
            "\\begin{{document}}\n",
            "{body}",
            "\\end{{document}}\n"
        ),
        body = body
    )
}

/// Converts a [`FountainScript`] into a format-independent [`Document`] for `.docx`/`.pdf`/`.odt`.
#[must_use]
pub fn fountain_to_document(script: &FountainScript) -> Document {
    let mut blocks = Vec::new();
    let title = script.title();
    let author = script.author();

    if !script.title_page.is_empty() {
        blocks.push(Block::Heading {
            level: 1,
            inlines: vec![Inline::Text(title.clone())],
        });
        for (k, vals) in &script.title_page {
            if k.eq_ignore_ascii_case("Title") {
                continue;
            }
            blocks.push(Block::Paragraph(vec![
                Inline::Bold(format!("{k}: ")),
                Inline::Text(vals.join(" / ")),
            ]));
        }
        blocks.push(Block::HorizontalRule);
    }

    for el in &script.elements {
        match el {
            FountainElement::SceneHeading { text, scene_number } => {
                let heading = match scene_number {
                    Some(num) => format!("[{num}] {text}"),
                    None => text.clone(),
                };
                blocks.push(Block::Heading {
                    level: 2,
                    inlines: vec![Inline::Text(heading)],
                });
            }
            FountainElement::Action(a) => {
                blocks.push(Block::Paragraph(parse_inlines(a)));
            }
            FountainElement::Character { name, .. } => {
                blocks.push(Block::Paragraph(vec![Inline::Bold(name.clone())]));
            }
            FountainElement::Parenthetical(p) => {
                blocks.push(Block::BlockQuote(vec![Inline::Italic(p.clone())]));
            }
            FountainElement::Dialogue(d) => {
                blocks.push(Block::BlockQuote(parse_inlines(d)));
            }
            FountainElement::DualDialogue { left, right } => {
                let join_items = |b: &DialogueBlock| -> String {
                    b.items
                        .iter()
                        .map(|it| match it {
                            DialogueItem::Parenthetical(p) | DialogueItem::Line(p) => p.clone(),
                        })
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                blocks.push(Block::Table(Table {
                    headers: vec![left.character.clone(), right.character.clone()],
                    rows: vec![vec![join_items(left), join_items(right)]],
                    caption: None,
                    short_caption: None,
                    ..Table::default()
                }));
            }
            FountainElement::Transition(t) => {
                blocks.push(Block::Paragraph(vec![Inline::Bold(t.clone())]));
            }
            FountainElement::Centered(c) => {
                blocks.push(Block::Paragraph(vec![Inline::Bold(c.clone())]));
            }
            FountainElement::Lyric(l) => {
                blocks.push(Block::BlockQuote(vec![Inline::Italic(l.clone())]));
            }
            FountainElement::PageBreak => blocks.push(Block::HorizontalRule),
            FountainElement::Section { depth, text } => {
                blocks.push(Block::Heading {
                    level: (*depth).clamp(1, 6),
                    inlines: vec![Inline::Text(text.clone())],
                });
            }
            FountainElement::Synopsis(s) => {
                blocks.push(Block::Paragraph(vec![Inline::Italic(format!(
                    "Synopsis: {s}"
                ))]));
            }
            FountainElement::Note(n) => {
                blocks.push(Block::Paragraph(vec![Inline::CriticComment(n.clone())]));
            }
        }
    }

    let mut metadata = BTreeMap::new();
    metadata.insert("module".into(), "SceneScript".into());
    for (k, v) in &script.title_page {
        metadata.insert(k.to_ascii_lowercase(), v.join(" / "));
    }

    Document {
        title,
        author,
        date: script.get_meta("Draft date").unwrap_or_default(),
        metadata,
        blocks,
    }
}

/// Convenience helper: exports a [`FountainScript`] directly to verified OOXML `.docx` bytes.
pub fn export_fountain_docx_bytes(script: &FountainScript, opts: &DocxOptions) -> Result<Vec<u8>> {
    let doc = fountain_to_document(script);
    export_docx_bytes(&doc, opts)
}

// ============================================================================
// SlideCraft — Quarto `.qmd` & Markdown Slide Deck Compiler
// ============================================================================

/// Rich content block on a [`CraftSlide`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlideBlock {
    Paragraph(Vec<Inline>),
    Bullets {
        ordered: bool,
        items: Vec<Vec<Inline>>,
    },
    /// Code block always emitted at crisp **10 pt** monospace across Beamer, HTML, and PPTX.
    CodeBlock {
        lang: String,
        code: String,
    },
    /// Display math equation (`$$ ... $$`).
    MathBlock(String),
    Table(Table),
    /// Sanitized vector SVG figure.
    SvgFigure {
        alt: String,
        svg: String,
    },
    Image {
        alt: String,
        src: String,
    },
    BlockQuote(Vec<Inline>),
    Callout {
        kind: String,
        title: String,
        body: String,
    },
}

/// One slide inside a `SlideCraft` [`SlideDeck`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CraftSlide {
    pub title: String,
    pub subtitle: Option<String>,
    pub blocks: Vec<SlideBlock>,
    pub notes: String,
    pub is_section_divider: bool,
    pub attributes: BTreeMap<String, String>,
}

impl CraftSlide {
    /// Extracts plain on-slide visible text for word count and fallback pacing.
    #[must_use]
    pub fn on_slide_plain_text(&self) -> String {
        let mut parts = Vec::new();
        if !self.title.trim().is_empty() {
            parts.push(self.title.clone());
        }
        if let Some(sub) = &self.subtitle {
            if !sub.trim().is_empty() {
                parts.push(sub.clone());
            }
        }
        for b in &self.blocks {
            match b {
                SlideBlock::Paragraph(inl) | SlideBlock::BlockQuote(inl) => {
                    parts.push(inl.iter().map(Inline::plain_text).collect());
                }
                SlideBlock::Bullets { items, .. } => {
                    for it in items {
                        parts.push(it.iter().map(Inline::plain_text).collect());
                    }
                }
                SlideBlock::CodeBlock { code, .. } | SlideBlock::MathBlock(code) => {
                    parts.push(code.clone());
                }
                SlideBlock::Table(t) => {
                    parts.push(t.headers.join(" "));
                    for r in &t.rows {
                        parts.push(r.join(" "));
                    }
                }
                SlideBlock::SvgFigure { alt, .. } | SlideBlock::Image { alt, .. } => {
                    if !alt.is_empty() {
                        parts.push(alt.clone());
                    }
                }
                SlideBlock::Callout { title, body, .. } => {
                    parts.push(format!("{title} {body}"));
                }
            }
        }
        parts.join(" ")
    }
}

/// Presenter pacing telemetry for an individual slide (calibrated to **125–135 wpm**).
#[derive(Clone, Debug, PartialEq)]
pub struct SlidePacing {
    pub slide_index: usize,
    pub title: String,
    pub spoken_words: usize,
    pub on_slide_words: usize,
    /// Duration at 135 wpm (fastest comfortable delivery).
    pub min_seconds: f64,
    /// Duration at 130 wpm (midpoint target).
    pub target_seconds: f64,
    /// Duration at 125 wpm (deliberate academic delivery).
    pub max_seconds: f64,
    pub pacing_status: String,
}

/// Full talk-time and per-slide presenter pacing report (125–135 wpm).
#[derive(Clone, Debug, PartialEq)]
pub struct DeckPacingReport {
    pub wpm_min: u32,
    pub wpm_max: u32,
    pub total_slides: usize,
    pub total_spoken_words: usize,
    pub total_min_minutes: f64,
    pub total_target_minutes: f64,
    pub total_max_minutes: f64,
    pub per_slide: Vec<SlidePacing>,
}

impl DeckPacingReport {
    /// Serializes pacing telemetry to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("SlideCraft".into()));
        m.insert("wpm_min".into(), JsonValue::Number(f64::from(self.wpm_min)));
        m.insert("wpm_max".into(), JsonValue::Number(f64::from(self.wpm_max)));
        m.insert(
            "total_slides".into(),
            JsonValue::Number(self.total_slides as f64),
        );
        m.insert(
            "total_spoken_words".into(),
            JsonValue::Number(self.total_spoken_words as f64),
        );
        m.insert(
            "total_min_minutes".into(),
            JsonValue::Number(self.total_min_minutes),
        );
        m.insert(
            "total_target_minutes".into(),
            JsonValue::Number(self.total_target_minutes),
        );
        m.insert(
            "total_max_minutes".into(),
            JsonValue::Number(self.total_max_minutes),
        );
        let slides_arr = self
            .per_slide
            .iter()
            .map(|s| {
                let mut sm = BTreeMap::new();
                sm.insert(
                    "slide_index".into(),
                    JsonValue::Number(s.slide_index as f64),
                );
                sm.insert("title".into(), JsonValue::String(s.title.clone()));
                sm.insert(
                    "spoken_words".into(),
                    JsonValue::Number(s.spoken_words as f64),
                );
                sm.insert(
                    "on_slide_words".into(),
                    JsonValue::Number(s.on_slide_words as f64),
                );
                sm.insert("min_seconds".into(), JsonValue::Number(s.min_seconds));
                sm.insert("target_seconds".into(), JsonValue::Number(s.target_seconds));
                sm.insert("max_seconds".into(), JsonValue::Number(s.max_seconds));
                sm.insert(
                    "pacing_status".into(),
                    JsonValue::String(s.pacing_status.clone()),
                );
                JsonValue::Object(sm)
            })
            .collect();
        m.insert("per_slide".into(), JsonValue::Array(slides_arr));
        JsonValue::Object(m)
    }
}

/// Complete `SlideCraft` slide deck parsed from Quarto `.qmd` or Markdown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlideDeck {
    pub title: String,
    pub subtitle: String,
    pub author: String,
    pub date: String,
    pub institute: String,
    pub theme: String,
    pub aspect_ratio: String,
    pub metadata: BTreeMap<String, String>,
    pub slides: Vec<CraftSlide>,
}

impl SlideDeck {
    /// Computes presenter pacing at **125–135 wpm** per slide and total talk time.
    #[must_use]
    pub fn estimate_pacing(&self) -> DeckPacingReport {
        const WPM_MIN: f64 = 125.0;
        const WPM_TARGET: f64 = 130.0;
        const WPM_MAX: f64 = 135.0;

        let mut per_slide = Vec::with_capacity(self.slides.len());
        let mut total_words = 0usize;

        for (idx, slide) in self.slides.iter().enumerate() {
            let notes_words = slide.notes.split_whitespace().count();
            let on_slide_words = slide.on_slide_plain_text().split_whitespace().count();
            // Prefer speaker-note word count over on-slide text when notes exist, matching live presenter delivery.
            let spoken_words = if notes_words > 0 {
                notes_words
            } else {
                on_slide_words
            };
            total_words += spoken_words;

            let min_seconds = round1((spoken_words as f64) * 60.0 / WPM_MAX);
            let target_seconds = round1((spoken_words as f64) * 60.0 / WPM_TARGET);
            let max_seconds = round1((spoken_words as f64) * 60.0 / WPM_MIN);
            let pacing_status = if on_slide_words > 95 {
                "dense".to_string()
            } else if spoken_words < 15 && !slide.is_section_divider {
                "sparse".to_string()
            } else {
                "balanced".to_string()
            };

            per_slide.push(SlidePacing {
                slide_index: idx + 1,
                title: if slide.title.is_empty() {
                    format!("Slide {}", idx + 1)
                } else {
                    slide.title.clone()
                },
                spoken_words,
                on_slide_words,
                min_seconds,
                target_seconds,
                max_seconds,
                pacing_status,
            });
        }

        DeckPacingReport {
            wpm_min: 125,
            wpm_max: 135,
            total_slides: self.slides.len(),
            total_spoken_words: total_words,
            total_min_minutes: round2((total_words as f64) / WPM_MAX),
            total_target_minutes: round2((total_words as f64) / WPM_TARGET),
            total_max_minutes: round2((total_words as f64) / WPM_MIN),
            per_slide,
        }
    }

    /// Converts into basic [`Slide`] IR structs for interoperability with `crate::pptx`.
    #[must_use]
    pub fn to_ir_slides(&self) -> Vec<Slide> {
        self.slides
            .iter()
            .map(|s| {
                let mut bullets = Vec::new();
                let mut tables = Vec::new();
                for blk in &s.blocks {
                    match blk {
                        SlideBlock::Paragraph(inl) | SlideBlock::BlockQuote(inl) => {
                            let t: String = inl.iter().map(Inline::plain_text).collect();
                            if !t.trim().is_empty() {
                                bullets.push(t);
                            }
                        }
                        SlideBlock::Bullets { items, .. } => {
                            for it in items {
                                let t: String = it.iter().map(Inline::plain_text).collect();
                                if !t.trim().is_empty() {
                                    bullets.push(t);
                                }
                            }
                        }
                        SlideBlock::CodeBlock { code, .. } | SlideBlock::MathBlock(code) => {
                            bullets.push(code.clone());
                        }
                        SlideBlock::Table(t) => tables.push(t.clone()),
                        SlideBlock::SvgFigure { alt, .. } | SlideBlock::Image { alt, .. } => {
                            bullets.push(format!("[Figure: {alt}]"));
                        }
                        SlideBlock::Callout { title, body, .. } => {
                            bullets.push(format!("{title}: {body}"));
                        }
                    }
                }
                Slide {
                    title: s.title.clone(),
                    bullets,
                    tables,
                    notes: s.notes.clone(),
                }
            })
            .collect()
    }
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Parses a Quarto `.qmd` or Markdown slide deck (`---` dividers, `#`/`##` slides,
/// `::: {.notes}` and `Note:` speaker notes, math equations, 10 pt code blocks, SVG figures).
#[must_use]
pub fn parse_slide_deck(input: &str) -> SlideDeck {
    let normalized = input
        .strip_prefix('\u{FEFF}')
        .unwrap_or(input)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let mut deck = SlideDeck {
        theme: "Madrid".to_string(),
        aspect_ratio: "16:9".to_string(),
        ..SlideDeck::default()
    };

    let lines: Vec<&str> = normalized.lines().collect();
    let mut i = 0usize;

    // 1. Parse optional YAML frontmatter (`---` ... `---`)
    if lines.first().map(|l| l.trim()) == Some("---") {
        let mut end_fm = None;
        for (idx, line) in lines.iter().enumerate().skip(1) {
            let t = line.trim();
            if t == "---" || t == "..." {
                end_fm = Some(idx);
                break;
            }
        }
        if let Some(end) = end_fm {
            for line in &lines[1..end] {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = t.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                    if val.is_empty() {
                        continue;
                    }
                    match key.as_str() {
                        "title" => deck.title = val,
                        "subtitle" => deck.subtitle = val,
                        "author" => deck.author = val,
                        "date" => deck.date = val,
                        "institute" => deck.institute = val,
                        "theme" => deck.theme = val,
                        "aspectratio" | "aspect-ratio" => deck.aspect_ratio = val,
                        _ => {
                            deck.metadata.insert(key, val);
                        }
                    }
                }
            }
            i = end + 1;
        }
    }

    // 2. Partition body into raw slide chunks (tracking code fences, `$$` math blocks, and `:::`
    //    fenced-div depth so `---`, `#`, and `##` inside code or speaker notes never trigger false splits)
    let mut raw_slides: Vec<Vec<&str>> = Vec::new();
    let mut cur_chunk: Vec<&str> = Vec::new();
    let mut in_code_fence = false;
    let mut in_math_fence = false;
    let mut div_depth = 0usize;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_code_fence = !in_code_fence;
            cur_chunk.push(line);
            i += 1;
            continue;
        }
        if !in_code_fence && trimmed == "$$" {
            in_math_fence = !in_math_fence;
            cur_chunk.push(line);
            i += 1;
            continue;
        }
        if !in_code_fence && !in_math_fence {
            if trimmed.starts_with(":::") {
                if trimmed == ":::" || trimmed.chars().all(|c| c == ':') {
                    div_depth = div_depth.saturating_sub(1);
                } else {
                    div_depth += 1;
                }
                cur_chunk.push(line);
                i += 1;
                continue;
            }
            if div_depth == 0 && (trimmed == "---" || trimmed == "***") {
                if chunk_has_content(&cur_chunk) {
                    raw_slides.push(std::mem::take(&mut cur_chunk));
                }
                i += 1;
                continue;
            }
            // Quarto/Pandoc slide break on `# Section` or `## Slide Title`
            if div_depth == 0
                && (trimmed.starts_with("# ") || trimmed.starts_with("## "))
                && chunk_has_content(&cur_chunk)
            {
                raw_slides.push(std::mem::take(&mut cur_chunk));
            }
        }

        cur_chunk.push(line);
        i += 1;
    }
    if chunk_has_content(&cur_chunk) {
        raw_slides.push(cur_chunk);
    }

    // 3. Parse each slide chunk into a rich CraftSlide
    for chunk in raw_slides {
        let slide = parse_single_craft_slide(&chunk);
        deck.slides.push(slide);
    }

    if deck.title.is_empty() {
        if let Some(first) = deck.slides.first() {
            deck.title = first.title.clone();
        }
    }
    if deck.title.is_empty() {
        deck.title = "Untitled Slide Deck".to_string();
    }

    deck
}

fn chunk_has_content(chunk: &[&str]) -> bool {
    chunk.iter().any(|l| !l.trim().is_empty())
}

fn parse_single_craft_slide(lines: &[&str]) -> CraftSlide {
    let mut slide = CraftSlide::default();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Slide heading (`# ` section divider or `## ` slide title)
        if slide.title.is_empty() && (trimmed.starts_with("# ") || trimmed.starts_with("## ")) {
            let is_h1 = trimmed.starts_with("# ");
            let raw_title = if is_h1 { &trimmed[2..] } else { &trimmed[3..] };
            let (clean_title, attrs) = split_heading_attributes(raw_title);
            slide.title = clean_title;
            slide.attributes.extend(attrs);
            if is_h1 {
                slide.is_section_divider = true;
            }
            i += 1;
            continue;
        }
        if slide.subtitle.is_none() && trimmed.starts_with("### ") && slide.blocks.is_empty() {
            let (sub, _) = split_heading_attributes(&trimmed[4..]);
            slide.subtitle = Some(sub);
            i += 1;
            continue;
        }

        // Quarto fenced div: `::: {.notes}` or `::: {.callout-...}`
        if trimmed.starts_with(":::") && !trimmed.chars().all(|c| c == ':') {
            let header = trimmed.trim_start_matches(':').trim();
            i += 1;
            let mut inner_lines = Vec::new();
            while i < lines.len() {
                let lt = lines[i].trim();
                if lt.starts_with(":::") && lt.chars().all(|c| c == ':') {
                    i += 1;
                    break;
                }
                inner_lines.push(lines[i]);
                i += 1;
            }
            let inner_text = inner_lines.join("\n").trim().to_string();
            let lower_hdr = header.to_ascii_lowercase();
            if lower_hdr.contains(".notes") || lower_hdr == "notes" {
                if !inner_text.is_empty() {
                    if !slide.notes.is_empty() {
                        slide.notes.push('\n');
                    }
                    slide.notes.push_str(&inner_text);
                }
            } else if lower_hdr.contains(".callout-") {
                let kind = extract_callout_kind(&lower_hdr);
                let title = format!(
                    "{}{}",
                    kind.chars().next().unwrap_or('N').to_uppercase(),
                    &kind[1..]
                );
                slide.blocks.push(SlideBlock::Callout {
                    kind,
                    title,
                    body: inner_text,
                });
            } else if !inner_text.is_empty() {
                slide
                    .blocks
                    .push(SlideBlock::Paragraph(parse_inlines(&inner_text)));
            }
            continue;
        }

        // `Note:` / `Notes:` speaker note line(s)
        if let Some(note_rest) = trimmed
            .strip_prefix("Note:")
            .or_else(|| trimmed.strip_prefix("Notes:"))
        {
            let mut n_lines = vec![note_rest.trim().to_string()];
            i += 1;
            while i < lines.len() && !lines[i].trim().is_empty() {
                let nt = lines[i].trim();
                if nt.starts_with("```")
                    || nt.starts_with(":::")
                    || nt.starts_with("$$")
                    || nt.starts_with('#')
                {
                    break;
                }
                n_lines.push(nt.to_string());
                i += 1;
            }
            let note_text = n_lines
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            if !note_text.is_empty() {
                if !slide.notes.is_empty() {
                    slide.notes.push('\n');
                }
                slide.notes.push_str(&note_text);
            }
            continue;
        }

        // Fenced code block (including Quarto ```` ```{python} ```` / ```` ```{r} ````)
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            let fence = if trimmed.starts_with("```") {
                "```"
            } else {
                "~~~"
            };
            let lang = trimmed[3..]
                .trim()
                .trim_matches(['{', '}'])
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with(fence) {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            slide.blocks.push(SlideBlock::CodeBlock {
                lang,
                code: code_lines.join("\n"),
            });
            continue;
        }

        // Display math block `$$ ... $$`
        if trimmed.starts_with("$$") {
            if trimmed.len() > 4 && trimmed.ends_with("$$") {
                let expr = trimmed[2..trimmed.len() - 2].trim().to_string();
                if !expr.is_empty() {
                    slide.blocks.push(SlideBlock::MathBlock(expr));
                }
                i += 1;
                continue;
            }
            let mut math_lines = Vec::new();
            let first = trimmed.trim_start_matches("$$").trim();
            if !first.is_empty() {
                math_lines.push(first.to_string());
            }
            i += 1;
            while i < lines.len() {
                let lt = lines[i].trim();
                if lt.ends_with("$$") {
                    let tail = lt.trim_end_matches("$$").trim();
                    if !tail.is_empty() {
                        math_lines.push(tail.to_string());
                    }
                    i += 1;
                    break;
                }
                math_lines.push(lt.to_string());
                i += 1;
            }
            let expr = math_lines.join(" ").trim().to_string();
            if !expr.is_empty() {
                slide.blocks.push(SlideBlock::MathBlock(expr));
            }
            continue;
        }

        // Inline raw `<svg ...>...</svg>` vector figure
        if trimmed.starts_with("<svg") {
            let mut svg_buf = String::from(lines[i]);
            while !svg_buf.contains("</svg>") && i + 1 < lines.len() {
                i += 1;
                svg_buf.push('\n');
                svg_buf.push_str(lines[i]);
            }
            i += 1;
            if let Some(clean_svg) = sanitize_and_validate_svg(&svg_buf) {
                slide.blocks.push(SlideBlock::SvgFigure {
                    alt: "Vector Figure".to_string(),
                    svg: clean_svg,
                });
            }
            continue;
        }

        // Markdown image (`![alt](src)` or inline data-URI SVG)
        if trimmed.starts_with("![") {
            if let Some((alt, src)) = parse_md_image_line(trimmed) {
                if let Some(raw_svg) = extract_data_uri_svg(&src) {
                    if let Some(clean_svg) = sanitize_and_validate_svg(&raw_svg) {
                        slide.blocks.push(SlideBlock::SvgFigure {
                            alt,
                            svg: clean_svg,
                        });
                        i += 1;
                        continue;
                    }
                }
                slide.blocks.push(SlideBlock::Image { alt, src });
                i += 1;
                continue;
            }
        }

        // Pipe table
        if trimmed.starts_with('|')
            && i + 1 < lines.len()
            && lines[i + 1].trim().starts_with('|')
            && lines[i + 1].contains("---")
        {
            let mut tbl_lines = vec![lines[i], lines[i + 1]];
            i += 2;
            while i < lines.len() && lines[i].trim().starts_with('|') {
                tbl_lines.push(lines[i]);
                i += 1;
            }
            let parsed_doc = parse_markdown(&tbl_lines.join("\n"));
            for b in parsed_doc.blocks {
                if let Block::Table(tbl) = b {
                    slide.blocks.push(SlideBlock::Table(tbl));
                }
            }
            continue;
        }

        // Unordered / Ordered list
        if is_bullet_line(trimmed) || is_ordered_line(trimmed) {
            let ordered = is_ordered_line(trimmed);
            let mut items = Vec::new();
            while i < lines.len() {
                let lt = lines[i].trim();
                if ordered {
                    if let Some(rest) = strip_ordered_prefix(lt) {
                        items.push(parse_inlines(rest));
                        i += 1;
                        continue;
                    }
                } else if let Some(rest) = strip_bullet_prefix(lt) {
                    items.push(parse_inlines(rest));
                    i += 1;
                    continue;
                }
                break;
            }
            if !items.is_empty() {
                slide.blocks.push(SlideBlock::Bullets { ordered, items });
            }
            continue;
        }

        // Blockquote
        if trimmed.starts_with('>') {
            let mut q = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                q.push(lines[i].trim().trim_start_matches('>').trim());
                i += 1;
            }
            slide
                .blocks
                .push(SlideBlock::BlockQuote(parse_inlines(&q.join(" "))));
            continue;
        }

        // Regular paragraph (or subheading inside slide)
        let mut p_lines = vec![trimmed.trim_start_matches('#').trim()];
        i += 1;
        while i < lines.len() {
            let lt = lines[i].trim();
            if lt.is_empty()
                || lt.starts_with('#')
                || lt.starts_with("```")
                || lt.starts_with("~~~")
                || lt.starts_with("$$")
                || lt.starts_with(":::")
                || lt.starts_with("Note:")
                || lt.starts_with("Notes:")
                || lt.starts_with("<svg")
                || lt.starts_with("![")
                || lt.starts_with('|')
                || lt.starts_with('>')
                || is_bullet_line(lt)
                || is_ordered_line(lt)
            {
                break;
            }
            p_lines.push(lt);
            i += 1;
        }
        let joined = p_lines.join(" ");
        if !joined.trim().is_empty() {
            slide
                .blocks
                .push(SlideBlock::Paragraph(parse_inlines(joined.trim())));
        }
    }

    if !slide.blocks.is_empty() {
        slide.is_section_divider = false;
    }
    slide
}

fn split_heading_attributes(raw: &str) -> (String, BTreeMap<String, String>) {
    let mut attrs = BTreeMap::new();
    let trimmed = raw.trim();
    if let Some(open) = trimmed.rfind('{') {
        if trimmed.ends_with('}') && open > 0 {
            let attr_str = &trimmed[open + 1..trimmed.len() - 1];
            for tok in attr_str.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    attrs.insert(k.trim().to_string(), v.trim().trim_matches('"').to_string());
                } else if let Some(cls) = tok.strip_prefix('.') {
                    attrs.insert(format!("class:{cls}"), "true".to_string());
                } else if let Some(id) = tok.strip_prefix('#') {
                    attrs.insert("id".to_string(), id.to_string());
                }
            }
            return (trimmed[..open].trim().to_string(), attrs);
        }
    }
    (trimmed.to_string(), attrs)
}

fn extract_callout_kind(lower_hdr: &str) -> String {
    if let Some(pos) = lower_hdr.find(".callout-") {
        let rest = &lower_hdr[pos + ".callout-".len()..];
        let kind: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if !kind.is_empty() {
            return kind;
        }
    }
    "note".to_string()
}

fn parse_md_image_line(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("![")?;
    let close_br = rest.find("](")?;
    let alt = rest[..close_br].trim().to_string();
    let after = &rest[close_br + 2..];
    // Strip optional trailing `{...}` Quarto image attributes after closing `)`
    let close_paren = after.rfind(')')?;
    let src = after[..close_paren].trim().to_string();
    Some((alt, src))
}

fn extract_data_uri_svg(src: &str) -> Option<String> {
    let lower = src.to_ascii_lowercase();
    if !lower.starts_with("data:image/svg+xml") {
        return None;
    }
    let comma = src.find(',')?;
    let payload = &src[comma + 1..];
    if lower[..comma].contains("utf8") || payload.trim_start().starts_with('<') {
        Some(percent_decode_simple(payload))
    } else {
        None
    }
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_bullet_line(line: &str) -> bool {
    strip_bullet_prefix(line).is_some()
}

fn strip_bullet_prefix(line: &str) -> Option<&str> {
    line.strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))
        .or_else(|| line.strip_prefix("+ "))
}

fn is_ordered_line(line: &str) -> bool {
    strip_ordered_prefix(line).is_some()
}

fn strip_ordered_prefix(line: &str) -> Option<&str> {
    let digits = line.chars().take_while(char::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let rest = &line[digits..];
    rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") "))
}

/// Exports a [`SlideDeck`] to publication-grade LaTeX Beamer (`.tex`) with **10 pt** code blocks,
/// native Booktabs tables, display math, vector figure placeholders, and `\note{...}` speaker notes.
#[must_use]
pub fn export_beamer_tex(deck: &SlideDeck) -> String {
    let pacing = deck.estimate_pacing();
    let aspect = match deck.aspect_ratio.trim() {
        "4:3" => "43",
        "16:10" => "1610",
        _ => "169",
    };
    let theme = if deck.theme.trim().is_empty() {
        "Madrid"
    } else {
        deck.theme.trim()
    };

    let mut out = String::new();
    out.push_str(&format!(
        concat!(
            "% Generated by SlideCraft (Hey-Ho Pure Rust)\n",
            "% Presenter Pacing Estimate ({wpm_min}-{wpm_max} wpm): {words} spoken words -> {tmin:.2}-{tmax:.2} min across {slides} slides\n",
            "\\documentclass[aspectratio={aspect},11pt]{{beamer}}\n",
            "\\usetheme{{{theme}}}\n",
            "\\usepackage[utf8]{{inputenc}}\n",
            "\\usepackage[T1]{{fontenc}}\n",
            "\\usepackage{{booktabs}}\n",
            "\\usepackage{{amsmath,amssymb}}\n",
            "\\usepackage{{graphicx}}\n",
            "\\usepackage{{listings}}\n",
            "\\lstset{{basicstyle=\\ttfamily\\fontsize{{10}}{{12}}\\selectfont,breaklines=true,frame=single,columns=fullflexible}}\n",
            "\\title{{{title}}}\n",
        ),
        wpm_min = pacing.wpm_min,
        wpm_max = pacing.wpm_max,
        words = pacing.total_spoken_words,
        tmin = pacing.total_min_minutes,
        tmax = pacing.total_max_minutes,
        slides = pacing.total_slides,
        aspect = aspect,
        theme = latex_escape(theme),
        title = latex_escape(&deck.title),
    ));
    if !deck.subtitle.is_empty() {
        out.push_str(&format!("\\subtitle{{{}}}\n", latex_escape(&deck.subtitle)));
    }
    if !deck.author.is_empty() {
        out.push_str(&format!("\\author{{{}}}\n", latex_escape(&deck.author)));
    }
    if !deck.institute.is_empty() {
        out.push_str(&format!(
            "\\institute{{{}}}\n",
            latex_escape(&deck.institute)
        ));
    }
    if !deck.date.is_empty() {
        out.push_str(&format!("\\date{{{}}}\n", latex_escape(&deck.date)));
    }
    out.push_str("\\begin{document}\n\n\\begin{frame}\n  \\titlepage\n\\end{frame}\n\n");

    for (idx, slide) in deck.slides.iter().enumerate() {
        let has_code = slide
            .blocks
            .iter()
            .any(|b| matches!(b, SlideBlock::CodeBlock { .. }));
        let sp = &pacing.per_slide[idx];
        out.push_str(&format!(
            "% Slide {} ({} words, {:.0}s-{:.0}s @ 125-135 wpm)\n",
            idx + 1,
            sp.spoken_words,
            sp.min_seconds,
            sp.max_seconds
        ));
        if has_code {
            out.push_str(&format!(
                "\\begin{{frame}}[fragile]{{{}}}\n",
                latex_escape(&slide.title)
            ));
        } else {
            out.push_str(&format!(
                "\\begin{{frame}}{{{}}}\n",
                latex_escape(&slide.title)
            ));
        }
        if let Some(sub) = &slide.subtitle {
            out.push_str(&format!("  \\framesubtitle{{{}}}\n", latex_escape(sub)));
        }

        for blk in &slide.blocks {
            match blk {
                SlideBlock::Paragraph(inl) => {
                    out.push_str(&format!("  {}\n\n", slide_inlines_to_latex(inl)));
                }
                SlideBlock::Bullets { ordered, items } => {
                    let env = if *ordered { "enumerate" } else { "itemize" };
                    out.push_str(&format!("  \\begin{{{env}}}\n"));
                    for item in items {
                        out.push_str(&format!("    \\item {}\n", slide_inlines_to_latex(item)));
                    }
                    out.push_str(&format!("  \\end{{{env}}}\n"));
                }
                SlideBlock::CodeBlock { code, .. } => {
                    let safe_code = code.replace("\\end{lstlisting}", "\\end{lstlist\\-ing}");
                    out.push_str("  \\begin{lstlisting}\n");
                    out.push_str(&safe_code);
                    out.push_str("\n  \\end{lstlisting}\n");
                }
                SlideBlock::MathBlock(expr) => {
                    out.push_str("  \\[\n    ");
                    out.push_str(expr);
                    out.push_str("\n  \\]\n");
                }
                SlideBlock::Table(tbl) => {
                    let cols = "l".repeat(tbl.headers.len().max(1));
                    out.push_str(&format!(
                        "  \\begin{{table}}\\centering\n  \\begin{{tabular}}{{{cols}}}\n  \\toprule\n"
                    ));
                    let hdr: Vec<String> = tbl.headers.iter().map(|h| latex_escape(h)).collect();
                    out.push_str(&format!("    {} \\\\\n  \\midrule\n", hdr.join(" & ")));
                    for row in &tbl.rows {
                        let cells: Vec<String> = row.iter().map(|c| latex_escape(c)).collect();
                        out.push_str(&format!("    {} \\\\\n", cells.join(" & ")));
                    }
                    out.push_str("  \\bottomrule\n  \\end{tabular}\n  \\end{table}\n");
                }
                SlideBlock::SvgFigure { alt, .. } => {
                    out.push_str(&format!(
                        "  \\begin{{center}}\\textit{{[Vector SVG Figure: {}]}}\\end{{center}}\n",
                        latex_escape(alt)
                    ));
                }
                SlideBlock::Image { alt, src } => {
                    let safe_src: String = src
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
                        .collect();
                    out.push_str(&format!(
                        "  \\begin{{figure}}\\centering\\includegraphics[width=0.82\\linewidth]{{{safe_src}}}\\caption{{{}}}\\end{{figure}}\n",
                        latex_escape(alt)
                    ));
                }
                SlideBlock::BlockQuote(inl) => {
                    out.push_str(&format!(
                        "  \\begin{{quote}}{}\\end{{quote}}\n",
                        slide_inlines_to_latex(inl)
                    ));
                }
                SlideBlock::Callout { title, body, .. } => {
                    out.push_str(&format!(
                        "  \\begin{{block}}{{{}}}\n    {}\n  \\end{{block}}\n",
                        latex_escape(title),
                        latex_escape(body)
                    ));
                }
            }
        }

        if !slide.notes.trim().is_empty() {
            out.push_str(&format!(
                "  \\note{{{}}}\n",
                latex_escape(slide.notes.trim())
            ));
        }
        out.push_str("\\end{frame}\n\n");
    }

    out.push_str("\\end{document}\n");
    out
}

fn slide_inlines_to_latex(inlines: &[Inline]) -> String {
    let mut out = String::new();
    for inl in inlines {
        match inl {
            Inline::Text(s) => out.push_str(&latex_escape(s)),
            Inline::Bold(s) => out.push_str(&format!("\\textbf{{{}}}", latex_escape(s))),
            Inline::Italic(s) => out.push_str(&format!("\\textit{{{}}}", latex_escape(s))),
            Inline::Code(s) => out.push_str(&format!("\\texttt{{{}}}", latex_escape(s))),
            Inline::Math(m) => out.push_str(&format!("${m}$")),
            Inline::Link { text, url } => out.push_str(&format!(
                "\\href{{{}}}{{{}}}",
                latex_escape(url),
                latex_escape(text)
            )),
            other => out.push_str(&latex_escape(&other.plain_text())),
        }
    }
    out
}

/// Exports a [`SlideDeck`] to a **100% offline zero-CDN self-contained HTML5 presentation**
/// (`SlideCraft`) featuring Arrow/Space/PageUp/PageDown/`S`-notes/`O`-overview/`F`-fullscreen
/// keyboard controls, live 125–135 wpm presenter pacing HUD, 10 pt code blocks, offline rendered
/// math, Booktabs tables, and inline sanitized vector SVG figures.
#[must_use]
pub fn export_reveal_html(deck: &SlideDeck) -> String {
    let pacing = deck.estimate_pacing();
    let mut slides_html = String::new();

    // Cover / Title slide (index 0)
    slides_html.push_str(&format!(
        concat!(
            "  <section class=\"sc-slide sc-title-slide active\" data-index=\"0\" data-notes=\"{notes}\" data-pacing=\"Cover slide\">\n",
            "    <div class=\"sc-badge\">SlideCraft · Offline Deck</div>\n",
            "    <h1 class=\"sc-deck-title\">{title}</h1>\n",
            "{sub}{meta}",
            "    <div class=\"sc-pacing-pill\">Talk estimate ({wmin}–{wmax} wpm): {tmin:.1}–{tmax:.1} min ({words} spoken words · {cnt} slides)</div>\n",
            "  </section>\n"
        ),
        notes = xml_escape(&format!(
            "Welcome. Total deck pacing at 125-135 wpm: {:.1}-{:.1} minutes across {} slides.",
            pacing.total_min_minutes, pacing.total_max_minutes, pacing.total_slides
        )),
        title = xml_escape(&deck.title),
        sub = if deck.subtitle.is_empty() {
            String::new()
        } else {
            format!("    <p class=\"sc-deck-subtitle\">{}</p>\n", xml_escape(&deck.subtitle))
        },
        meta = {
            let pieces: Vec<&str> = [deck.author.as_str(), deck.institute.as_str(), deck.date.as_str()]
                .into_iter()
                .filter(|s| !s.trim().is_empty())
                .collect();
            if pieces.is_empty() {
                String::new()
            } else {
                format!(
                    "    <p class=\"sc-deck-meta\">{}</p>\n",
                    xml_escape(&pieces.join(" · "))
                )
            }
        },
        wmin = pacing.wpm_min,
        wmax = pacing.wpm_max,
        tmin = pacing.total_min_minutes,
        tmax = pacing.total_max_minutes,
        words = pacing.total_spoken_words,
        cnt = pacing.total_slides
    ));

    for (idx, slide) in deck.slides.iter().enumerate() {
        let slide_no = idx + 1;
        let sp = &pacing.per_slide[idx];
        let pacing_label = format!(
            "{} words · {:.0}–{:.0}s @ 125–135 wpm ({})",
            sp.spoken_words, sp.min_seconds, sp.max_seconds, sp.pacing_status
        );
        let divider_cls = if slide.is_section_divider {
            " sc-section-slide"
        } else {
            ""
        };
        slides_html.push_str(&format!(
            "  <section class=\"sc-slide{divider_cls}\" data-index=\"{slide_no}\" data-notes=\"{}\" data-pacing=\"{}\">\n",
            xml_escape(&slide.notes),
            xml_escape(&pacing_label)
        ));
        if !slide.title.is_empty() {
            slides_html.push_str(&format!(
                "    <h2 class=\"sc-slide-title\">{}</h2>\n",
                xml_escape(&slide.title)
            ));
        }
        if let Some(sub) = &slide.subtitle {
            slides_html.push_str(&format!(
                "    <p class=\"sc-slide-subtitle\">{}</p>\n",
                xml_escape(sub)
            ));
        }
        slides_html.push_str("    <div class=\"sc-slide-body\">\n");

        for blk in &slide.blocks {
            match blk {
                SlideBlock::Paragraph(inl) => {
                    slides_html.push_str(&format!(
                        "      <p>{}</p>\n",
                        render_inlines_html_local(inl)
                    ));
                }
                SlideBlock::Bullets { ordered, items } => {
                    let tag = if *ordered { "ol" } else { "ul" };
                    slides_html.push_str(&format!("      <{tag} class=\"sc-list\">\n"));
                    for item in items {
                        slides_html.push_str(&format!(
                            "        <li>{}</li>\n",
                            render_inlines_html_local(item)
                        ));
                    }
                    slides_html.push_str(&format!("      </{tag}>\n"));
                }
                SlideBlock::CodeBlock { lang, code } => {
                    slides_html.push_str(&format!(
                        "      <pre class=\"sc-code\" data-lang=\"{}\"><code>{}</code></pre>\n",
                        xml_escape(lang),
                        xml_escape(code)
                    ));
                }
                SlideBlock::MathBlock(expr) => {
                    slides_html.push_str(&format!(
                        "      <div class=\"sc-math\" role=\"math\" aria-label=\"{}\">{}</div>\n",
                        xml_escape(expr),
                        xml_escape(&pretty_offline_math(expr))
                    ));
                }
                SlideBlock::Table(tbl) => {
                    slides_html.push_str("      <table class=\"sc-table\"><thead><tr>");
                    for h in &tbl.headers {
                        slides_html.push_str(&format!("<th>{}</th>", xml_escape(h)));
                    }
                    slides_html.push_str("</tr></thead><tbody>");
                    for row in &tbl.rows {
                        slides_html.push_str("<tr>");
                        for c in row {
                            slides_html.push_str(&format!("<td>{}</td>", xml_escape(c)));
                        }
                        slides_html.push_str("</tr>");
                    }
                    slides_html.push_str("</tbody></table>\n");
                }
                SlideBlock::SvgFigure { alt, svg } => {
                    slides_html.push_str(&format!(
                        "      <figure class=\"sc-svg-figure\">{svg}<figcaption>{}</figcaption></figure>\n",
                        xml_escape(alt)
                    ));
                }
                SlideBlock::Image { alt, src } => {
                    slides_html.push_str(&format!(
                        "      <figure class=\"sc-figure\"><img src=\"{}\" alt=\"{}\"/><figcaption>{}</figcaption></figure>\n",
                        xml_escape(src),
                        xml_escape(alt),
                        xml_escape(alt)
                    ));
                }
                SlideBlock::BlockQuote(inl) => {
                    slides_html.push_str(&format!(
                        "      <blockquote>{}</blockquote>\n",
                        render_inlines_html_local(inl)
                    ));
                }
                SlideBlock::Callout { kind, title, body } => {
                    slides_html.push_str(&format!(
                        "      <div class=\"sc-callout sc-callout-{}\"><strong>{}</strong><p>{}</p></div>\n",
                        xml_escape(kind),
                        xml_escape(title),
                        xml_escape(body)
                    ));
                }
            }
        }

        slides_html.push_str("    </div>\n  </section>\n");
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="en-GB">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <meta name="generator" content="SlideCraft (Hey-Ho Pure Rust, 100% Offline Zero-CDN)"/>
  <title>{title}</title>
  <style>
    :root {{ --bg: #0f172a; --card: #ffffff; --ink: #0f172a; --muted: #475569; --accent: #0072b2; --accent2: #009e73; }}
    * {{ box-sizing: border-box; }}
    html, body {{ margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--ink); font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; overflow: hidden; }}
    #sc-deck {{ position: relative; width: 100vw; height: 100vh; display: flex; align-items: center; justify-content: center; padding: 24px; }}
    .sc-slide {{ display: none; width: min(1120px, 94vw); height: min(630px, 86vh); background: var(--card); border-radius: 12px; padding: 40px 52px; box-shadow: 0 24px 60px rgba(0,0,0,0.45); overflow-y: auto; flex-direction: column; }}
    .sc-slide.active {{ display: flex; }}
    .sc-title-slide, .sc-section-slide {{ justify-content: center; text-align: center; background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%); color: #f8fafc; }}
    .sc-badge {{ display: inline-block; margin: 0 auto 16px; padding: 4px 12px; border-radius: 999px; background: rgba(255,255,255,0.14); font-size: 12px; letter-spacing: 0.06em; text-transform: uppercase; }}
    .sc-deck-title {{ font-size: 2.3rem; margin: 0 0 12px; line-height: 1.2; }}
    .sc-deck-subtitle {{ font-size: 1.25rem; color: #cbd5e1; margin: 0 0 20px; }}
    .sc-deck-meta {{ font-size: 1rem; color: #94a3b8; margin: 0 0 24px; }}
    .sc-pacing-pill {{ display: inline-block; margin: 0 auto; padding: 6px 14px; border-radius: 8px; background: rgba(0,158,115,0.22); border: 1px solid rgba(0,158,115,0.5); font-size: 0.9rem; color: #d1fae5; }}
    .sc-slide-title {{ margin: 0 0 10px; font-size: 1.75rem; color: var(--accent); border-bottom: 2px solid #e2e8f0; padding-bottom: 8px; }}
    .sc-slide-subtitle {{ margin: 0 0 14px; color: var(--muted); font-size: 1.05rem; }}
    .sc-slide-body {{ flex: 1; font-size: 1.1rem; line-height: 1.5; }}
    .sc-list li {{ margin-bottom: 0.55rem; }}
    pre.sc-code {{ font-family: ui-monospace, "JetBrains Mono", "Courier New", monospace; font-size: 10pt; line-height: 1.35; background: #f1f5f9; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px 14px; overflow-x: auto; margin: 12px 0; }}
    code {{ font-family: ui-monospace, "JetBrains Mono", "Courier New", monospace; font-size: 10pt; }}
    .sc-math {{ font-family: "Cambria Math", "STIX Two Math", Georgia, serif; font-size: 1.3rem; text-align: center; padding: 12px; margin: 12px 0; background: #f8fafc; border-left: 4px solid var(--accent); }}
    table.sc-table {{ border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 0.95rem; }}
    table.sc-table th, table.sc-table td {{ padding: 6px 10px; text-align: left; border-bottom: 1px solid #cbd5e1; }}
    table.sc-table th {{ border-top: 2px solid #0f172a; border-bottom: 1.5px solid #0f172a; font-weight: 700; }}
    .sc-svg-figure, .sc-figure {{ text-align: center; margin: 12px 0; }}
    .sc-svg-figure svg {{ max-width: 100%; max-height: 300px; height: auto; }}
    .sc-svg-figure figcaption, .sc-figure figcaption {{ font-size: 0.85rem; color: var(--muted); margin-top: 6px; }}
    .sc-callout {{ border-left: 4px solid var(--accent2); background: #f0fdf4; padding: 10px 14px; border-radius: 4px; margin: 10px 0; }}
    #sc-hud {{ position: fixed; bottom: 12px; left: 24px; right: 24px; display: flex; justify-content: space-between; align-items: center; color: #cbd5e1; font-size: 13px; }}
    #sc-progress {{ position: fixed; top: 0; left: 0; height: 4px; background: var(--accent2); transition: width 0.2s ease; }}
    #sc-notes-drawer {{ display: none; position: fixed; bottom: 44px; left: 24px; right: 24px; max-height: 28vh; overflow-y: auto; background: rgba(15,23,42,0.96); color: #f8fafc; border: 1px solid #334155; border-radius: 10px; padding: 14px 18px; font-size: 14px; line-height: 1.5; }}
    #sc-notes-drawer.open {{ display: block; }}
    body.sc-overview #sc-deck {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(300px, 1fr)); gap: 16px; overflow-y: auto; align-items: start; }}
    body.sc-overview .sc-slide {{ display: flex; width: 100%; height: 220px; padding: 16px; cursor: pointer; font-size: 0.65rem; }}
  </style>
</head>
<body>
  <div id="sc-progress" style="width: 0%"></div>
  <main id="sc-deck">
{slides_html}  </main>
  <aside id="sc-notes-drawer" aria-live="polite">
    <div style="display:flex;justify-content:space-between;margin-bottom:6px;color:#94a3b8;font-size:12px;">
      <strong>Speaker Notes (Press S to toggle)</strong>
      <span id="sc-notes-pacing"></span>
    </div>
    <div id="sc-notes-text"></div>
  </aside>
  <footer id="sc-hud">
    <span id="sc-counter">1 / 1</span>
    <span id="sc-pacing-hud"></span>
    <span>Keys: &larr;/&rarr;/Space navigate &middot; S notes &middot; O overview &middot; F fullscreen</span>
  </footer>
  <script>
    (function() {{
      const slides = Array.from(document.querySelectorAll('.sc-slide'));
      const progress = document.getElementById('sc-progress');
      const counter = document.getElementById('sc-counter');
      const pacingHud = document.getElementById('sc-pacing-hud');
      const drawer = document.getElementById('sc-notes-drawer');
      const notesText = document.getElementById('sc-notes-text');
      const notesPacing = document.getElementById('sc-notes-pacing');
      let idx = 0;
      function show(n) {{
        idx = Math.max(0, Math.min(slides.length - 1, n));
        slides.forEach((s, i) => s.classList.toggle('active', i === idx));
        counter.textContent = (idx + 1) + ' / ' + slides.length;
        progress.style.width = (((idx + 1) / Math.max(1, slides.length)) * 100).toFixed(1) + '%';
        const cur = slides[idx];
        const p = cur.getAttribute('data-pacing') || '';
        const notes = cur.getAttribute('data-notes') || '(No speaker notes on this slide)';
        pacingHud.textContent = p;
        notesPacing.textContent = p;
        notesText.textContent = notes;
      }}
      slides.forEach((s, i) => s.addEventListener('click', () => {{
        if (document.body.classList.contains('sc-overview')) {{
          document.body.classList.remove('sc-overview');
          show(i);
        }}
      }}));
      document.addEventListener('keydown', (e) => {{
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown' || e.key === ' ' || e.key === 'PageDown') {{
          e.preventDefault(); show(idx + 1);
        }} else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp' || e.key === 'PageUp') {{
          e.preventDefault(); show(idx - 1);
        }} else if (e.key === 'Home') {{
          show(0);
        }} else if (e.key === 'End') {{
          show(slides.length - 1);
        }} else if (e.key === 's' || e.key === 'S') {{
          drawer.classList.toggle('open');
        }} else if (e.key === 'o' || e.key === 'O') {{
          document.body.classList.toggle('sc-overview');
        }} else if (e.key === 'f' || e.key === 'F') {{
          if (!document.fullscreenElement && document.documentElement.requestFullscreen) {{
            document.documentElement.requestFullscreen();
          }} else if (document.exitFullscreen) {{
            document.exitFullscreen();
          }}
        }}
      }});
      show(0);
    }})();
  </script>
</body>
</html>
"#,
        title = xml_escape(&deck.title),
        slides_html = slides_html
    )
}

fn pretty_offline_math(expr: &str) -> String {
    let mut s = expr.to_string();
    for (k, v) in [
        ("\\le", "≤"),
        ("\\leq", "≤"),
        ("\\ge", "≥"),
        ("\\geq", "≥"),
        ("\\pm", "±"),
        ("\\times", "×"),
        ("\\cdot", "·"),
        ("\\approx", "≈"),
        ("\\neq", "≠"),
        ("\\infty", "∞"),
        ("\\sum", "∑"),
        ("\\prod", "∏"),
        ("\\int", "∫"),
        ("\\sqrt", "√"),
        ("\\alpha", "α"),
        ("\\beta", "β"),
        ("\\gamma", "γ"),
        ("\\delta", "δ"),
        ("\\lambda", "λ"),
        ("\\mu", "μ"),
        ("\\pi", "π"),
        ("\\sigma", "σ"),
        ("\\Sigma", "Σ"),
        ("\\Delta", "Δ"),
        ("\\rightarrow", "→"),
        ("\\to", "→"),
    ] {
        s = s.replace(k, v);
    }
    s
}

/// Exports a [`SlideDeck`] into native PresentationML `.pptx` bytes (`SlideCraft`) featuring
/// explicit **10 pt** (`sz="1000"`) monospace code blocks, embedded `<asvg:svgBlip>` vector SVG
/// figures, native DrawingML `<a:tbl>` Booktabs tables, math expressions, and speaker notes
/// (`notesSlide*.xml`) annotated with 125–135 wpm per-slide pacing.
pub fn export_slides_pptx(deck: &SlideDeck) -> Result<Vec<u8>> {
    let pacing = deck.estimate_pacing();
    let fallback = [CraftSlide {
        title: deck.title.clone(),
        ..CraftSlide::default()
    }];
    let slides = if deck.slides.is_empty() {
        &fallback[..]
    } else {
        &deck.slides[..]
    };
    let count = slides.len();

    let mut zip = ZipWriter::new();
    let mut has_svg_media = false;
    let mut svg_counter = 0usize;

    // Pre-build per-slide XML + media assets
    let mut slide_entries: Vec<(usize, String, String, String, String)> = Vec::with_capacity(count);
    let mut media_blobs: Vec<(String, Vec<u8>)> = Vec::new();

    for (idx, slide) in slides.iter().enumerate() {
        let n = idx + 1;
        let mut slide_media_rels = String::new();
        let mut shapes_xml = String::new();
        let mut next_shape_id = 3usize;
        let mut cur_y: i64 = 1_550_000;

        // Title shape
        let title_text = if slide.title.is_empty() {
            format!("Slide {n}")
        } else {
            slide.title.clone()
        };
        shapes_xml.push_str(&format!(
            concat!(
                r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>"#,
                r#"<p:spPr><a:xfrm><a:off x="457200" y="274320"/><a:ext cx="11277600" cy="1000000"/></a:xfrm></p:spPr>"#,
                r#"<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-GB" sz="2800" b="1"/><a:t>{}</a:t></a:r></a:p></p:txBody></p:sp>"#
            ),
            xml_escape(&title_text)
        ));

        // Body text paragraphs (non-table, non-SVG blocks grouped cleanly; code at explicit 10 pt = sz="1000")
        let mut text_paras = String::new();
        for blk in &slide.blocks {
            match blk {
                SlideBlock::Paragraph(inl) | SlideBlock::BlockQuote(inl) => {
                    let t: String = inl.iter().map(Inline::plain_text).collect();
                    text_paras.push_str(&format!(
                        r#"<a:p><a:r><a:rPr lang="en-GB" sz="1800"/><a:t>{}</a:t></a:r></a:p>"#,
                        xml_escape(&t)
                    ));
                }
                SlideBlock::Bullets { items, .. } => {
                    for it in items {
                        let t: String = it.iter().map(Inline::plain_text).collect();
                        text_paras.push_str(&format!(
                            r#"<a:p><a:r><a:rPr lang="en-GB" sz="1800"/><a:t>• {}</a:t></a:r></a:p>"#,
                            xml_escape(&t)
                        ));
                    }
                }
                SlideBlock::CodeBlock { code, .. } => {
                    // Emit explicit 10 pt (`sz="1000"` hundredths of a point) monospace code lines.
                    for line in code.lines() {
                        text_paras.push_str(&format!(
                            r#"<a:p><a:r><a:rPr lang="en-GB" sz="1000"><a:latin typeface="Courier New"/></a:rPr><a:t>{}</a:t></a:r></a:p>"#,
                            xml_escape(line)
                        ));
                    }
                }
                SlideBlock::MathBlock(expr) => {
                    text_paras.push_str(&format!(
                        r#"<a:p><a:pPr algn="ctr"/><a:r><a:rPr lang="en-GB" sz="1800" i="1"/><a:t>{}</a:t></a:r></a:p>"#,
                        xml_escape(&pretty_offline_math(expr))
                    ));
                }
                SlideBlock::Callout { title, body, .. } => {
                    text_paras.push_str(&format!(
                        r#"<a:p><a:r><a:rPr lang="en-GB" sz="1600" b="1"/><a:t>{}: </a:t></a:r><a:r><a:rPr lang="en-GB" sz="1600"/><a:t>{}</a:t></a:r></a:p>"#,
                        xml_escape(title),
                        xml_escape(body)
                    ));
                }
                SlideBlock::Image { alt, .. } => {
                    text_paras.push_str(&format!(
                        r#"<a:p><a:r><a:rPr lang="en-GB" sz="1600" i="1"/><a:t>[Figure: {}]</a:t></a:r></a:p>"#,
                        xml_escape(alt)
                    ));
                }
                SlideBlock::Table(_) | SlideBlock::SvgFigure { .. } => {}
            }
        }

        if !text_paras.is_empty() {
            let sid = next_shape_id;
            next_shape_id += 1;
            shapes_xml.push_str(&format!(
                concat!(
                    r#"<p:sp><p:nvSpPr><p:cNvPr id="{sid}" name="Content"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr>"#,
                    r#"<p:spPr><a:xfrm><a:off x="457200" y="{y}"/><a:ext cx="11277600" cy="2400000"/></a:xfrm></p:spPr>"#,
                    r#"<p:txBody><a:bodyPr/><a:lstStyle/>{paras}</p:txBody></p:sp>"#
                ),
                sid = sid,
                y = cur_y,
                paras = text_paras
            ));
            cur_y += 2_500_000;
        }

        // Native DrawingML tables & vector SVG figures
        for blk in &slide.blocks {
            match blk {
                SlideBlock::Table(tbl) => {
                    let sid = next_shape_id;
                    next_shape_id += 1;
                    shapes_xml.push_str(&build_slidecraft_table_xml(tbl, sid, cur_y));
                    cur_y += 1_800_000;
                }
                SlideBlock::SvgFigure { alt, svg } => {
                    has_svg_media = true;
                    svg_counter += 1;
                    let png_name = format!("media/slide_fig_{svg_counter}.png");
                    let svg_name = format!("media/slide_fig_{svg_counter}.svg");
                    let rid_png = format!("rIdPng{svg_counter}");
                    let rid_svg = format!("rIdSvg{svg_counter}");
                    media_blobs.push((format!("ppt/{png_name}"), PPTX_FALLBACK_PNG_1X1.to_vec()));
                    media_blobs.push((format!("ppt/{svg_name}"), svg.as_bytes().to_vec()));
                    slide_media_rels.push_str(&format!(
                        r#"  <Relationship Id="{rid_png}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../{png_name}"/>"#
                    ));
                    slide_media_rels.push('\n');
                    slide_media_rels.push_str(&format!(
                        r#"  <Relationship Id="{rid_svg}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="../{svg_name}"/>"#
                    ));
                    slide_media_rels.push('\n');

                    let sid = next_shape_id;
                    next_shape_id += 1;
                    shapes_xml.push_str(&format!(
                        concat!(
                            r#"<p:pic><p:nvPicPr><p:cNvPr id="{sid}" name="Vector Figure {fig}" descr="{alt}"/><p:cNvPicPr/><p:nvPr/></p:nvPicPr>"#,
                            r#"<p:blipFill><a:blip r:embed="{rid_png}"><a:extLst>"#,
                            r#"<a:ext uri="{{96DAC541-7B7A-43D3-8B79-37D633B846F1}}">"#,
                            r#"<asvg:svgBlip xmlns:asvg="http://schemas.microsoft.com/office/drawing/2016/SVG/main" r:embed="{rid_svg}"/>"#,
                            r#"</a:ext></a:extLst></a:blip><a:stretch><a:fillRect/></a:stretch></p:blipFill>"#,
                            r#"<p:spPr><a:xfrm><a:off x="1371600" y="{y}"/><a:ext cx="9448800" cy="2286000"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></p:spPr></p:pic>"#
                        ),
                        sid = sid,
                        fig = svg_counter,
                        alt = xml_escape(alt),
                        rid_png = rid_png,
                        rid_svg = rid_svg,
                        y = cur_y.min(4_200_000)
                    ));
                    cur_y += 2_300_000;
                }
                _ => {}
            }
        }

        let slide_xml = format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
                "\n",
                r#"<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">"#,
                r#"<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#,
                "{shapes}",
                r#"</p:spTree></p:cSld></p:sld>"#,
                "\n"
            ),
            shapes = shapes_xml
        );

        let slide_rels = format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
                "\n",
                r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
                "\n",
                r#"  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>"#,
                "\n",
                r#"  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{n}.xml"/>"#,
                "\n",
                "{media_rels}</Relationships>\n"
            ),
            n = n,
            media_rels = slide_media_rels
        );

        let pacing_note = pacing
            .per_slide
            .get(idx)
            .map(|p| {
                format!(
                    "[SlideCraft Pacing: {} words, {:.0}s-{:.0}s @ 125-135 wpm]",
                    p.spoken_words, p.min_seconds, p.max_seconds
                )
            })
            .unwrap_or_default();
        let combined_notes = if slide.notes.trim().is_empty() {
            pacing_note
        } else {
            format!("{}\n{pacing_note}", slide.notes.trim())
        };
        let notes_xml = build_slidecraft_notes_xml(&combined_notes);
        let notes_rels = format!(
            concat!(
                r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
                "\n",
                r#"<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">"#,
                "\n",
                r#"  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="../notesMasters/notesMaster1.xml"/>"#,
                "\n",
                r#"  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide{n}.xml"/>"#,
                "\n</Relationships>\n"
            ),
            n = n
        );

        slide_entries.push((n, slide_xml, slide_rels, notes_xml, notes_rels));
    }

    zip.add_deflated(
        "[Content_Types].xml",
        build_slidecraft_content_types(count, has_svg_media).as_bytes(),
    )?;
    zip.add_deflated("_rels/.rels", SC_ROOT_RELS.as_bytes())?;
    zip.add_deflated(
        "ppt/presentation.xml",
        build_slidecraft_presentation_xml(count).as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/_rels/presentation.xml.rels",
        build_slidecraft_presentation_rels(count).as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideMasters/slideMaster1.xml",
        SC_SLIDE_MASTER_XML.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        SC_SLIDE_MASTER_RELS.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideLayouts/slideLayout1.xml",
        SC_SLIDE_LAYOUT_XML.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        SC_SLIDE_LAYOUT_RELS.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/notesMasters/notesMaster1.xml",
        SC_NOTES_MASTER_XML.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/notesMasters/_rels/notesMaster1.xml.rels",
        SC_NOTES_MASTER_RELS.as_bytes(),
    )?;
    zip.add_deflated("ppt/theme/theme1.xml", SC_THEME_XML.as_bytes())?;

    for (n, s_xml, s_rels, n_xml, n_rels) in slide_entries {
        zip.add_deflated(&format!("ppt/slides/slide{n}.xml"), s_xml.as_bytes())?;
        zip.add_deflated(
            &format!("ppt/slides/_rels/slide{n}.xml.rels"),
            s_rels.as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/notesSlides/notesSlide{n}.xml"),
            n_xml.as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/notesSlides/_rels/notesSlide{n}.xml.rels"),
            n_rels.as_bytes(),
        )?;
    }

    for (path, data) in media_blobs {
        if path.ends_with(".png") {
            zip.add_stored(&path, &data)?;
        } else {
            zip.add_deflated(&path, &data)?;
        }
    }

    zip.finish()
}

fn build_slidecraft_table_xml(tbl: &Table, shape_id: usize, y_pos: i64) -> String {
    let cols = tbl.headers.len().max(1);
    let col_w = 11_277_600 / cols;
    let mut xml = format!(
        concat!(
            r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="{sid}" name="Table {sid}"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>"#,
            r#"<p:xfrm><a:off x="457200" y="{y}"/><a:ext cx="11277600" cy="1800000"/></p:xfrm>"#,
            r#"<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr firstRow="1" bandRow="1"/><a:tblGrid>"#
        ),
        sid = shape_id,
        y = y_pos.min(4_500_000)
    );
    for _ in 0..cols {
        xml.push_str(&format!(r#"<a:gridCol w="{col_w}"/>"#));
    }
    xml.push_str("</a:tblGrid>");
    xml.push_str(r#"<a:tr h="370840">"#);
    for c in 0..cols {
        let h = tbl.headers.get(c).map(String::as_str).unwrap_or("");
        xml.push_str(&format!(
            r#"<a:tc><a:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-GB" sz="1400" b="1"/><a:t>{}</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>"#,
            xml_escape(h)
        ));
    }
    xml.push_str("</a:tr>");
    for row in &tbl.rows {
        xml.push_str(r#"<a:tr h="340000">"#);
        for c in 0..cols {
            let val = row.get(c).map(String::as_str).unwrap_or("");
            xml.push_str(&format!(
                r#"<a:tc><a:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-GB" sz="1300"/><a:t>{}</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>"#,
                xml_escape(val)
            ));
        }
        xml.push_str("</a:tr>");
    }
    xml.push_str("</a:tbl></a:graphicData></a:graphic></p:graphicFrame>");
    xml
}

fn build_slidecraft_notes_xml(notes: &str) -> String {
    let mut paras = String::new();
    for line in notes.lines() {
        paras.push_str(&format!(
            r#"<a:p><a:r><a:rPr lang="en-GB" sz="1200"/><a:t>{}</a:t></a:r></a:p>"#,
            xml_escape(line)
        ));
    }
    if paras.is_empty() {
        paras.push_str("<a:p/>");
    }
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            "\n",
            r#"<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">"#,
            r#"<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#,
            r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr><p:spPr/>"#,
            r#"<p:txBody><a:bodyPr/><a:lstStyle/>{paras}</p:txBody></p:sp>"#,
            r#"</p:spTree></p:cSld></p:notes>"#,
            "\n"
        ),
        paras = paras
    )
}

fn build_slidecraft_content_types(count: usize, has_svg: bool) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
"#,
    );
    if has_svg {
        xml.push_str(
            r#"  <Default Extension="png" ContentType="image/png"/>
  <Default Extension="svg" ContentType="image/svg+xml"/>
"#,
        );
    }
    xml.push_str(
        r#"  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>
  <Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>
  <Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/>
  <Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>
"#,
    );
    for n in 1..=count {
        xml.push_str(&format!(
            r#"  <Override PartName="/ppt/slides/slide{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>"#
        ));
        xml.push('\n');
        xml.push_str(&format!(
            r#"  <Override PartName="/ppt/notesSlides/notesSlide{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>"#
        ));
        xml.push('\n');
    }
    xml.push_str("</Types>\n");
    xml
}

fn build_slidecraft_presentation_xml(count: usize) -> String {
    let mut ids = String::new();
    for n in 1..=count {
        let rid = n + 3;
        let sid = 255 + n;
        ids.push_str(&format!(r#"    <p:sldId id="{sid}" r:id="rId{rid}"/>"#));
        ids.push('\n');
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rId1"/></p:sldMasterIdLst>
  <p:notesMasterIdLst><p:notesMasterId r:id="rId2"/></p:notesMasterIdLst>
  <p:sldIdLst>
{ids}  </p:sldIdLst>
  <p:sldSz cx="12192000" cy="6858000" type="screen16x9"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>
"#
    )
}

fn build_slidecraft_presentation_rels(count: usize) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="notesMasters/notesMaster1.xml"/>
  <Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>
"#,
    );
    for n in 1..=count {
        let rid = n + 3;
        xml.push_str(&format!(
            r#"  <Relationship Id="rId{rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{n}.xml"/>"#
        ));
        xml.push('\n');
    }
    xml.push_str("</Relationships>\n");
    xml
}

const SC_ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>
"#;

const SC_SLIDE_MASTER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
  <p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>
  <p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rId1"/></p:sldLayoutIdLst>
</p:sldMaster>
"#;

const SC_SLIDE_MASTER_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>
"#;

const SC_SLIDE_LAYOUT_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="obj">
  <p:cSld name="SlideCraft Layout"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
</p:sldLayout>
"#;

const SC_SLIDE_LAYOUT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>
</Relationships>
"#;

const SC_NOTES_MASTER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notesMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
</p:notesMaster>
"#;

const SC_NOTES_MASTER_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>
"#;

const SC_THEME_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="SlideCraft Okabe-Ito">
  <a:themeElements>
    <a:clrScheme name="SlideCraft">
      <a:dk1><a:srgbClr val="0F172A"/></a:dk1><a:lt1><a:srgbClr val="FFFFFF"/></a:lt1>
      <a:dk2><a:srgbClr val="1E293B"/></a:dk2><a:lt2><a:srgbClr val="F8FAFC"/></a:lt2>
      <a:accent1><a:srgbClr val="0072B2"/></a:accent1><a:accent2><a:srgbClr val="009E73"/></a:accent2>
      <a:accent3><a:srgbClr val="E69F00"/></a:accent3><a:accent4><a:srgbClr val="D55E00"/></a:accent4>
      <a:accent5><a:srgbClr val="CC79A7"/></a:accent5><a:accent6><a:srgbClr val="56B4E9"/></a:accent6>
      <a:hlink><a:srgbClr val="0072B2"/></a:hlink><a:folHlink><a:srgbClr val="475569"/></a:folHlink>
    </a:clrScheme>
    <a:fontScheme name="SlideCraft">
      <a:majorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:majorFont>
      <a:minorFont><a:latin typeface="Calibri"/><a:ea typeface=""/><a:cs typeface=""/></a:minorFont>
    </a:fontScheme>
    <a:fmtScheme name="SlideCraft">
      <a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst>
      <a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst>
      <a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst>
      <a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst>
    </a:fmtScheme>
  </a:themeElements>
</a:theme>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::zip::ZipReader;

    #[test]
    fn scenescript_parses_full_fountain_spec_and_exports_all_formats() {
        let fountain = r#"Title:
    THE LAST SIGNAL
Credit: Written by
Author: Ada Lovelace
Draft date: 2026-06-01

# Act I
= Opening transmission in the observatory.

/* Boneyard draft note that must never leak into output */

INT. OBSERVATORY DOME - NIGHT #1A#

Rain hammers the glass. [[Verify rain sound cue with Foley]]

MAYA (V.O.)
(whispering)
We finally locked the frequency.

KAI ^
Did you check the checksum?

>FADE OUT.

EXT. ROOFTOP - DAWN

>THE END<
"#;
        let script = parse_fountain(fountain);
        assert_eq!(script.title(), "THE LAST SIGNAL");
        assert_eq!(script.author(), "Ada Lovelace");
        assert_eq!(script.scene_count(), 2);
        assert_eq!(script.boneyard_count, 1);
        assert_eq!(script.notes, vec!["Verify rain sound cue with Foley"]);
        assert!(script
            .elements
            .iter()
            .any(|e| matches!(e, FountainElement::SceneHeading { scene_number: Some(n), .. } if n == "1A")));
        assert!(script
            .elements
            .iter()
            .any(|e| matches!(e, FountainElement::DualDialogue { left, right } if left.character == "MAYA (V.O.)" && right.character == "KAI")));
        assert!(script
            .elements
            .iter()
            .any(|e| matches!(e, FountainElement::Transition(t) if t == "FADE OUT.")));
        assert!(script
            .elements
            .iter()
            .any(|e| matches!(e, FountainElement::Centered(c) if c == "THE END")));

        let html = export_fountain_html(&script, true);
        assert!(html.contains("sp-dual"));
        assert!(html.contains("INT. OBSERVATORY DOME - NIGHT"));
        assert!(!html.contains("Boneyard draft note"));
        assert!(!html.contains("https://cdn"));

        let md = export_fountain_markdown(&script);
        assert!(md.contains("### [1A] INT. OBSERVATORY DOME - NIGHT"));
        assert!(md.contains("| MAYA (V.O.) | KAI |"));

        let tex = export_fountain_latex(&script, true);
        assert!(tex.contains("\\begin{minipage}[t]{0.47\\linewidth}"));
        assert!(tex.contains("\\hfill\\textbf{FADE OUT.}"));

        let docx_bytes = export_fountain_docx_bytes(&script, &DocxOptions::default()).unwrap();
        crate::validate_xml_archive_bytes(&docx_bytes).unwrap();
    }

    #[test]
    fn slidecraft_parses_qmd_estimates_125_135_wpm_and_exports_beamer_html_pptx() {
        let qmd = r##"---
title: "Pure-Rust Scientific Publishing"
subtitle: "Zero-CDN Offline SlideCraft Demo"
author: "Dr. Jane Researcher"
institute: "Division of Computational Biology"
date: "2026-07-01"
aspectratio: "16:9"
---

## Architecture Overview

- Deterministic pure-Rust pipelines
- Native OOXML and LaTeX parity

```rust
fn verify(x: f64) -> bool {
    x >= 0.95
}
```

::: {.notes}
Welcome everyone. Today we examine how deterministic pure-Rust document compilers eliminate external toolchain fragility while guaranteeing bit-exact visual and structural parity across academic outputs.
:::

---

## Quantitative Results

$$
F_1 = \frac{2 \cdot TP}{2 \cdot TP + FP + FN}
$$

| Pipeline | Recall | Precision |
| --- | --- | --- |
| Baseline | 0.89 | 0.85 |
| Ensemble | 0.96 | 0.94 |

<svg xmlns="http://www.w3.org/2000/svg" width="240" height="80" viewBox="0 0 240 80"><rect width="240" height="80" fill="#f8fafc" stroke="#0072b2"/><text x="120" y="45" text-anchor="middle" font-size="14">Vector Plot</text></svg>

Note: Highlight the seven-point recall improvement and nine-point precision gain achieved by our ensemble model across all stratified evaluation benchmarks.
"##;

        let deck = parse_slide_deck(qmd);
        assert_eq!(deck.title, "Pure-Rust Scientific Publishing");
        assert_eq!(deck.slides.len(), 2);
        assert!(!deck.slides[0].notes.is_empty());
        assert!(!deck.slides[1].notes.is_empty());

        // Verify 125-135 wpm presenter pacing math
        let pacing = deck.estimate_pacing();
        assert_eq!(pacing.wpm_min, 125);
        assert_eq!(pacing.wpm_max, 135);
        assert_eq!(pacing.total_slides, 2);
        assert!(pacing.total_spoken_words >= 35);
        assert!(pacing.total_min_minutes <= pacing.total_target_minutes);
        assert!(pacing.total_target_minutes <= pacing.total_max_minutes);
        assert!(pacing.per_slide[0].min_seconds < pacing.per_slide[0].max_seconds);

        // Verify Beamer TeX export (10 pt listings, fragile frame, math, Booktabs, \note)
        let beamer = export_beamer_tex(&deck);
        assert!(beamer.contains("\\documentclass[aspectratio=169,11pt]{beamer}"));
        assert!(beamer.contains("\\fontsize{10}{12}\\selectfont"));
        assert!(beamer.contains("\\begin{frame}[fragile]{Architecture Overview}"));
        assert!(beamer.contains("\\toprule"));
        assert!(beamer.contains("\\note{"));

        // Verify 100% offline zero-CDN HTML presentation export (only W3C SVG xmlns URI allowed)
        let html = export_reveal_html(&deck);
        let html_no_svg_ns = html.replace("http://www.w3.org/2000/svg", "");
        assert!(!html_no_svg_ns.contains("http://"));
        assert!(!html_no_svg_ns.contains("https://"));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("<link "));
        assert!(html.contains("font-size: 10pt"));
        assert!(html.contains("ArrowRight"));
        assert!(html.contains("e.key === 's'"));
        assert!(html.contains("Vector Plot"));
        assert!(html.contains("125–135 wpm"));

        // Verify valid OOXML PPTX export with 10 pt code (sz="1000"), SVG blip, table, and notes
        let pptx_bytes = export_slides_pptx(&deck).unwrap();
        let checked = crate::validate_xml_archive_bytes(&pptx_bytes).unwrap();
        assert!(checked >= 10);
        let zr = ZipReader::from_bytes(&pptx_bytes).unwrap();
        let s1 = zr.read_text("ppt/slides/slide1.xml").unwrap();
        let s2 = zr.read_text("ppt/slides/slide2.xml").unwrap();
        let n1 = zr.read_text("ppt/notesSlides/notesSlide1.xml").unwrap();
        assert!(s1.contains(r#"sz="1000""#));
        assert!(s1.contains(r#"lang="en-GB""#));
        assert!(!s1.contains(r#"lang="en-US""#));
        assert!(s2.contains("asvg:svgBlip"));
        assert!(s2.contains("<a:tbl>"));
        assert!(s2.contains(r#"lang="en-GB""#));
        assert!(!s2.contains(r#"lang="en-US""#));
        assert!(n1.contains("125-135 wpm"));
        assert!(n1.contains(r#"lang="en-GB""#));
        assert!(!n1.contains(r#"lang="en-US""#));
        assert!(zr.get("ppt/media/slide_fig_1.svg").is_some());
    }

    #[test]
    fn rt2_fountain_unclosed_note_terminates_without_infinite_loop() {
        let t0 = std::time::Instant::now();
        let script = parse_fountain("[[");
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_millis() < 500,
            "2-byte `[[` took {:?} (expected < 500 ms)",
            elapsed
        );
        assert_eq!(script.elements, vec![FountainElement::Action("[[".into())]);

        // Also verify multi-line unclosed `[[` and bare `#` terminate immediately
        let t1 = std::time::Instant::now();
        let ml = parse_fountain("[[unclosed note\nsecond line");
        let hash = parse_fountain("#\n###");
        assert!(t1.elapsed().as_millis() < 500);
        assert_eq!(
            ml.elements,
            vec![FountainElement::Action(
                "[[unclosed note\nsecond line".into()
            )]
        );
        assert_eq!(hash.elements.len(), 2);
    }
}
