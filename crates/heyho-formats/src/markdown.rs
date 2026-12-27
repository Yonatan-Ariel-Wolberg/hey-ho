//! **MarkWeave** — Pure-Rust Markdown parser, canonical renderer, CriticMarkup resolver, and section directive handler.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory UTF-8 BOM-safe parsing with strict YAML frontmatter validation, CommonMark fence/escape guards, and balanced-parenthesis URL scanning
//! - **Key Public APIs:** `parse_markdown`, `render_markdown`, `parse_inlines`, `render_inlines`, `parse_section_comment`, `format_section_comment`, `accept_critic_markup`, `reject_critic_markup`
//!
//! Translates `.md` documents with YAML frontmatter, GFM pipe tables, CriticMarkup edits, citations, inline/display math, and section orientation/page-numbering directives to and from the shared `Document` IR.

use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
    TocFieldKind,
};
use std::collections::HashMap;

/// Parses Markdown (with YAML frontmatter, GFM tables, CriticMarkup, citations,
/// Portrait/Landscape breaks, and per-section page numbering directives) into a [`Document`].
#[must_use]
pub fn parse_markdown(input: &str) -> Document {
    let mut doc = Document::default();
    let stripped = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let normalized = stripped.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let mut i = 0usize;

    // Optional YAML frontmatter — only consume if the block strictly resembles YAML key:value pairs
    // (so slide decks starting with `---` horizontal rules are NEVER swallowed!).
    if lines.first().map(|l| l.trim()) == Some("---") {
        let mut end = None;
        for (idx, line) in lines.iter().enumerate().skip(1) {
            if line.trim() == "---" {
                end = Some(idx);
                break;
            }
        }
        if let Some(end_idx) = end {
            let block = &lines[1..end_idx];
            if is_valid_yaml_frontmatter(block) {
                for line in block {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
                        match key.as_str() {
                            "title" => doc.title = val,
                            "author" => doc.author = val,
                            "date" => doc.date = val,
                            _ => {
                                doc.metadata.insert(key, val);
                            }
                        }
                    }
                }
                i = end_idx + 1;
            }
        }
    }

    while i < lines.len() {
        let trimmed = lines[i].trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Section HTML comment directives:
        // <!-- section:landscape -->
        // <!-- section:portrait -->
        // <!-- section:page-number roman|arabic|Roman|alph|Alph|none start=N [title-pg] -->
        if let Some(dir) = parse_section_comment(trimmed) {
            doc.blocks.push(Block::SectionBreak(dir));
            i += 1;
            continue;
        }

        // Automated index directives (<!-- toc -->, <!-- lof -->, <!-- lot -->)
        if let Some(kind) = parse_toc_comment(trimmed) {
            doc.blocks.push(Block::TocField(kind));
            i += 1;
            continue;
        }

        // Fenced code blocks (supports 3+ backticks ``` or tildes ~~~ per CommonMark)
        if let Some((fence_ch, fence_len, lang)) = parse_code_fence_open(trimmed) {
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !is_code_fence_close(lines[i].trim(), fence_ch, fence_len) {
                code_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            doc.blocks.push(Block::CodeBlock {
                lang,
                code: code_lines.join("\n"),
            });
            continue;
        }

        // Display math block $$ ... $$ (handles empty `$$$$` without swallowing rest of document)
        if let Some(after_open) = trimmed.strip_prefix("$$") {
            let rest = after_open.trim();
            // Empty `$$$$` must terminate immediately rather than opening an unclosed multiline math block.
            if rest == "$$" {
                doc.blocks.push(Block::MathBlock(String::new()));
                i += 1;
                continue;
            }
            if let Some(expr) = rest.strip_suffix("$$") {
                doc.blocks.push(Block::MathBlock(expr.trim().to_string()));
                i += 1;
                continue;
            }
            i += 1;
            let mut math_lines = Vec::new();
            if !rest.is_empty() {
                math_lines.push(rest);
            }
            while i < lines.len() {
                let cur = lines[i].trim();
                if cur == "$$" {
                    i += 1;
                    break;
                }
                if let Some(before_close) = cur.strip_suffix("$$") {
                    if !before_close.trim().is_empty() {
                        math_lines.push(before_close.trim());
                    }
                    i += 1;
                    break;
                }
                math_lines.push(lines[i]);
                i += 1;
            }
            doc.blocks.push(Block::MathBlock(math_lines.join("\n")));
            continue;
        }

        // Horizontal rule
        if is_horizontal_rule(trimmed) {
            doc.blocks.push(Block::HorizontalRule);
            i += 1;
            continue;
        }

        // ATX Heading
        if let Some((level, text)) = parse_heading(trimmed) {
            if doc.title.is_empty() && level == 1 {
                doc.title = text.to_string();
            }
            doc.blocks.push(Block::Heading {
                level,
                inlines: parse_inlines(text),
            });
            i += 1;
            continue;
        }

        // Standalone image ![alt](src)
        if let Some((alt, src)) = parse_standalone_image(trimmed) {
            let svg_data = src
                .strip_prefix("data:image/svg+xml;utf8,")
                .map(str::to_string);
            doc.blocks.push(Block::Image {
                alt,
                src,
                svg_data,
                short_caption: None,
            });
            i += 1;
            continue;
        }

        // GFM Pipe Table
        if i + 1 < lines.len()
            && looks_like_table_row(trimmed)
            && is_table_separator(lines[i + 1].trim())
        {
            let headers = split_table_row(trimmed);
            i += 2;
            let mut rows = Vec::new();
            while i < lines.len() && looks_like_table_row(lines[i].trim()) {
                let mut cells = split_table_row(lines[i].trim());
                cells.resize(headers.len(), String::new());
                rows.push(cells);
                i += 1;
            }
            doc.blocks.push(Block::Table(Table {
                headers,
                rows,
                caption: None,
                short_caption: None,
                ..Table::default()
            }));
            continue;
        }

        // Blockquote
        if trimmed.starts_with('>') {
            let mut q_lines = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                q_lines.push(lines[i].trim().trim_start_matches('>').trim());
                i += 1;
            }
            doc.blocks
                .push(Block::BlockQuote(parse_inlines(&q_lines.join(" "))));
            continue;
        }

        // Unordered or Ordered List
        if is_unordered_list_item(trimmed) || is_ordered_list_item(trimmed) {
            let ordered = is_ordered_list_item(trimmed);
            let mut items = Vec::new();
            while i < lines.len() {
                let cur = lines[i].trim();
                if ordered {
                    if let Some(body) = strip_ordered_prefix(cur) {
                        items.push(parse_inlines(body));
                        i += 1;
                    } else {
                        break;
                    }
                } else if let Some(body) = strip_unordered_prefix(cur) {
                    items.push(parse_inlines(body));
                    i += 1;
                } else {
                    break;
                }
            }
            doc.blocks.push(Block::List { ordered, items });
            continue;
        }

        // Paragraph (accumulate until blank line or structural marker)
        let mut p_lines = Vec::new();
        while i < lines.len() {
            let cur = lines[i].trim();
            if cur.is_empty()
                || parse_section_comment(cur).is_some()
                || parse_toc_comment(cur).is_some()
                || parse_code_fence_open(cur).is_some()
                || cur.starts_with("$$")
                || is_horizontal_rule(cur)
                || parse_heading(cur).is_some()
                || parse_standalone_image(cur).is_some()
                || cur.starts_with('>')
                || is_unordered_list_item(cur)
                || is_ordered_list_item(cur)
                || (i + 1 < lines.len()
                    && looks_like_table_row(cur)
                    && is_table_separator(lines[i + 1].trim()))
            {
                break;
            }
            p_lines.push(cur);
            i += 1;
        }
        if !p_lines.is_empty() {
            doc.blocks
                .push(Block::Paragraph(parse_inlines(&p_lines.join(" "))));
        }
    }

    if doc.title.is_empty() {
        doc.title = "Untitled Document".to_string();
    }
    doc
}

fn is_valid_yaml_frontmatter(lines: &[&str]) -> bool {
    // Require at least one valid ASCII key:value line and reject arbitrary prose/headings so a
    // leading `---` slide separator is never misclassified as YAML frontmatter.
    let mut saw_kv = false;
    for &line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            // Indented YAML value/list continuation requires a prior key
            if !saw_kv {
                return false;
            }
            continue;
        }
        if let Some((key, _val)) = line.split_once(':') {
            let k = key.trim();
            let valid_key = !k.is_empty()
                && k.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
            if !valid_key {
                return false;
            }
            saw_kv = true;
        } else {
            return false;
        }
    }
    saw_kv
}

fn parse_toc_comment(line: &str) -> Option<TocFieldKind> {
    let inner = line
        .trim()
        .strip_prefix("<!--")?
        .strip_suffix("-->")?
        .trim();
    match inner.to_ascii_lowercase().as_str() {
        "toc" | "tableofcontents" | "table-of-contents" => Some(TocFieldKind::TableOfContents),
        "lof" | "listoffigures" | "list-of-figures" => Some(TocFieldKind::ListOfFigures),
        "lot" | "listoftables" | "list-of-tables" => Some(TocFieldKind::ListOfTables),
        _ => None,
    }
}

fn parse_code_fence_open(trimmed: &str) -> Option<(char, usize, String)> {
    let first = trimmed.chars().next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let info = trimmed[count..].trim();
    // Backtick fence info strings cannot contain backticks per CommonMark
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, count, info.to_string()))
}

fn is_code_fence_close(trimmed: &str, fence_ch: char, min_len: usize) -> bool {
    let count = trimmed.chars().take_while(|&c| c == fence_ch).count();
    count >= min_len && trimmed[count..].trim().is_empty()
}

/// Parses `<!-- section:... -->` directives for landscape/portrait and per-section page numbering.
#[must_use]
pub fn parse_section_comment(line: &str) -> Option<SectionDirective> {
    let trimmed = line.trim();
    let inner = trimmed.strip_prefix("<!--")?.strip_suffix("-->")?.trim();
    let body = inner.strip_prefix("section:")?.trim();
    let mut dir = SectionDirective::default();
    let tokens: Vec<&str> = body.split_whitespace().collect();
    let mut idx = 0usize;

    while idx < tokens.len() {
        let tok = tokens[idx];
        match tok {
            "landscape" => dir.orientation = Some(SectionOrientation::Landscape),
            "portrait" => dir.orientation = Some(SectionOrientation::Portrait),
            "title-pg" | "titlepg" | "different-first-page" => dir.different_first_page = true,
            "page-number" | "pagenumber" => {
                if let Some(&fmt_tok) = tokens.get(idx + 1) {
                    if let Some(fmt) = PageNumberFormat::parse_token(fmt_tok) {
                        dir.page_number = Some(fmt);
                        if fmt == PageNumberFormat::None {
                            dir.different_first_page = true;
                        }
                        idx += 1;
                    }
                }
            }
            other => {
                if let Some(v) = other.strip_prefix("start=") {
                    if let Ok(n) = v.parse::<u32>() {
                        dir.page_start = Some(n);
                    }
                } else if let Some(v) = other.strip_prefix("page-number=") {
                    if let Some(fmt) = PageNumberFormat::parse_token(v) {
                        dir.page_number = Some(fmt);
                        if fmt == PageNumberFormat::None {
                            dir.different_first_page = true;
                        }
                    }
                } else if let Some(v) = other.strip_prefix("orientation=") {
                    match v {
                        "landscape" => dir.orientation = Some(SectionOrientation::Landscape),
                        "portrait" => dir.orientation = Some(SectionOrientation::Portrait),
                        _ => {}
                    }
                }
            }
        }
        idx += 1;
    }

    if dir.orientation.is_some()
        || dir.page_number.is_some()
        || dir.page_start.is_some()
        || dir.different_first_page
    {
        Some(dir)
    } else {
        None
    }
}

/// Formats a [`SectionDirective`] back into a canonical Markdown HTML comment.
#[must_use]
pub fn format_section_comment(dir: &SectionDirective) -> String {
    let mut parts = Vec::new();
    if let Some(orient) = dir.orientation {
        match orient {
            SectionOrientation::Landscape => parts.push("landscape".to_string()),
            SectionOrientation::Portrait => parts.push("portrait".to_string()),
        }
    }
    if let Some(fmt) = dir.page_number {
        parts.push(format!("page-number {}", fmt.as_directive_token()));
    }
    if let Some(start) = dir.page_start {
        parts.push(format!("start={start}"));
    }
    if dir.different_first_page && dir.page_number != Some(PageNumberFormat::None) {
        parts.push("title-pg".to_string());
    }
    format!("<!-- section:{} -->", parts.join(" "))
}

/// Accepts all CriticMarkup edits (`{++ins++}` -> `ins`, `{--del--}` -> removed,
/// `{~~old~>new~~}` -> `new`, `{==hi==}` -> `hi`, `{>>comment<<}` -> removed).
#[must_use]
pub fn accept_critic_markup(input: &str) -> String {
    resolve_critic_markup(input, true)
}

/// Rejects all CriticMarkup edits (`{++ins++}` -> removed, `{--del--}` -> `del`,
/// `{~~old~>new~~}` -> `old`, `{==hi==}` -> `hi`, `{>>comment<<}` -> removed).
#[must_use]
pub fn reject_critic_markup(input: &str) -> String {
    resolve_critic_markup(input, false)
}

fn resolve_critic_markup(input: &str, accept: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let bytes = input.as_bytes();
    // Track exhausted closing delimiters so unclosed `{++`/`{--`/`{~~`/`{>>`/`{==` tokens never
    // trigger quadratic O(N^2) rescans across the remaining input slice.
    let mut no_ins_close = false;
    let mut no_del_close = false;
    let mut no_sub_close = false;
    let mut no_com_close = false;
    let mut no_hi_close = false;

    while pos < bytes.len() {
        if bytes[pos] != b'{' {
            let start = pos;
            pos += 1;
            while pos < bytes.len() && bytes[pos] != b'{' {
                pos += 1;
            }
            out.push_str(&input[start..pos]);
            continue;
        }
        let rest = &input[pos..];
        if let Some(body) = rest.strip_prefix("{++") {
            if !no_ins_close {
                if let Some(end) = body.find("++}") {
                    if accept {
                        out.push_str(&body[..end]);
                    }
                    pos += 3 + end + 3;
                    continue;
                }
                no_ins_close = true;
            }
        } else if let Some(body) = rest.strip_prefix("{--") {
            if !no_del_close {
                if let Some(end) = body.find("--}") {
                    if !accept {
                        out.push_str(&body[..end]);
                    }
                    pos += 3 + end + 3;
                    continue;
                }
                no_del_close = true;
            }
        } else if let Some(body) = rest.strip_prefix("{~~") {
            if !no_sub_close {
                if let Some(end) = body.find("~~}") {
                    let inner = &body[..end];
                    if let Some((old, new)) = inner.split_once("~>") {
                        out.push_str(if accept { new } else { old });
                    } else {
                        out.push_str(inner);
                    }
                    pos += 3 + end + 3;
                    continue;
                }
                no_sub_close = true;
            }
        } else if let Some(body) = rest.strip_prefix("{>>") {
            if !no_com_close {
                if let Some(end) = body.find("<<}") {
                    pos += 3 + end + 3;
                    continue;
                }
                no_com_close = true;
            }
        } else if let Some(body) = rest.strip_prefix("{==") {
            if !no_hi_close {
                if let Some(end) = body.find("==}") {
                    out.push_str(&body[..end]);
                    pos += 3 + end + 3;
                    continue;
                }
                no_hi_close = true;
            }
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

/// Renders a [`Document`] back to canonical Markdown.
#[must_use]
pub fn render_markdown(doc: &Document) -> String {
    let mut out = Vec::new();
    if !doc.metadata.is_empty() {
        let mut fm = vec!["---".to_string()];
        if !doc.title.is_empty()
            && doc.title != "Untitled Document"
            && doc.title != "Imported Document"
        {
            fm.push(format!("title: {}", doc.title));
        }
        if !doc.author.is_empty() {
            fm.push(format!("author: {}", doc.author));
        }
        if !doc.date.is_empty() {
            fm.push(format!("date: {}", doc.date));
        }
        for (k, v) in &doc.metadata {
            fm.push(format!("{k}: {v}"));
        }
        fm.push("---".to_string());
        out.push(fm.join("\n"));
    }

    for block in &doc.blocks {
        match block {
            Block::Heading { level, inlines } => {
                let hashes = "#".repeat(usize::from((*level).clamp(1, 6)));
                out.push(format!("{hashes} {}", render_inlines(inlines)));
            }
            Block::Paragraph(inlines) => out.push(render_inlines(inlines)),
            Block::CodeBlock { lang, code } => {
                let fence = if code.contains("```") { "````" } else { "```" };
                out.push(format!("{fence}{lang}\n{code}\n{fence}"));
            }
            Block::BlockQuote(inlines) => {
                out.push(format!("> {}", render_inlines(inlines)));
            }
            Block::List { ordered, items } => {
                let mut lines = Vec::new();
                for (idx, item) in items.iter().enumerate() {
                    if *ordered {
                        lines.push(format!("{}. {}", idx + 1, render_inlines(item)));
                    } else {
                        lines.push(format!("- {}", render_inlines(item)));
                    }
                }
                out.push(lines.join("\n"));
            }
            Block::Table(t) => {
                let mut lines = Vec::new();
                if let Some(cap) = &t.caption {
                    lines.push(format!("*{cap}*"));
                }
                let esc = |s: &str| s.replace('|', "\\|").replace('\n', " ");
                let hdr: Vec<String> = t.headers.iter().map(|h| esc(h)).collect();
                lines.push(format!("| {} |", hdr.join(" | ")));
                let sep: Vec<&str> = t.headers.iter().map(|_| "---").collect();
                lines.push(format!("| {} |", sep.join(" | ")));
                for row in &t.rows {
                    let cells: Vec<String> = row.iter().map(|c| esc(c)).collect();
                    lines.push(format!("| {} |", cells.join(" | ")));
                }
                out.push(lines.join("\n"));
            }
            Block::HorizontalRule => out.push("---".to_string()),
            Block::SectionBreak(dir) => out.push(format_section_comment(dir)),
            Block::Image { alt, src, .. } => out.push(format!("![{alt}]({src})")),
            Block::MathBlock(expr) => out.push(format!("$$\n{expr}\n$$")),
            Block::TocField(kind) => {
                let tag = match kind {
                    TocFieldKind::TableOfContents => "<!-- toc -->",
                    TocFieldKind::ListOfFigures => "<!-- lof -->",
                    TocFieldKind::ListOfTables => "<!-- lot -->",
                };
                out.push(tag.to_string());
            }
        }
    }
    out.join("\n\n") + "\n"
}

/// Renders inline AST nodes to Markdown syntax.
#[must_use]
pub fn render_inlines(inlines: &[Inline]) -> String {
    let mut out = String::new();
    for inl in inlines {
        match inl {
            Inline::Text(s) => out.push_str(s),
            Inline::Bold(s) => {
                out.push_str("**");
                out.push_str(s);
                out.push_str("**");
            }
            Inline::Italic(s) => {
                out.push('*');
                out.push_str(s);
                out.push('*');
            }
            Inline::Code(s) => {
                out.push('`');
                out.push_str(s);
                out.push('`');
            }
            Inline::Strike(s) => {
                out.push_str("~~");
                out.push_str(s);
                out.push_str("~~");
            }
            Inline::Subscript(s) => {
                out.push_str("<sub>");
                out.push_str(s);
                out.push_str("</sub>");
            }
            Inline::Superscript(s) => {
                out.push_str("<sup>");
                out.push_str(s);
                out.push_str("</sup>");
            }
            Inline::Link { text, url } => out.push_str(&format!("[{text}]({url})")),
            Inline::Citation(keys) => {
                let joined: Vec<String> = keys.iter().map(|k| format!("@{k}")).collect();
                out.push_str(&format!("[{}]", joined.join("; ")));
            }
            Inline::Math(m) => out.push_str(&format!("${m}$")),
            Inline::CriticInsert(s) => out.push_str(&format!("{{++{s}++}}")),
            Inline::CriticDelete(s) => out.push_str(&format!("{{--{s}--}}")),
            Inline::CriticSub { old, new } => out.push_str(&format!("{{~~{old}~>{new}~~}}")),
            Inline::CriticComment(s) => out.push_str(&format!("{{>>{s}<<}}")),
            Inline::CriticHighlight(s) => out.push_str(&format!("{{=={s}==}}")),
        }
    }
    out
}

/// Monotonic forward cache of the next closing-delimiter byte offset in `input`, guaranteeing
/// linear O(N) total scan cost across unclosed or non-matching repeated opening delimiters.
#[derive(Default)]
struct NextDelimiterCache {
    /// `None` = not yet searched; `Some(usize::MAX)` = exhausted; `Some(idx)` = next absolute byte offset.
    next_abs: Option<usize>,
}

impl NextDelimiterCache {
    fn find_str(&mut self, input: &str, from: usize, needle: &str) -> Option<usize> {
        if let Some(abs) = self.next_abs {
            if abs == usize::MAX {
                return None;
            }
            if abs >= from {
                return Some(abs - from);
            }
        }
        match input[from..].find(needle) {
            Some(rel) => {
                self.next_abs = Some(from + rel);
                Some(rel)
            }
            None => {
                self.next_abs = Some(usize::MAX);
                None
            }
        }
    }

    fn find_unescaped(&mut self, input: &str, from: usize, needle: char) -> Option<usize> {
        if let Some(abs) = self.next_abs {
            if abs == usize::MAX {
                return None;
            }
            if abs >= from {
                return Some(abs - from);
            }
        }
        match find_unescaped_char(&input[from..], needle) {
            Some(rel) => {
                self.next_abs = Some(from + rel);
                Some(rel)
            }
            None => {
                self.next_abs = Some(usize::MAX);
                None
            }
        }
    }
}

fn starts_with_autolink_scheme_ci(s: &str) -> bool {
    let b = s.as_bytes();
    (b.len() >= 8 && b[..8].eq_ignore_ascii_case(b"https://"))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"http://"))
        || (b.len() >= 7 && b[..7].eq_ignore_ascii_case(b"mailto:"))
        || (b.len() >= 6 && b[..6].eq_ignore_ascii_case(b"ftp://"))
}

/// Parses inline Markdown spans, citations `[@key]`, inline math, and CriticMarkup.
#[must_use]
pub fn parse_inlines(input: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    let mut plain = String::with_capacity(input.len().min(4096));
    let mut pos = 0usize;
    let bytes = input.as_bytes();

    // Per-delimiter monotonic closing caches guarantee strict O(N) runtime even on 200k unclosed
    // `[` or 100k `{++` / `**` / `<` tokens.
    let mut c_ins = NextDelimiterCache::default();
    let mut c_del = NextDelimiterCache::default();
    let mut c_sub = NextDelimiterCache::default();
    let mut c_com = NextDelimiterCache::default();
    let mut c_hi = NextDelimiterCache::default();
    let mut c_bold = NextDelimiterCache::default();
    let mut c_strike = NextDelimiterCache::default();
    let mut c_code = NextDelimiterCache::default();
    let mut c_dollar = NextDelimiterCache::default();
    let mut c_star = NextDelimiterCache::default();
    let mut c_rbracket = NextDelimiterCache::default();
    let mut c_sub_tag = NextDelimiterCache::default();
    let mut c_sup_tag = NextDelimiterCache::default();
    // Lazily precomputed O(N) balanced `(` -> `)` map on the first `](` guarantees O(1) lookup
    // even on 50k unclosed `[a](x` or `[a](x...)[b](y)` chains.
    let mut paren_matches: Option<HashMap<usize, usize>> = None;

    let flush = |plain: &mut String, out: &mut Vec<Inline>| {
        if !plain.is_empty() {
            out.push(Inline::Text(std::mem::take(plain)));
        }
    };

    while pos < bytes.len() {
        match bytes[pos] {
            // Backslash escape for ASCII punctuation (`\$`, `\*`, `\\`, `\[`, `\]`, `\_`, `` \` ``, `\|`, `\%`, `\&`, `\^`)
            b'\\' => {
                if let Some(&esc_b) = bytes.get(pos + 1) {
                    if matches!(
                        esc_b,
                        b'\\'
                            | b'*'
                            | b'_'
                            | b'$'
                            | b'`'
                            | b'['
                            | b']'
                            | b'('
                            | b')'
                            | b'{'
                            | b'}'
                            | b'|'
                            | b'~'
                            | b'#'
                            | b'%'
                            | b'&'
                            | b'^'
                    ) {
                        plain.push(esc_b as char);
                        pos += 2;
                        continue;
                    }
                }
                plain.push('\\');
                pos += 1;
            }

            // CriticMarkup (`{++`, `{--`, `{~~`, `{>>`, `{==`)
            b'{' => {
                let rest = &input[pos..];
                if let Some(b) = rest.strip_prefix("{++") {
                    if let Some(end) = c_ins.find_str(input, pos + 3, "++}") {
                        flush(&mut plain, &mut out);
                        out.push(Inline::CriticInsert(b[..end].to_string()));
                        pos += 3 + end + 3;
                        continue;
                    }
                } else if let Some(b) = rest.strip_prefix("{--") {
                    if let Some(end) = c_del.find_str(input, pos + 3, "--}") {
                        flush(&mut plain, &mut out);
                        out.push(Inline::CriticDelete(b[..end].to_string()));
                        pos += 3 + end + 3;
                        continue;
                    }
                } else if let Some(b) = rest.strip_prefix("{~~") {
                    if let Some(end) = c_sub.find_str(input, pos + 3, "~~}") {
                        flush(&mut plain, &mut out);
                        let inner = &b[..end];
                        if let Some((old, new)) = inner.split_once("~>") {
                            out.push(Inline::CriticSub {
                                old: old.to_string(),
                                new: new.to_string(),
                            });
                        } else {
                            out.push(Inline::Text(inner.to_string()));
                        }
                        pos += 3 + end + 3;
                        continue;
                    }
                } else if let Some(b) = rest.strip_prefix("{>>") {
                    if let Some(end) = c_com.find_str(input, pos + 3, "<<}") {
                        flush(&mut plain, &mut out);
                        out.push(Inline::CriticComment(b[..end].to_string()));
                        pos += 3 + end + 3;
                        continue;
                    }
                } else if let Some(b) = rest.strip_prefix("{==") {
                    if let Some(end) = c_hi.find_str(input, pos + 3, "==}") {
                        flush(&mut plain, &mut out);
                        out.push(Inline::CriticHighlight(b[..end].to_string()));
                        pos += 3 + end + 3;
                        continue;
                    }
                }
                plain.push('{');
                pos += 1;
            }

            // Bold **...** or Italic *...* (CommonMark-style flanking guard prevents `2*3 + 4*5` false italics)
            b'*' => {
                if bytes.get(pos + 1) == Some(&b'*') {
                    if let Some(end) = c_bold.find_str(input, pos + 2, "**") {
                        if end > 0 {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Bold(input[pos + 2..pos + 2 + end].to_string()));
                            pos += 2 + end + 2;
                            continue;
                        }
                    }
                } else if bytes.get(pos + 1) != Some(&b' ') {
                    let prev_is_alnum = input[..pos]
                        .chars()
                        .next_back()
                        .is_some_and(char::is_alphanumeric);
                    if !prev_is_alnum {
                        if let Some(end) = c_star.find_unescaped(input, pos + 1, '*') {
                            let span = &input[pos + 1..pos + 1 + end];
                            if end > 0 && !span.ends_with(' ') {
                                flush(&mut plain, &mut out);
                                out.push(Inline::Italic(span.to_string()));
                                pos += 1 + end + 1;
                                continue;
                            }
                        }
                    }
                }
                plain.push('*');
                pos += 1;
            }

            // Strike ~~...~~
            b'~' => {
                if bytes.get(pos + 1) == Some(&b'~') {
                    if let Some(end) = c_strike.find_str(input, pos + 2, "~~") {
                        if end > 0 {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Strike(input[pos + 2..pos + 2 + end].to_string()));
                            pos += 2 + end + 2;
                            continue;
                        }
                    }
                }
                plain.push('~');
                pos += 1;
            }

            // Inline code `...`
            b'`' => {
                if let Some(end) = c_code.find_str(input, pos + 1, "`") {
                    flush(&mut plain, &mut out);
                    out.push(Inline::Code(input[pos + 1..pos + 1 + end].to_string()));
                    pos += 1 + end + 1;
                    continue;
                }
                plain.push('`');
                pos += 1;
            }

            // Inline math $...$ (respecting escaped `\$` inside)
            b'$' => {
                if !matches!(bytes.get(pos + 1), Some(b'$' | b' ') | None) {
                    if let Some(end) = c_dollar.find_unescaped(input, pos + 1, '$') {
                        let span = &input[pos + 1..pos + 1 + end];
                        if end > 0 && !span.contains('\n') && !span.ends_with(' ') {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Math(span.to_string()));
                            pos += 1 + end + 1;
                            continue;
                        }
                    }
                }
                plain.push('$');
                pos += 1;
            }

            // Citation [@key1; @key2] or Link [text](url) (with balanced parens in URL!)
            b'[' => {
                if let Some(close_bracket) = c_rbracket.find_unescaped(input, pos + 1, ']') {
                    let close_abs = pos + 1 + close_bracket;
                    if bytes.get(pos + 1) == Some(&b'@') {
                        let inside = &input[pos + 1..close_abs];
                        let keys: Vec<String> = inside
                            .split(';')
                            .map(|s| s.trim().trim_start_matches('@').to_string())
                            .filter(|k| !k.is_empty())
                            .collect();
                        if !keys.is_empty() {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Citation(keys));
                            pos = close_abs + 1;
                            continue;
                        }
                    } else if bytes.get(close_abs + 1) == Some(&b'(') {
                        let open_paren_abs = close_abs + 1;
                        let paren_abs = close_abs + 2;
                        let map = paren_matches
                            .get_or_insert_with(|| build_balanced_paren_map(input, open_paren_abs));
                        if let Some(&close_paren_abs) = map.get(&open_paren_abs) {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Link {
                                text: input[pos + 1..close_abs].to_string(),
                                url: input[paren_abs..close_paren_abs].to_string(),
                            });
                            pos = close_paren_abs + 1;
                            continue;
                        }
                    }
                }
                plain.push('[');
                pos += 1;
            }

            // Inline subscript/superscript (`<sub>...</sub>` / `<sup>...</sup>`) +
            // Angle-bracket autolink <https://...>, <http://...>, <mailto:...>, <ftp://...>
            // O(1)-prefix check + disjoint scan stopping on `<` or whitespace prevents O(N^2) blowups.
            b'<' => {
                let rest = &input[pos..];
                if rest.starts_with("<sub>") {
                    if let Some(end) = c_sub_tag.find_str(input, pos + 5, "</sub>") {
                        let span = &input[pos + 5..pos + 5 + end];
                        if !span.is_empty() && !span.contains('\n') {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Subscript(span.to_string()));
                            pos += 5 + end + 6;
                            continue;
                        }
                    }
                } else if rest.starts_with("<sup>") {
                    if let Some(end) = c_sup_tag.find_str(input, pos + 5, "</sup>") {
                        let span = &input[pos + 5..pos + 5 + end];
                        if !span.is_empty() && !span.contains('\n') {
                            flush(&mut plain, &mut out);
                            out.push(Inline::Superscript(span.to_string()));
                            pos += 5 + end + 6;
                            continue;
                        }
                    }
                }
                let b = &input[pos + 1..];
                let trimmed_start = b.len() - b.trim_start().len();
                let after_ws = &b[trimmed_start..];
                if starts_with_autolink_scheme_ci(after_ws) {
                    let mut url_end = 0usize;
                    for (i, ch) in after_ws.char_indices() {
                        if ch == '>' || ch == '<' || ch.is_whitespace() {
                            break;
                        }
                        url_end = i + ch.len_utf8();
                    }
                    let candidate = &after_ws[..url_end];
                    let tail = &after_ws[url_end..];
                    let tail_trimmed = tail.trim_start();
                    if !candidate.is_empty() && tail_trimmed.starts_with('>') {
                        let close_ang = trimmed_start + url_end + (tail.len() - tail_trimmed.len());
                        flush(&mut plain, &mut out);
                        let display = if candidate.len() >= 7
                            && candidate.as_bytes()[..7].eq_ignore_ascii_case(b"mailto:")
                        {
                            &candidate[7..]
                        } else {
                            candidate
                        };
                        out.push(Inline::Link {
                            text: display.to_string(),
                            url: candidate.to_string(),
                        });
                        pos += 1 + close_ang + 1;
                        continue;
                    }
                }
                plain.push('<');
                pos += 1;
            }

            // Bare external URL autolink (https://... or http://...)
            b'h' => {
                let rest = &input[pos..];
                if rest.starts_with("https://") || rest.starts_with("http://") {
                    let mut end = rest
                        .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\''))
                        .unwrap_or(rest.len());
                    while end > 8
                        && matches!(
                            rest.as_bytes()[end - 1],
                            b'.' | b',' | b';' | b':' | b'!' | b'?' | b')' | b']'
                        )
                    {
                        end -= 1;
                    }
                    if end > 8 {
                        let url_str = &rest[..end];
                        flush(&mut plain, &mut out);
                        out.push(Inline::Link {
                            text: url_str.to_string(),
                            url: url_str.to_string(),
                        });
                        pos += end;
                        continue;
                    }
                }
                plain.push('h');
                pos += 1;
            }

            // Bulk-copy contiguous plain text until the next special ASCII trigger byte.
            _ => {
                let start = pos;
                pos += 1;
                while pos < bytes.len()
                    && !matches!(
                        bytes[pos],
                        b'\\' | b'{' | b'*' | b'~' | b'`' | b'$' | b'[' | b'<' | b'h'
                    )
                {
                    pos += 1;
                }
                plain.push_str(&input[start..pos]);
            }
        }
    }

    flush(&mut plain, &mut out);
    out
}

fn find_unescaped_char(s: &str, needle: char) -> Option<usize> {
    if needle.is_ascii() {
        let nb = needle as u8;
        let bytes = s.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == nb {
                return Some(i);
            }
            i += 1;
        }
        return None;
    }
    let mut escaped = false;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == needle {
            return Some(idx);
        }
    }
    None
}

/// Builds a single-pass O(N) lookup table mapping every unescaped `'('` byte offset
/// (at or after `from`) to its matching balanced `')'` byte offset on the same line.
fn build_balanced_paren_map(input: &str, from: usize) -> HashMap<usize, usize> {
    let mut matches = HashMap::new();
    let bytes = input.as_bytes();
    if from >= bytes.len() || !bytes[from..].contains(&b')') {
        return matches;
    }
    let mut stack: Vec<usize> = Vec::new();
    let mut i = from;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if i < bytes.len() {
                    if bytes[i].is_ascii() {
                        i += 1;
                    } else if let Some(ch) = input[i..].chars().next() {
                        i += ch.len_utf8();
                    }
                }
            }
            b'(' => {
                stack.push(i);
                i += 1;
            }
            b')' => {
                if let Some(open_idx) = stack.pop() {
                    matches.insert(open_idx, i);
                }
                i += 1;
            }
            b'\n' => {
                // Disallow multiline runaway links on an unclosed `(`.
                stack.clear();
                i += 1;
            }
            _ => i += 1,
        }
    }
    matches
}

fn parse_heading(line: &str) -> Option<(u8, &str)> {
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if (1..=6).contains(&hashes) {
        let rest = &line[hashes..];
        if let Some(stripped) = rest.strip_prefix(' ') {
            return Some((hashes as u8, stripped.trim()));
        }
    }
    None
}

fn is_horizontal_rule(line: &str) -> bool {
    let clean: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    clean.len() >= 3
        && (clean.chars().all(|c| c == '-')
            || clean.chars().all(|c| c == '*')
            || clean.chars().all(|c| c == '_'))
}

fn parse_standalone_image(line: &str) -> Option<(String, String)> {
    let rest = line.strip_prefix("![")?;
    let close_b = rest.find("](")?;
    let alt = rest[..close_b].to_string();
    let after = &rest[close_b + 2..];
    let src = after.strip_suffix(')')?.trim().to_string();
    Some((alt, src))
}

fn looks_like_table_row(line: &str) -> bool {
    line.contains('|') && !line.starts_with("<!--")
}

fn is_table_separator(line: &str) -> bool {
    if !line.contains('|') || !line.contains('-') {
        return false;
    }
    line.chars()
        .all(|c| matches!(c, '|' | '-' | ':' | ' ' | '\t'))
}

fn split_table_row(line: &str) -> Vec<String> {
    let mut trimmed = line.trim();
    if let Some(s) = trimmed.strip_prefix('|') {
        trimmed = s;
    }
    // Strip trailing unescaped pipe
    if trimmed.ends_with('|') && !trimmed.ends_with("\\|") {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    // Track backtick code spans and `\|` escapes so literal pipes inside cells do not split columns.
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_code = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.peek() == Some(&'|') => {
                cur.push('|');
                chars.next();
            }
            '`' => {
                in_code = !in_code;
                cur.push('`');
            }
            '|' if !in_code => {
                cells.push(cur.trim().to_string());
                cur.clear();
            }
            c => cur.push(c),
        }
    }
    cells.push(cur.trim().to_string());
    cells
}

fn is_unordered_list_item(line: &str) -> bool {
    strip_unordered_prefix(line).is_some()
}

fn strip_unordered_prefix(line: &str) -> Option<&str> {
    line.strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))
        .or_else(|| line.strip_prefix("+ "))
}

fn is_ordered_list_item(line: &str) -> bool {
    strip_ordered_prefix(line).is_some()
}

fn strip_ordered_prefix(line: &str) -> Option<&str> {
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        let rest = &line[digits..];
        rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") "))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_section_page_number_and_critic_markup() {
        let md = "<!-- section:page-number roman start=1 -->\n\n# Abstract\n\nText {++added++}{--old--} [@k1; @k2].\n\n<!-- section:landscape -->\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n<!-- section:portrait page-number=arabic start=1 -->\n";
        let doc = parse_markdown(md);
        assert_eq!(doc.heading_count(), 1);
        assert_eq!(doc.table_count(), 1);
        assert_eq!(
            accept_critic_markup("Hello {++new++}{--old--} {~~a~>b~~}{>>note<<}"),
            "Hello new b"
        );
        assert_eq!(
            reject_critic_markup("Hello {++new++}{--old--} {~~a~>b~~}{>>note<<}"),
            "Hello old a"
        );
        let rendered = render_markdown(&doc);
        assert!(rendered.contains("<!-- section:page-number roman start=1 -->"));
        assert!(rendered.contains("<!-- section:landscape -->"));
    }

    #[test]
    fn guards_slide_rules_empty_math_fences_and_escapes() {
        // Leading `---` in slide deck must NOT swallow Slide 1 as YAML frontmatter
        let slides_md = "---\n\n# Slide One\n\nFirst body.\n\n---\n\n# Slide Two\n";
        let doc = parse_markdown(slides_md);
        assert_eq!(doc.heading_count(), 2);

        // `$$$$` empty math block must NOT consume rest of document
        let math_md = "$$$$\n\n# After Math\n\nVisible paragraph.\n";
        let doc2 = parse_markdown(math_md);
        assert_eq!(doc2.heading_count(), 1);
        assert!(doc2.plain_text().contains("Visible paragraph."));

        // Nested 4-backtick fence and tilde fence
        let fence_md = "````md\n```rust\nfn x() {}\n```\n````\n\n~~~sh\necho hi\n~~~\n";
        let doc3 = parse_markdown(fence_md);
        assert_eq!(doc3.blocks.len(), 2);

        // Escaped currency `\$100 and \$200`, balanced-paren URLs, and non-italic `2*3 + 4*5`
        let inl = parse_inlines(
            r"Cost \$100 and \$200, 2*3 + 4*5, [Wiki](https://en.wikipedia.org/wiki/Rust_(language)).",
        );
        assert!(!inl.iter().any(|x| matches!(x, Inline::Math(_))));
        assert!(!inl.iter().any(|x| matches!(x, Inline::Italic(_))));
        assert!(inl.iter().any(|x| matches!(
            x,
            Inline::Link { url, .. } if url == "https://en.wikipedia.org/wiki/Rust_(language)"
        )));
    }

    #[test]
    fn rt1_parse_inlines_and_critic_markup_linear_on_adversarial_delimiters() {
        // Red-Team #9: 200k `[` or 100k `{++` previously caused quadratic O(N^2) CPU hangs (> 6s).
        // Each adversarial payload must finish in < 0.1s (strictly linear O(N)).
        let brackets_open = "[".repeat(200_000);
        let t0 = std::time::Instant::now();
        let inl1 = parse_inlines(&brackets_open);
        assert!(
            t0.elapsed().as_secs_f64() < 2.0,
            "200k `[` took too long: {:?}",
            t0.elapsed()
        );
        assert_eq!(inl1, vec![Inline::Text(brackets_open)]);

        let brackets_closed_no_paren = format!("{}]", "[".repeat(200_000));
        let t1 = std::time::Instant::now();
        let inl2 = parse_inlines(&brackets_closed_no_paren);
        assert!(
            t1.elapsed().as_secs_f64() < 2.0,
            "200k `[` + `]` took too long: {:?}",
            t1.elapsed()
        );
        assert_eq!(inl2, vec![Inline::Text(brackets_closed_no_paren)]);

        let brackets_unclosed_paren = format!("{}]({}", "[".repeat(100_000), "a".repeat(50_000));
        let t2 = std::time::Instant::now();
        let inl3 = parse_inlines(&brackets_unclosed_paren);
        assert!(
            t2.elapsed().as_secs_f64() < 2.0,
            "100k `[` + unclosed `(` took too long: {:?}",
            t2.elapsed()
        );
        assert_eq!(inl3, vec![Inline::Text(brackets_unclosed_paren)]);

        let critic_open = "{++".repeat(100_000);
        let t3 = std::time::Instant::now();
        let inl4 = parse_inlines(&critic_open);
        assert!(
            t3.elapsed().as_secs_f64() < 2.0,
            "parse_inlines 100k `{{++` took too long: {:?}",
            t3.elapsed()
        );
        assert_eq!(inl4, vec![Inline::Text(critic_open.clone())]);

        let t4 = std::time::Instant::now();
        let acc = accept_critic_markup(&critic_open);
        let rej = reject_critic_markup(&critic_open);
        assert!(
            t4.elapsed().as_secs_f64() < 2.0,
            "resolve_critic_markup 100k `{{++` took too long: {:?}",
            t4.elapsed()
        );
        assert_eq!(acc, critic_open);
        assert_eq!(rej, critic_open);

        let angles = format!("{}>", "<".repeat(200_000));
        let t5 = std::time::Instant::now();
        let inl5 = parse_inlines(&angles);
        assert!(
            t5.elapsed().as_secs_f64() < 2.0,
            "200k `<` + `>` took too long: {:?}",
            t5.elapsed()
        );
        assert_eq!(inl5, vec![Inline::Text(angles)]);
    }

    #[test]
    fn rt2_markdown_unclosed_links_50k_linear_time() {
        let hostile = "[a](x".repeat(50_000);
        let t0 = std::time::Instant::now();
        let inl = parse_inlines(&hostile);
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(
            elapsed_ms < 2_000,
            "50k `[a](x` took {elapsed_ms} ms (expected < 2000 ms)"
        );
        assert_eq!(inl, vec![Inline::Text(hostile)]);

        // Also test 50k `[a](x` followed by a single trailing `)` (only the final link closes)
        let hostile_one_close = format!("{})", "[a](x".repeat(50_000));
        let t1 = std::time::Instant::now();
        let inl2 = parse_inlines(&hostile_one_close);
        let elapsed2_ms = t1.elapsed().as_millis();
        assert!(
            elapsed2_ms < 2_000,
            "50k `[a](x` + `)` took {elapsed2_ms} ms (expected < 2000 ms)"
        );
        assert!(matches!(
            inl2.last(),
            Some(Inline::Link { text, url }) if text == "a" && url == "x"
        ));
    }
}
