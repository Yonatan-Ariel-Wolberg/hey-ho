//! **MarkWeave** — Semantic HTML5 / XHTML5 renderer with strict XSS escaping and sanitized HTML-to-Markdown importer.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strict URL scheme allowlist blocking `javascript:`/`data:`/protocol-relative `//`/backslash URLs, full XML entity escaping, and upfront `<script>`/`<style>`/`<noscript>`/`<head>` stripping on import
//! - **Key Public APIs:** `markdown_to_html`, `export_html`, `render_blocks_html`, `render_blocks_html_with_rewriter`, `html_to_markdown`
//!
//! Renders `Document` blocks to standalone HTML5 or XHTML5 fragments (supporting custom link rewriting for `.epub` chapters) and imports sanitized `.html`/`.xhtml` documents back into Markdown.

use crate::ir::{Block, Document, Inline, SectionOrientation, TocFieldKind};
use crate::markdown::parse_markdown;
use heyho_core::xml::{extract_attr, xml_escape, xml_unescape};
use std::collections::HashSet;

/// Renders Markdown to a standalone HTML5 document (or HTML fragment when `standalone` is false).
#[must_use]
pub fn markdown_to_html(md: &str, standalone: bool) -> String {
    let doc = parse_markdown(md);
    export_html(&doc, standalone)
}

/// Exports a [`Document`] to HTML5.
#[must_use]
pub fn export_html(doc: &Document, standalone: bool) -> String {
    let body = render_blocks_html(&doc.blocks);
    if !standalone {
        return body;
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>{}</title>
  <style>
    body {{ max-width: 820px; margin: 2rem auto; padding: 0 1.2rem; font-family: Georgia, serif; line-height: 1.65; color: #1c2430; }}
    h1, h2, h3 {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1.2rem 0; }}
    th, td {{ padding: 6px 10px; border-bottom: 1px solid #d5dce4; text-align: left; }}
    th {{ border-top: 2px solid #1c2430; border-bottom: 1.5px solid #1c2430; }}
    pre {{ background: #f3f5f8; padding: 12px; border-radius: 6px; overflow: auto; }}
    code {{ font-family: ui-monospace, monospace; background: #f3f5f8; padding: 1px 4px; border-radius: 3px; }}
    ins {{ background: #d9f5e6; text-decoration: underline; }}
    del {{ background: #fde2e1; text-decoration: line-through; }}
    .section-marker {{ font-size: 11px; color: #5a6778; border-top: 1px dashed #b9c4d2; padding-top: 4px; margin: 16px 0; }}
  </style>
</head>
<body>
{body}
</body>
</html>
"#,
        xml_escape(&doc.title)
    )
}

/// Renders a slice of [`Block`]s to well-formed XHTML5-compatible HTML.
#[must_use]
pub fn render_blocks_html(blocks: &[Block]) -> String {
    render_blocks_html_with_rewriter(blocks, |href| href.to_string())
}

/// Renders [`Block`]s to XHTML5 with a custom link-href rewriter (used by EPUB cross-chapter anchors).
#[must_use]
pub fn render_blocks_html_with_rewriter<F>(blocks: &[Block], rewrite_href: F) -> String
where
    F: Fn(&str) -> String,
{
    let mut out = String::new();
    let mut seen_ids: HashSet<String> = HashSet::new();

    for b in blocks {
        match b {
            Block::Heading { level, inlines } => {
                let l = (*level).clamp(1, 6);
                let plain: String = inlines.iter().map(Inline::plain_text).collect();
                let (clean_inlines, raw_slug) = extract_heading_anchor_html(inlines, &plain);
                let slug = deduplicate_html_id(&raw_slug, &mut seen_ids);
                if slug.is_empty() {
                    out.push_str(&format!(
                        "<h{l}>{}</h{l}>\n",
                        render_inlines_html(&clean_inlines, &rewrite_href)
                    ));
                } else {
                    out.push_str(&format!(
                        "<h{l} id=\"{}\">{}</h{l}>\n",
                        xml_escape(&slug),
                        render_inlines_html(&clean_inlines, &rewrite_href)
                    ));
                }
            }
            Block::Paragraph(inlines) => {
                out.push_str(&format!(
                    "<p>{}</p>\n",
                    render_inlines_html(inlines, &rewrite_href)
                ));
            }
            Block::BlockQuote(inlines) => {
                out.push_str(&format!(
                    "<blockquote><p>{}</p></blockquote>\n",
                    render_inlines_html(inlines, &rewrite_href)
                ));
            }
            Block::CodeBlock { code, .. } | Block::MathBlock(code) => {
                out.push_str(&format!("<pre><code>{}</code></pre>\n", xml_escape(code)));
            }
            Block::List { ordered, items } => {
                let tag = if *ordered { "ol" } else { "ul" };
                out.push_str(&format!("<{tag}>\n"));
                for it in items {
                    out.push_str(&format!(
                        "  <li>{}</li>\n",
                        render_inlines_html(it, &rewrite_href)
                    ));
                }
                out.push_str(&format!("</{tag}>\n"));
            }
            Block::Table(tbl) => {
                out.push_str("<table>");
                if let Some(cap) = &tbl.caption {
                    out.push_str(&format!("<caption>{}</caption>", xml_escape(cap)));
                }
                out.push_str("<thead><tr>");
                for h in &tbl.headers {
                    out.push_str(&format!("<th>{}</th>", xml_escape(h)));
                }
                out.push_str("</tr></thead><tbody>");
                for row in &tbl.rows {
                    out.push_str("<tr>");
                    for cell in row {
                        out.push_str(&format!("<td>{}</td>", xml_escape(cell)));
                    }
                    out.push_str("</tr>");
                }
                out.push_str("</tbody></table>\n");
            }
            Block::HorizontalRule => out.push_str("<hr/>\n"),
            Block::SectionBreak(dir) => {
                let mut desc = Vec::new();
                if let Some(o) = dir.orientation {
                    desc.push(match o {
                        SectionOrientation::Portrait => "Portrait".to_string(),
                        SectionOrientation::Landscape => "Landscape".to_string(),
                    });
                }
                if let Some(p) = dir.page_number {
                    let preview_start = dir
                        .page_start
                        .map(|s| {
                            let formatted = p.format_page(s);
                            if formatted.is_empty() {
                                format!("start={s}")
                            } else {
                                format!("start={s} ({formatted})")
                            }
                        })
                        .unwrap_or_default();
                    if preview_start.is_empty() {
                        desc.push(format!("Page numbering: {}", p.as_directive_token()));
                    } else {
                        desc.push(format!(
                            "Page numbering: {} {preview_start}",
                            p.as_directive_token()
                        ));
                    }
                } else if let Some(s) = dir.page_start {
                    desc.push(format!("start={s}"));
                }
                out.push_str(&format!(
                    "<div class=\"section-marker\">Section Break ({})</div>\n",
                    xml_escape(&desc.join(" · "))
                ));
            }
            Block::Image { alt, src, .. } => {
                let trimmed = src.trim();
                let lower = trimmed.to_ascii_lowercase();
                let safe_img_src = (lower.starts_with("https://")
                    || lower.starts_with("http://")
                    || is_safe_internal_url(trimmed))
                    && !lower.starts_with("data:");
                if safe_img_src && !trimmed.is_empty() {
                    out.push_str(&format!(
                        "<figure><img src=\"{}\" alt=\"{}\"/><figcaption>{}</figcaption></figure>\n",
                        xml_escape(trimmed),
                        xml_escape(alt),
                        xml_escape(alt)
                    ));
                } else {
                    out.push_str(&format!("<p><em>[Figure: {}]</em></p>\n", xml_escape(alt)));
                }
            }
            Block::TocField(kind) => {
                let label = match kind {
                    TocFieldKind::TableOfContents => "Table of Contents",
                    TocFieldKind::ListOfFigures => "List of Figures",
                    TocFieldKind::ListOfTables => "List of Tables",
                };
                out.push_str(&format!(
                    "<nav class=\"toc-placeholder\"><h2>{label}</h2></nav>\n"
                ));
            }
        }
    }
    out
}

fn is_safe_internal_url(trimmed: &str) -> bool {
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    // Block protocol-relative `//` and backslash-normalized `\\` URLs (browser open-redirect/XSS vector),
    // and disallow `:` in non-fragment paths so obfuscated schemes (`javascript:`, `vbscript:`, `data:`) fail closed.
    if trimmed.starts_with("//") || trimmed.starts_with('\\') || trimmed.contains('\\') {
        return false;
    }
    trimmed.starts_with('#') || !trimmed.contains(':')
}

fn render_inlines_html<F>(inlines: &[Inline], rewrite_href: &F) -> String
where
    F: Fn(&str) -> String,
{
    let mut out = String::new();
    for inl in inlines {
        match inl {
            Inline::Text(s) => out.push_str(&xml_escape(s)),
            Inline::Bold(s) => out.push_str(&format!("<strong>{}</strong>", xml_escape(s))),
            Inline::Italic(s) | Inline::Math(s) => {
                out.push_str(&format!("<em>{}</em>", xml_escape(s)))
            }
            Inline::Code(s) => out.push_str(&format!("<code>{}</code>", xml_escape(s))),
            Inline::Strike(s) => out.push_str(&format!("<del>{}</del>", xml_escape(s))),
            Inline::Subscript(s) => out.push_str(&format!("<sub>{}</sub>", xml_escape(s))),
            Inline::Superscript(s) => out.push_str(&format!("<sup>{}</sup>", xml_escape(s))),
            Inline::Link { text, url } => {
                let trimmed = url.trim();
                let lower = trimmed.to_ascii_lowercase();
                let is_external = !trimmed.chars().any(char::is_control)
                    && (lower.starts_with("https://")
                        || lower.starts_with("http://")
                        || lower.starts_with("mailto:")
                        || lower.starts_with("ftp://"));
                if is_external {
                    out.push_str(&format!(
                        r#"<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>"#,
                        xml_escape(trimmed),
                        xml_escape(text)
                    ));
                } else if is_safe_internal_url(trimmed) {
                    let final_href = rewrite_href(trimmed);
                    out.push_str(&format!(
                        r#"<a href="{}">{}</a>"#,
                        xml_escape(&final_href),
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
            Inline::CriticComment(note) => out.push_str(&format!(
                "<span class=\"comment\">[Comment: {}]</span>",
                xml_escape(note)
            )),
            Inline::CriticHighlight(s) => out.push_str(&format!("<mark>{}</mark>", xml_escape(s))),
        }
    }
    out
}

fn deduplicate_html_id(slug: &str, seen: &mut HashSet<String>) -> String {
    if slug.is_empty() {
        return String::new();
    }
    // Guarantee deterministic unique HTML/XHTML `id` attributes so duplicate headings do not break anchor targets.
    if seen.insert(slug.to_string()) {
        return slug.to_string();
    }
    for n in 2..=99_999 {
        let cand = format!("{slug}-{n}");
        if seen.insert(cand.clone()) {
            return cand;
        }
    }
    slug.to_string()
}

pub(crate) fn extract_heading_anchor_html(
    inlines: &[Inline],
    plain: &str,
) -> (Vec<Inline>, String) {
    let trimmed = plain.trim_end();
    if let Some(start) = trimmed.rfind("{#") {
        if let Some(end_rel) = trimmed[start + 2..].find('}') {
            let after_close = &trimmed[start + 2 + end_rel + 1..];
            if after_close.trim().is_empty() {
                let anchor = trimmed[start + 2..start + 2 + end_rel].trim().to_string();
                let suffix = &trimmed[start..start + 2 + end_rel + 1];
                let mut cleaned = inlines.to_vec();
                if let Some(Inline::Text(last)) = cleaned.last_mut() {
                    if let Some(stripped) = last.trim_end().strip_suffix(suffix) {
                        *last = stripped.trim_end().to_string();
                    }
                }
                if !anchor.is_empty() {
                    return (cleaned, anchor);
                }
            }
        }
    }
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in plain.chars() {
        if ch.is_alphanumeric() {
            for lc in ch.to_lowercase() {
                slug.push(lc);
            }
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    (inlines.to_vec(), slug)
}

/// Converts sanitized HTML/XHTML into clean Markdown, stripping `<script>`, `<style>`,
/// `<noscript>`, and `<head>` blocks while preserving headings, paragraphs, bold/italic/code,
/// lists, blockquotes, links, images, and tables.
#[must_use]
pub fn html_to_markdown(html: &str) -> String {
    let clean_bom = html.strip_prefix('\u{FEFF}').unwrap_or(html);
    let mut s = strip_html_tag_ci(clean_bom, "script");
    s = strip_html_tag_ci(&s, "style");
    s = strip_html_tag_ci(&s, "noscript");
    s = strip_html_tag_ci(&s, "head");

    // Extract <body> inner content if present
    let lower = s.to_ascii_lowercase();
    let body = if let Some(b_start) = lower.find("<body") {
        if let Some(gt) = s[b_start..].find('>') {
            let inner_start = b_start + gt + 1;
            let inner_end = lower[inner_start..]
                .rfind("</body>")
                .map(|e| inner_start + e)
                .unwrap_or(s.len());
            &s[inner_start..inner_end]
        } else {
            s.as_str()
        }
    } else {
        s.as_str()
    };

    let mut out = String::new();
    let mut pos = 0usize;
    let mut in_pre = false;
    let mut link_href: Option<String> = None;
    let mut link_text = String::new();
    let mut in_table = false;
    let mut table_rows: Vec<Vec<String>> = Vec::new();
    let mut cur_row: Vec<String> = Vec::new();
    let mut in_cell = false;
    let mut cur_cell = String::new();

    let push_text = |txt: &str,
                     in_cell: bool,
                     cur_cell: &mut String,
                     link_href: &Option<String>,
                     link_text: &mut String,
                     out: &mut String| {
        if in_cell {
            cur_cell.push_str(txt);
        } else if link_href.is_some() {
            link_text.push_str(txt);
        } else {
            out.push_str(txt);
        }
    };

    while pos < body.len() {
        let Some(lt_rel) = body[pos..].find('<') else {
            let decoded = decode_html_entities(&body[pos..]);
            let text = if in_pre {
                decoded
            } else {
                collapse_ws(&decoded)
            };
            push_text(
                &text,
                in_cell,
                &mut cur_cell,
                &link_href,
                &mut link_text,
                &mut out,
            );
            break;
        };
        let lt = pos + lt_rel;
        if lt > pos {
            let decoded = decode_html_entities(&body[pos..lt]);
            let text = if in_pre {
                decoded
            } else {
                collapse_ws(&decoded)
            };
            push_text(
                &text,
                in_cell,
                &mut cur_cell,
                &link_href,
                &mut link_text,
                &mut out,
            );
        }

        if body[lt..].starts_with("<!--") {
            if let Some(end) = body[lt + 4..].find("-->") {
                pos = lt + 4 + end + 3;
                continue;
            }
            break;
        }
        let Some(gt_rel) = body[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let raw_tag = &body[lt + 1..gt];
        let trimmed = raw_tag.trim();
        let is_close = trimmed.starts_with('/');
        let tag_body = trimmed.trim_start_matches('/').trim_end_matches('/').trim();
        let tag_name = tag_body
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();

        match (is_close, tag_name.as_str()) {
            (false, "h1") => out.push_str("\n\n# "),
            (false, "h2") => out.push_str("\n\n## "),
            (false, "h3") => out.push_str("\n\n### "),
            (false, "h4") => out.push_str("\n\n#### "),
            (false, "h5") => out.push_str("\n\n##### "),
            (false, "h6") => out.push_str("\n\n###### "),
            (true, "h1" | "h2" | "h3" | "h4" | "h5" | "h6") => out.push_str("\n\n"),
            (false, "p" | "div" | "section" | "article") if !in_cell => out.push_str("\n\n"),
            (true, "p" | "div" | "section" | "article") if !in_cell => out.push_str("\n\n"),
            (false, "br") => {
                if in_cell {
                    cur_cell.push(' ');
                } else {
                    out.push('\n');
                }
            }
            (false, "hr") => out.push_str("\n\n---\n\n"),
            (false, "blockquote") => out.push_str("\n\n> "),
            (true, "blockquote") => out.push_str("\n\n"),
            (false, "li") => out.push_str("\n- "),
            (true, "ul" | "ol") => out.push_str("\n\n"),
            (false, "pre") => {
                in_pre = true;
                out.push_str("\n\n```\n");
            }
            (true, "pre") => {
                in_pre = false;
                out.push_str("\n```\n\n");
            }
            (false, "code") if !in_pre => {
                push_text(
                    "`",
                    in_cell,
                    &mut cur_cell,
                    &link_href,
                    &mut link_text,
                    &mut out,
                );
            }
            (true, "code") if !in_pre => {
                push_text(
                    "`",
                    in_cell,
                    &mut cur_cell,
                    &link_href,
                    &mut link_text,
                    &mut out,
                );
            }
            (false, "strong" | "b") | (true, "strong" | "b") => {
                push_text(
                    "**",
                    in_cell,
                    &mut cur_cell,
                    &link_href,
                    &mut link_text,
                    &mut out,
                );
            }
            (false, "em" | "i") | (true, "em" | "i") => {
                push_text(
                    "*",
                    in_cell,
                    &mut cur_cell,
                    &link_href,
                    &mut link_text,
                    &mut out,
                );
            }
            (false, "a") => {
                let full_tag = &body[lt..=gt];
                if let Some(href) = extract_attr(full_tag, "href") {
                    let lower_h = href.trim().to_ascii_lowercase();
                    if lower_h.starts_with("https://")
                        || lower_h.starts_with("http://")
                        || lower_h.starts_with("mailto:")
                        || is_safe_internal_url(href.trim())
                    {
                        link_href = Some(href.trim().to_string());
                        link_text.clear();
                    }
                }
            }
            (true, "a") => {
                if let Some(href) = link_href.take() {
                    let txt = std::mem::take(&mut link_text);
                    let formatted = format!("[{}]({href})", txt.trim());
                    if in_cell {
                        cur_cell.push_str(&formatted);
                    } else {
                        out.push_str(&formatted);
                    }
                }
            }
            (false, "img") => {
                let full_tag = &body[lt..=gt];
                let alt = extract_attr(full_tag, "alt").unwrap_or_default();
                let src = extract_attr(full_tag, "src").unwrap_or_default();
                if !src.is_empty() && !src.to_ascii_lowercase().starts_with("javascript:") {
                    out.push_str(&format!("![{alt}]({src})"));
                }
            }
            (false, "table") => {
                in_table = true;
                table_rows.clear();
            }
            (false, "tr") if in_table => {
                cur_row.clear();
            }
            (false, "th" | "td") if in_table => {
                in_cell = true;
                cur_cell.clear();
            }
            (true, "th" | "td") if in_table => {
                in_cell = false;
                cur_row.push(
                    std::mem::take(&mut cur_cell)
                        .trim()
                        .replace('|', "\\|")
                        .replace('\n', " "),
                );
            }
            (true, "tr") if in_table => {
                if !cur_row.is_empty() {
                    table_rows.push(std::mem::take(&mut cur_row));
                }
            }
            (true, "table") if in_table => {
                in_table = false;
                if !table_rows.is_empty() {
                    let cols = table_rows.iter().map(Vec::len).max().unwrap_or(1).max(1);
                    out.push_str("\n\n");
                    let mut hdr = table_rows[0].clone();
                    hdr.resize(cols, String::new());
                    out.push_str(&format!("| {} |\n", hdr.join(" | ")));
                    let sep: Vec<&str> = (0..cols).map(|_| "---").collect();
                    out.push_str(&format!("| {} |\n", sep.join(" | ")));
                    for r in table_rows.iter().skip(1) {
                        let mut row = r.clone();
                        row.resize(cols, String::new());
                        out.push_str(&format!("| {} |\n", row.join(" | ")));
                    }
                    out.push('\n');
                }
                table_rows.clear();
            }
            _ => {}
        }

        pos = gt + 1;
    }

    // Normalize excess blank lines
    let mut cleaned_lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    let mut in_fence = false;
    for line in out.lines() {
        if line.trim().starts_with("```") {
            in_fence = !in_fence;
            blank_run = 0;
            cleaned_lines.push(line.to_string());
            continue;
        }
        if in_fence {
            cleaned_lines.push(line.to_string());
            continue;
        }
        let t = line.trim();
        if t.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !cleaned_lines.is_empty() {
                cleaned_lines.push(String::new());
            }
        } else {
            blank_run = 0;
            cleaned_lines.push(t.to_string());
        }
    }
    while cleaned_lines.last().is_some_and(|l| l.is_empty()) {
        cleaned_lines.pop();
    }
    cleaned_lines.join("\n") + "\n"
}

fn strip_html_tag_ci(input: &str, tag: &str) -> String {
    // Case-insensitively excise active/non-body blocks (`<script>`, `<style>`, `<noscript>`, `<head>`),
    // verifying tag-name boundaries so prefix-sharing elements are not falsely stripped.
    let lower_tag = tag.to_ascii_lowercase();
    let open_needle = format!("<{lower_tag}");
    let close_needle = format!("</{lower_tag}>");
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&open_needle) {
        let start = pos + rel;
        let after = start + open_needle.len();
        if !matches!(
            bytes.get(after),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        ) {
            out.push_str(&input[pos..after]);
            pos = after;
            continue;
        }
        out.push_str(&input[pos..start]);
        let Some(gt_rel) = input[start..].find('>') else {
            return out;
        };
        let gt_abs = start + gt_rel;
        if bytes.get(gt_abs.saturating_sub(1)) == Some(&b'/') {
            pos = gt_abs + 1;
            continue;
        }
        if let Some(close_rel) = lower[gt_abs + 1..].find(&close_needle) {
            pos = gt_abs + 1 + close_rel + close_needle.len();
        } else {
            return out;
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn decode_html_entities(s: &str) -> String {
    xml_unescape(s)
        .replace("&nbsp;", " ")
        .replace("&mdash;", "—")
        .replace("&ndash;", "–")
        .replace("&rsquo;", "’")
        .replace("&lsquo;", "‘")
        .replace("&rdquo;", "”")
        .replace("&ldquo;", "“")
        .replace("&hellip;", "…")
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_blocks_backslash_urls_dedups_ids_and_imports_sanitized_html() {
        let md =
            "# Intro\n\n# Intro\n\n[Bad](\\\\evil.example/x) and [Good](https://example.org).\n";
        let html = markdown_to_html(md, false);
        assert!(html.contains(r#"id="intro""#));
        assert!(html.contains(r#"id="intro-2""#));
        assert!(!html.contains("evil.example"));
        assert!(html.contains(r#"href="https://example.org""#));

        let raw_html = "<html><head><title>X</title><style>body{color:red}</style></head><body><h1>Hello</h1><script>alert(1)</script><p>This is <strong>bold</strong> and <a href=\"https://example.org\">link</a>.</p><table><tr><th>A</th><th>B</th></tr><tr><td>1</td><td>2</td></tr></table></body></html>";
        let back = html_to_markdown(raw_html);
        assert!(!back.contains("alert(1)"));
        assert!(!back.contains("color:red"));
        assert!(back.contains("# Hello"));
        assert!(back.contains("**bold**"));
        assert!(back.contains("[link](https://example.org)"));
        assert!(back.contains("| A | B |"));
    }
}
