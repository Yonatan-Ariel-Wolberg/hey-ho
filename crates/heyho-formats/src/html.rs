//! Pure-Rust semantic HTML5 / XHTML5 renderer with strict XSS escaping.

use crate::ir::{Block, Document, Inline, SectionOrientation};
use crate::markdown::parse_markdown;
use heyho_core::xml::xml_escape;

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
    let mut out = String::new();
    for b in blocks {
        match b {
            Block::Heading { level, inlines } => {
                let l = (*level).clamp(1, 6);
                let plain: String = inlines.iter().map(Inline::plain_text).collect();
                let (clean_inlines, slug) = extract_heading_anchor_html(inlines, &plain);
                if slug.is_empty() {
                    out.push_str(&format!("<h{l}>{}</h{l}>\n", render_inlines_html(&clean_inlines)));
                } else {
                    out.push_str(&format!(
                        "<h{l} id=\"{}\">{}</h{l}>\n",
                        xml_escape(&slug),
                        render_inlines_html(&clean_inlines)
                    ));
                }
            }
            Block::Paragraph(inlines) => {
                out.push_str(&format!("<p>{}</p>\n", render_inlines_html(inlines)));
            }
            Block::BlockQuote(inlines) => {
                out.push_str(&format!(
                    "<blockquote><p>{}</p></blockquote>\n",
                    render_inlines_html(inlines)
                ));
            }
            Block::CodeBlock { code, .. } | Block::MathBlock(code) => {
                out.push_str(&format!("<pre><code>{}</code></pre>\n", xml_escape(code)));
            }
            Block::List { ordered, items } => {
                let tag = if *ordered { "ol" } else { "ul" };
                out.push_str(&format!("<{tag}>\n"));
                for it in items {
                    out.push_str(&format!("  <li>{}</li>\n", render_inlines_html(it)));
                }
                out.push_str(&format!("</{tag}>\n"));
            }
            Block::Table(tbl) => {
                out.push_str("<table><thead><tr>");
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
            Block::Image { alt, .. } => {
                out.push_str(&format!(
                    "<p><em>[Figure: {}]</em></p>\n",
                    xml_escape(alt)
                ));
            }
        }
    }
    out
}

fn render_inlines_html(inlines: &[Inline]) -> String {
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
            Inline::Link { text, url } => {
                let trimmed = url.trim();
                let lower = trimmed.to_ascii_lowercase();
                let is_external = lower.starts_with("https://")
                    || lower.starts_with("http://")
                    || lower.starts_with("mailto:")
                    || lower.starts_with("ftp://");
                let is_safe_internal = trimmed.starts_with('#')
                    || (!trimmed.contains(':') && !trimmed.starts_with("//"));
                if is_external {
                    out.push_str(&format!(
                        r#"<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>"#,
                        xml_escape(trimmed),
                        xml_escape(text)
                    ));
                } else if is_safe_internal {
                    out.push_str(&format!(
                        r#"<a href="{}">{}</a>"#,
                        xml_escape(trimmed),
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
            Inline::CriticHighlight(s) => {
                out.push_str(&format!("<mark>{}</mark>", xml_escape(s)))
            }
        }
    }
    out
}

fn extract_heading_anchor_html(inlines: &[Inline], plain: &str) -> (Vec<Inline>, String) {
    let trimmed = plain.trim_end();
    if let Some(start) = trimmed.rfind("{#") {
        if let Some(end_rel) = trimmed[start + 2..].find('}') {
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
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in plain.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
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
