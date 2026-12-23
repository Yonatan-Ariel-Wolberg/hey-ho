//! Pure-Rust Markdown parser, renderer, CriticMarkup resolver, and section directive handler.

use crate::ir::{
    Block, Document, Inline, PageNumberFormat, SectionDirective, SectionOrientation, Table,
};

/// Parses Markdown (with YAML frontmatter, GFM tables, CriticMarkup, citations,
/// Portrait/Landscape breaks, and per-section page numbering directives) into a [`Document`].
#[must_use]
pub fn parse_markdown(input: &str) -> Document {
    let mut doc = Document::default();
    let normalized = input.replace("\r\n", "\n");
    let lines: Vec<&str> = normalized.lines().collect();
    let mut i = 0usize;

    // Optional YAML frontmatter
    if lines.first().map(|l| l.trim()) == Some("---") {
        let mut end = None;
        for (idx, line) in lines.iter().enumerate().skip(1) {
            if line.trim() == "---" {
                end = Some(idx);
                break;
            }
        }
        if let Some(end_idx) = end {
            for line in &lines[1..end_idx] {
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

        // Fenced code blocks
        if trimmed.starts_with("```") {
            let lang = trimmed[3..].trim().to_string();
            i += 1;
            let mut code_lines = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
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

        // Display math block $$ ... $$
        if trimmed.starts_with("$$") {
            let rest = trimmed.trim_start_matches("$$").trim();
            if rest.ends_with("$$") && rest.len() >= 2 {
                let expr = rest[..rest.len() - 2].trim().to_string();
                doc.blocks.push(Block::MathBlock(expr));
                i += 1;
                continue;
            }
            i += 1;
            let mut math_lines = Vec::new();
            if !rest.is_empty() {
                math_lines.push(rest);
            }
            while i < lines.len() && !lines[i].trim().starts_with("$$") {
                math_lines.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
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
            let svg_data = if src.starts_with("data:image/svg+xml;utf8,") {
                Some(src["data:image/svg+xml;utf8,".len()..].to_string())
            } else {
                None
            };
            doc.blocks.push(Block::Image { alt, src, svg_data });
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
                || cur.starts_with("```")
                || cur.starts_with("$$")
                || is_horizontal_rule(cur)
                || parse_heading(cur).is_some()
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
    while pos < bytes.len() {
        let rest = &input[pos..];
        if let Some(body) = rest.strip_prefix("{++") {
            if let Some(end) = body.find("++}") {
                if accept {
                    out.push_str(&body[..end]);
                }
                pos += 3 + end + 3;
                continue;
            }
        } else if let Some(body) = rest.strip_prefix("{--") {
            if let Some(end) = body.find("--}") {
                if !accept {
                    out.push_str(&body[..end]);
                }
                pos += 3 + end + 3;
                continue;
            }
        } else if let Some(body) = rest.strip_prefix("{~~") {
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
        } else if let Some(body) = rest.strip_prefix("{>>") {
            if let Some(end) = body.find("<<}") {
                pos += 3 + end + 3;
                continue;
            }
        } else if let Some(body) = rest.strip_prefix("{==") {
            if let Some(end) = body.find("==}") {
                out.push_str(&body[..end]);
                pos += 3 + end + 3;
                continue;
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
    for block in &doc.blocks {
        match block {
            Block::Heading { level, inlines } => {
                let hashes = "#".repeat(usize::from((*level).clamp(1, 6)));
                out.push(format!("{hashes} {}", render_inlines(inlines)));
            }
            Block::Paragraph(inlines) => out.push(render_inlines(inlines)),
            Block::CodeBlock { lang, code } => {
                out.push(format!("```{lang}\n{code}\n```"));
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
                lines.push(format!("| {} |", t.headers.join(" | ")));
                let sep: Vec<&str> = t.headers.iter().map(|_| "---").collect();
                lines.push(format!("| {} |", sep.join(" | ")));
                for row in &t.rows {
                    lines.push(format!("| {} |", row.join(" | ")));
                }
                out.push(lines.join("\n"));
            }
            Block::HorizontalRule => out.push("---".to_string()),
            Block::SectionBreak(dir) => out.push(format_section_comment(dir)),
            Block::Image { alt, src, .. } => out.push(format!("![{alt}]({src})")),
            Block::MathBlock(expr) => out.push(format!("$$\n{expr}\n$$")),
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

/// Parses inline Markdown spans, citations `[@key]`, inline math, and CriticMarkup.
#[must_use]
pub fn parse_inlines(input: &str) -> Vec<Inline> {
    let mut out = Vec::new();
    let mut plain = String::new();
    let mut pos = 0usize;

    let flush = |plain: &mut String, out: &mut Vec<Inline>| {
        if !plain.is_empty() {
            out.push(Inline::Text(std::mem::take(plain)));
        }
    };

    while pos < input.len() {
        let rest = &input[pos..];

        // CriticMarkup
        if let Some(b) = rest.strip_prefix("{++") {
            if let Some(end) = b.find("++}") {
                flush(&mut plain, &mut out);
                out.push(Inline::CriticInsert(b[..end].to_string()));
                pos += 3 + end + 3;
                continue;
            }
        }
        if let Some(b) = rest.strip_prefix("{--") {
            if let Some(end) = b.find("--}") {
                flush(&mut plain, &mut out);
                out.push(Inline::CriticDelete(b[..end].to_string()));
                pos += 3 + end + 3;
                continue;
            }
        }
        if let Some(b) = rest.strip_prefix("{~~") {
            if let Some(end) = b.find("~~}") {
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
        }
        if let Some(b) = rest.strip_prefix("{>>") {
            if let Some(end) = b.find("<<}") {
                flush(&mut plain, &mut out);
                out.push(Inline::CriticComment(b[..end].to_string()));
                pos += 3 + end + 3;
                continue;
            }
        }
        if let Some(b) = rest.strip_prefix("{==") {
            if let Some(end) = b.find("==}") {
                flush(&mut plain, &mut out);
                out.push(Inline::CriticHighlight(b[..end].to_string()));
                pos += 3 + end + 3;
                continue;
            }
        }

        // Bold **...**
        if let Some(b) = rest.strip_prefix("**") {
            if let Some(end) = b.find("**") {
                if end > 0 {
                    flush(&mut plain, &mut out);
                    out.push(Inline::Bold(b[..end].to_string()));
                    pos += 2 + end + 2;
                    continue;
                }
            }
        }

        // Strike ~~...~~
        if let Some(b) = rest.strip_prefix("~~") {
            if let Some(end) = b.find("~~") {
                if end > 0 {
                    flush(&mut plain, &mut out);
                    out.push(Inline::Strike(b[..end].to_string()));
                    pos += 2 + end + 2;
                    continue;
                }
            }
        }

        // Inline code `...`
        if let Some(b) = rest.strip_prefix('`') {
            if let Some(end) = b.find('`') {
                flush(&mut plain, &mut out);
                out.push(Inline::Code(b[..end].to_string()));
                pos += 1 + end + 1;
                continue;
            }
        }

        // Inline math $...$
        if let Some(b) = rest.strip_prefix('$') {
            if !b.starts_with('$') {
                if let Some(end) = b.find('$') {
                    if end > 0 && !b[..end].contains('\n') {
                        flush(&mut plain, &mut out);
                        out.push(Inline::Math(b[..end].to_string()));
                        pos += 1 + end + 1;
                        continue;
                    }
                }
            }
        }

        // Italic *...*
        if let Some(b) = rest.strip_prefix('*') {
            if !b.starts_with('*') && !b.starts_with(' ') {
                if let Some(end) = b.find('*') {
                    if end > 0 {
                        flush(&mut plain, &mut out);
                        out.push(Inline::Italic(b[..end].to_string()));
                        pos += 1 + end + 1;
                        continue;
                    }
                }
            }
        }

        // Citation [@key1; @key2] or Link [text](url)
        if let Some(b) = rest.strip_prefix('[') {
            if let Some(close_bracket) = b.find(']') {
                let inside = &b[..close_bracket];
                let after = &b[close_bracket + 1..];
                if inside.starts_with('@') {
                    let keys: Vec<String> = inside
                        .split(';')
                        .map(|s| s.trim().trim_start_matches('@').to_string())
                        .filter(|k| !k.is_empty())
                        .collect();
                    if !keys.is_empty() {
                        flush(&mut plain, &mut out);
                        out.push(Inline::Citation(keys));
                        pos += 1 + close_bracket + 1;
                        continue;
                    }
                } else if let Some(after_paren) = after.strip_prefix('(') {
                    if let Some(close_paren) = after_paren.find(')') {
                        flush(&mut plain, &mut out);
                        out.push(Inline::Link {
                            text: inside.to_string(),
                            url: after_paren[..close_paren].to_string(),
                        });
                        pos += 1 + close_bracket + 2 + close_paren + 1;
                        continue;
                    }
                }
            }
        }

        // Angle-bracket autolink <https://...>, <http://...>, <mailto:...>
        if let Some(b) = rest.strip_prefix('<') {
            if let Some(close_ang) = b.find('>') {
                let candidate = b[..close_ang].trim();
                let lower = candidate.to_ascii_lowercase();
                if (lower.starts_with("https://")
                    || lower.starts_with("http://")
                    || lower.starts_with("mailto:")
                    || lower.starts_with("ftp://"))
                    && !candidate.chars().any(char::is_whitespace)
                {
                    flush(&mut plain, &mut out);
                    let display = candidate
                        .strip_prefix("mailto:")
                        .unwrap_or(candidate)
                        .to_string();
                    out.push(Inline::Link {
                        text: display,
                        url: candidate.to_string(),
                    });
                    pos += 1 + close_ang + 1;
                    continue;
                }
            }
        }

        // Bare external URL autolink (https://... or http://...)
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

        let ch = rest.chars().next().unwrap();
        plain.push(ch);
        pos += ch.len_utf8();
    }

    flush(&mut plain, &mut out);
    out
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
    let trimmed = line.trim().trim_start_matches('|').trim_end_matches('|');
    trimmed.split('|').map(|c| c.trim().to_string()).collect()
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
}
