//! **Typeset Studio** & **Folio Canvas** — Lossless Markdown <-> LaTeX `.tex` converter.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory conversion guarding against `\end{verbatim}`/`\write18` breakout, sanitizing `\includegraphics` paths and `\label`/`\cite` keys, and preserving escaped `\$` currency vs inline math
//! - **Key Public APIs:** `markdown_to_latex`, `latex_to_markdown`, `latex_escape`
//!
//! Converts between `.md` and publication-grade `.tex` preserving Booktabs tables, citations, `pdflscape` landscape environments, CriticMarkup annotations, hyperlinks/cross-references, and `\frontmatter`/`\mainmatter`/`\pagenumbering` section directives.

use crate::ir::{
    Block, Inline, PageNumberFormat, SectionDirective, SectionOrientation, TocFieldKind,
};
use crate::markdown::{format_section_comment, parse_markdown};

/// Converts Markdown into clean publication LaTeX.
/// When `standalone` is true, wraps with a full preamble including `\usepackage{pdflscape}`
/// and `\usepackage{booktabs}`.
#[must_use]
pub fn markdown_to_latex(md: &str, standalone: bool) -> String {
    let doc = parse_markdown(md);
    let mut body = String::new();
    let mut in_landscape = false;

    for block in &doc.blocks {
        match block {
            Block::SectionBreak(dir) => {
                if let Some(orient) = dir.orientation {
                    match orient {
                        SectionOrientation::Landscape if !in_landscape => {
                            body.push_str("\\begin{landscape}\n\n");
                            in_landscape = true;
                        }
                        SectionOrientation::Portrait if in_landscape => {
                            body.push_str("\\end{landscape}\n\n");
                            in_landscape = false;
                        }
                        _ => {}
                    }
                }
                if let Some(fmt) = dir.page_number {
                    body.push_str(&format!(
                        "\\pagenumbering{{{}}}\n",
                        fmt.to_latex_numbering()
                    ));
                    if fmt == PageNumberFormat::None {
                        body.push_str("\\thispagestyle{empty}\n");
                    }
                } else if dir.different_first_page {
                    body.push_str("\\thispagestyle{empty}\n");
                }
                if let Some(start) = dir.page_start {
                    body.push_str(&format!("\\setcounter{{page}}{{{start}}}\n"));
                }
                if dir.page_number.is_some() || dir.page_start.is_some() || dir.different_first_page
                {
                    body.push('\n');
                }
            }
            Block::Heading { level, inlines } => {
                let cmd = match level {
                    1 => "section",
                    2 => "subsection",
                    3 => "subsubsection",
                    _ => "paragraph",
                };
                let (rendered, explicit_label) = heading_inlines_to_latex(inlines);
                body.push_str(&format!("\\{cmd}{{{rendered}}}"));
                if let Some(lbl) = explicit_label {
                    body.push_str(&format!("\\label{{{}}}", sanitize_latex_key(&lbl)));
                }
                body.push_str("\n\n");
            }
            Block::Paragraph(inlines) => {
                body.push_str(&inlines_to_latex(inlines));
                body.push_str("\n\n");
            }
            Block::BlockQuote(inlines) => {
                body.push_str("\\begin{quote}\n");
                body.push_str(&inlines_to_latex(inlines));
                body.push_str("\n\\end{quote}\n\n");
            }
            Block::CodeBlock { code, .. } => {
                // Guard against `\end{verbatim}` breakout / `\write18` injection by switching to
                // `lstlisting` and neutralizing any nested `\end{lstlisting}` terminator.
                if code.contains("\\end{verbatim}") {
                    let safe_code = code.replace("\\end{lstlisting}", "\\end{lstlist\\-ing}");
                    body.push_str("\\begin{lstlisting}\n");
                    body.push_str(&safe_code);
                    body.push_str("\n\\end{lstlisting}\n\n");
                } else {
                    body.push_str("\\begin{verbatim}\n");
                    body.push_str(code);
                    body.push_str("\n\\end{verbatim}\n\n");
                }
            }
            Block::MathBlock(expr) => {
                body.push_str("\\[\n");
                body.push_str(&sanitize_latex_math(expr));
                body.push_str("\n\\]\n\n");
            }
            Block::List { ordered, items } => {
                let env = if *ordered { "enumerate" } else { "itemize" };
                body.push_str(&format!("\\begin{{{env}}}\n"));
                for item in items {
                    body.push_str(&format!("  \\item {}\n", inlines_to_latex(item)));
                }
                body.push_str(&format!("\\end{{{env}}}\n\n"));
            }
            Block::Table(table) => {
                let cols = "l".repeat(table.headers.len().max(1));
                body.push_str("\\begin{table}[htbp]\n\\centering\n");
                if let Some(cap) = &table.caption {
                    if let Some(short) = &table.short_caption {
                        body.push_str(&format!(
                            "\\caption[{}]{{{}}}\n",
                            escape_latex_opt_brackets(&latex_escape(short)),
                            latex_escape(cap)
                        ));
                    } else {
                        body.push_str(&format!("\\caption{{{}}}\n", latex_escape(cap)));
                    }
                }
                body.push_str(&format!("\\begin{{tabular}}{{{cols}}}\n\\toprule\n"));
                let hdr: Vec<String> = table.headers.iter().map(|h| latex_escape(h)).collect();
                body.push_str(&format!("{} \\\\\n\\midrule\n", hdr.join(" & ")));
                for row in &table.rows {
                    let cells: Vec<String> = row.iter().map(|c| latex_escape(c)).collect();
                    body.push_str(&format!("{} \\\\\n", cells.join(" & ")));
                }
                body.push_str("\\bottomrule\n\\end{tabular}\n\\end{table}\n\n");
            }
            Block::Image {
                alt,
                src,
                short_caption,
                ..
            } => {
                let trimmed_src = src.trim();
                body.push_str("\\begin{figure}[htbp]\n\\centering\n");
                if trimmed_src.to_ascii_lowercase().starts_with("data:") {
                    body.push_str("% Inline data URI omitted from \\includegraphics\n");
                } else {
                    let safe_path = sanitize_includegraphics_path(trimmed_src);
                    if safe_path
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/'))
                    {
                        body.push_str(&format!(
                            "\\includegraphics[width=0.9\\linewidth]{{{safe_path}}}\n"
                        ));
                    } else {
                        body.push_str(&format!(
                            "\\includegraphics[width=0.9\\linewidth]{{\\detokenize{{{safe_path}}}}}\n"
                        ));
                    }
                }
                if !alt.is_empty() {
                    if let Some(short) = short_caption {
                        body.push_str(&format!(
                            "\\caption[{}]{{{}}}\n",
                            escape_latex_opt_brackets(&latex_escape(short)),
                            latex_escape(alt)
                        ));
                    } else {
                        body.push_str(&format!("\\caption{{{}}}\n", latex_escape(alt)));
                    }
                }
                body.push_str("\\end{figure}\n\n");
            }
            Block::HorizontalRule => {
                body.push_str("\\noindent\\rule{\\linewidth}{0.4pt}\n\n");
            }
            Block::TocField(kind) => {
                let cmd = match kind {
                    TocFieldKind::TableOfContents => "\\tableofcontents",
                    TocFieldKind::ListOfFigures => "\\listoffigures",
                    TocFieldKind::ListOfTables => "\\listoftables",
                };
                body.push_str(cmd);
                body.push_str("\n\n");
            }
        }
    }

    if in_landscape {
        body.push_str("\\end{landscape}\n");
    }

    if !standalone {
        return body;
    }

    let mut out = String::new();
    out.push_str("\\documentclass[11pt,a4paper]{article}\n");
    out.push_str("\\usepackage[utf8]{inputenc}\n");
    out.push_str("\\usepackage[T1]{fontenc}\n");
    out.push_str("\\usepackage{booktabs}\n");
    out.push_str("\\usepackage{pdflscape}\n");
    out.push_str("\\usepackage{graphicx}\n");
    out.push_str("\\usepackage{amsmath}\n");
    out.push_str("\\usepackage{listings}\n");
    out.push_str("\\usepackage[normalem]{ulem}\n");
    out.push_str("\\usepackage{hyperref}\n");
    out.push_str(&format!("\\title{{{}}}\n", latex_escape(&doc.title)));
    if !doc.author.is_empty() {
        out.push_str(&format!("\\author{{{}}}\n", latex_escape(&doc.author)));
    }
    if !doc.date.is_empty() {
        out.push_str(&format!("\\date{{{}}}\n", latex_escape(&doc.date)));
    }
    out.push_str("\\begin{document}\n");
    out.push_str(&body);
    out.push_str("\\end{document}\n");
    out
}

/// Converts LaTeX back into Markdown, preserving headings, labels, bold/italic/code, citations,
/// Booktabs tables, figures, quotes, math, landscape sections, and
/// `\frontmatter`/`\mainmatter`/`\pagenumbering`/`\setcounter{page}`!
#[must_use]
pub fn latex_to_markdown(tex: &str) -> String {
    let body = if let Some(start) = tex.find("\\begin{document}") {
        let after = &tex[start + "\\begin{document}".len()..];
        if let Some(end) = after.find("\\end{document}") {
            &after[..end]
        } else {
            after
        }
    } else {
        tex
    };

    // Treat bare `\r` as TeX end-of-line identically to `\n` and `\r\n`.
    let normalized_body = body.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized_body.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = strip_latex_line_comment(lines[i]).trim().to_string();
        if trimmed.is_empty()
            || trimmed == "\\maketitle"
            || trimmed.starts_with("\\begin{table}")
            || trimmed == "\\end{table}"
            || trimmed == "\\centering"
            || trimmed == "\\begin{refsegment}"
            || trimmed == "\\end{refsegment}"
        {
            i += 1;
            continue;
        }

        // \frontmatter / \mainmatter
        if trimmed == "\\frontmatter" {
            let dir = SectionDirective {
                orientation: None,
                page_number: Some(PageNumberFormat::LowerRoman),
                page_start: Some(1),
                different_first_page: false,
            };
            out.push(format_section_comment(&dir));
            i += 1;
            continue;
        }
        if trimmed == "\\mainmatter" {
            let dir = SectionDirective {
                orientation: None,
                page_number: Some(PageNumberFormat::Decimal),
                page_start: Some(1),
                different_first_page: false,
            };
            out.push(format_section_comment(&dir));
            i += 1;
            continue;
        }

        // \pagenumbering{...} optionally followed by \setcounter{page}{N} or \thispagestyle{empty}
        if let Some((arg, _)) = extract_braced_cmd_with_rest(&trimmed, "\\pagenumbering") {
            let fmt = PageNumberFormat::parse_token(&arg).unwrap_or(PageNumberFormat::Decimal);
            let mut dir = SectionDirective {
                orientation: None,
                page_number: Some(fmt),
                page_start: None,
                different_first_page: fmt == PageNumberFormat::None,
            };
            i += 1;
            while i < lines.len() {
                let nxt = lines[i].trim();
                if nxt == "\\thispagestyle{empty}" {
                    dir.different_first_page = true;
                    i += 1;
                } else if let Some(n) = extract_setcounter_page(nxt) {
                    dir.page_start = Some(n);
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(format_section_comment(&dir));
            continue;
        }

        // Standalone \setcounter{page}{N}
        if let Some(n) = extract_setcounter_page(&trimmed) {
            let dir = SectionDirective {
                orientation: None,
                page_number: Some(PageNumberFormat::Decimal),
                page_start: Some(n),
                different_first_page: false,
            };
            out.push(format_section_comment(&dir));
            i += 1;
            continue;
        }

        if trimmed == "\\thispagestyle{empty}" {
            let dir = SectionDirective {
                orientation: None,
                page_number: None,
                page_start: None,
                different_first_page: true,
            };
            out.push(format_section_comment(&dir));
            i += 1;
            continue;
        }

        // Landscape environment
        if trimmed == "\\begin{landscape}" {
            out.push("<!-- section:landscape -->".to_string());
            i += 1;
            continue;
        }
        if trimmed == "\\end{landscape}" {
            out.push("<!-- section:portrait -->".to_string());
            i += 1;
            continue;
        }

        // Verbatim / lstlisting code block
        if trimmed == "\\begin{verbatim}" || trimmed.starts_with("\\begin{lstlisting}") {
            let end_tok = if trimmed == "\\begin{verbatim}" {
                "\\end{verbatim}"
            } else {
                "\\end{lstlisting}"
            };
            i += 1;
            let mut code = Vec::new();
            while i < lines.len() && lines[i].trim() != end_tok {
                code.push(lines[i]);
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            out.push(format!("```\n{}\n```", code.join("\n")));
            continue;
        }

        // Display math \[ ... \] or \begin{equation}...\end{equation}
        if trimmed == "\\[" || (trimmed.starts_with("\\[") && !trimmed.contains("\\]")) {
            let mut math = Vec::new();
            let first = trimmed.trim_start_matches("\\[").trim();
            if !first.is_empty() {
                math.push(first.to_string());
            }
            i += 1;
            while i < lines.len() && !lines[i].trim().ends_with("\\]") {
                math.push(lines[i].to_string());
                i += 1;
            }
            if i < lines.len() {
                let last = lines[i].trim().trim_end_matches("\\]").trim();
                if !last.is_empty() {
                    math.push(last.to_string());
                }
                i += 1;
            }
            out.push(format!("$$\n{}\n$$", math.join("\n")));
            continue;
        }
        if trimmed.starts_with("\\[") && trimmed.ends_with("\\]") && trimmed.len() >= 4 {
            let inner = trimmed[2..trimmed.len() - 2].trim();
            out.push(format!("$$\n{inner}\n$$"));
            i += 1;
            continue;
        }
        if trimmed.starts_with("\\begin{equation") || trimmed.starts_with("\\begin{align") {
            let env = if trimmed.starts_with("\\begin{equation*}") {
                "equation*"
            } else if trimmed.starts_with("\\begin{equation}") {
                "equation"
            } else if trimmed.starts_with("\\begin{align*}") {
                "align*"
            } else {
                "align"
            };
            let end_tok = format!("\\end{{{env}}}");
            i += 1;
            let mut math = Vec::new();
            while i < lines.len() && lines[i].trim() != end_tok {
                let l = lines[i].trim();
                if !l.starts_with("\\label{") {
                    math.push(lines[i]);
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            out.push(format!("$$\n{}\n$$", math.join("\n").trim()));
            continue;
        }

        // Blockquote
        if trimmed == "\\begin{quote}" {
            i += 1;
            let mut q = Vec::new();
            while i < lines.len() && lines[i].trim() != "\\end{quote}" {
                let l = lines[i].trim();
                if !l.is_empty() {
                    q.push(convert_inline_latex(l));
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            if !q.is_empty() {
                out.push(format!("> {}", q.join(" ")));
            }
            continue;
        }

        // Figure environment
        if trimmed.starts_with("\\begin{figure}") {
            i += 1;
            let mut img_src = String::new();
            let mut caption = String::new();
            while i < lines.len() && lines[i].trim() != "\\end{figure}" {
                let l = lines[i].trim();
                if let Some(pos_inc) = l.find("\\includegraphics") {
                    let after = &l[pos_inc + "\\includegraphics".len()..];
                    let after_opt = skip_optional_brackets(after);
                    if let Some((path, _)) = read_balanced_braces(after_opt, 0) {
                        img_src = path.trim().to_string();
                    }
                }
                if let Some(pos_cap) = l.find("\\caption") {
                    let after = &l[pos_cap + "\\caption".len()..];
                    let after_opt = skip_optional_brackets(after);
                    if let Some((cap, _)) = read_balanced_braces(after_opt, 0) {
                        caption = convert_inline_latex(cap.trim());
                    }
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            if !img_src.is_empty() || !caption.is_empty() {
                out.push(format!("![{caption}]({img_src})"));
            }
            continue;
        }

        // Tabular / tabularx / longtable -> GFM Pipe Table
        if trimmed.starts_with("\\begin{tabular") || trimmed.starts_with("\\begin{longtable") {
            let end_prefix = if trimmed.starts_with("\\begin{longtable") {
                "\\end{longtable"
            } else if trimmed.starts_with("\\begin{tabularx") {
                "\\end{tabularx"
            } else {
                "\\end{tabular"
            };
            i += 1;
            let mut rows: Vec<Vec<String>> = Vec::new();
            while i < lines.len() && !lines[i].trim().starts_with(end_prefix) {
                let row_line = strip_latex_line_comment(lines[i]).trim().to_string();
                if matches!(
                    row_line.as_str(),
                    "\\toprule"
                        | "\\midrule"
                        | "\\bottomrule"
                        | "\\hline"
                        | "\\endfirsthead"
                        | "\\endhead"
                        | "\\endfoot"
                        | "\\endlastfoot"
                        | ""
                ) {
                    i += 1;
                    continue;
                }
                let cleaned = row_line.trim_end_matches("\\\\").trim();
                let raw_cells = split_unescaped_ampersands(cleaned);
                if raw_cells.len() > 1 {
                    let cells: Vec<String> = raw_cells
                        .into_iter()
                        .map(|c| convert_inline_latex(c.trim()).replace('|', "\\|"))
                        .collect();
                    rows.push(cells);
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            if !rows.is_empty() {
                let header = &rows[0];
                let mut md_tbl = Vec::new();
                md_tbl.push(format!("| {} |", header.join(" | ")));
                let sep: Vec<&str> = header.iter().map(|_| "---").collect();
                md_tbl.push(format!("| {} |", sep.join(" | ")));
                for r in rows.iter().skip(1) {
                    md_tbl.push(format!("| {} |", r.join(" | ")));
                }
                out.push(md_tbl.join("\n"));
            }
            continue;
        }

        // Lists
        if trimmed.starts_with("\\begin{itemize}") || trimmed.starts_with("\\begin{enumerate}") {
            let ordered = trimmed.starts_with("\\begin{enumerate}");
            let end_tok = if ordered {
                "\\end{enumerate}"
            } else {
                "\\end{itemize}"
            };
            i += 1;
            let mut items = Vec::new();
            let mut idx = 1usize;
            while i < lines.len() && lines[i].trim() != end_tok {
                let l = lines[i].trim();
                if let Some(rest) = l.strip_prefix("\\item") {
                    let text = convert_inline_latex(rest.trim());
                    if ordered {
                        items.push(format!("{idx}. {text}"));
                        idx += 1;
                    } else {
                        items.push(format!("- {text}"));
                    }
                }
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            if !items.is_empty() {
                out.push(items.join("\n"));
            }
            continue;
        }

        // Headings (with optional trailing `\label{...}` on same or next line)
        if let Some((prefix, h, rest_after)) = extract_heading_cmd(&trimmed) {
            let mut label = extract_label_from_str(rest_after);
            if label.is_none() && i + 1 < lines.len() {
                if let Some((lbl, _)) = extract_braced_cmd_with_rest(lines[i + 1].trim(), "\\label")
                {
                    label = Some(lbl);
                    i += 1;
                }
            }
            let title = convert_inline_latex(&h);
            if let Some(lbl) = label {
                out.push(format!("{prefix} {title} {{#{lbl}}}"));
            } else {
                out.push(format!("{prefix} {title}"));
            }
            i += 1;
            continue;
        }

        // Standalone \label{...} line skipped
        if extract_braced_cmd_with_rest(&trimmed, "\\label").is_some() {
            i += 1;
            continue;
        }

        out.push(convert_inline_latex(&trimmed));
        i += 1;
    }

    out.join("\n\n") + "\n"
}

fn extract_heading_cmd(line: &str) -> Option<(&'static str, String, &str)> {
    for (cmd, hashes) in [
        ("\\chapter*", "#"),
        ("\\chapter", "#"),
        ("\\section*", "#"),
        ("\\section", "#"),
        ("\\subsection*", "##"),
        ("\\subsection", "##"),
        ("\\subsubsection*", "###"),
        ("\\subsubsection", "###"),
        ("\\paragraph*", "####"),
        ("\\paragraph", "####"),
    ] {
        if let Some((arg, rest)) = extract_braced_cmd_with_rest(line, cmd) {
            return Some((hashes, arg, rest));
        }
    }
    None
}

fn extract_label_from_str(s: &str) -> Option<String> {
    let pos = s.find("\\label{")?;
    read_balanced_braces(s, pos + "\\label".len()).map(|(lbl, _)| lbl.trim().to_string())
}

fn skip_optional_brackets(s: &str) -> &str {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('[') {
        let mut depth = 1usize;
        let mut escaped = false;
        for (idx, ch) in rest.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            match ch {
                '\\' => escaped = true,
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        return rest[idx + 1..].trim_start();
                    }
                }
                _ => {}
            }
        }
    }
    t
}

fn strip_latex_line_comment(line: &str) -> String {
    // Treat both `\n` and bare `\r` as TeX EOL when stripping `%` comments.
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if escaped {
            out.push('\\');
            out.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '%' {
            while let Some(c) = chars.next() {
                if c == '\r' {
                    if chars.peek() == Some(&'\n') {
                        chars.next();
                    }
                    out.push('\n');
                    break;
                }
                if c == '\n' {
                    out.push('\n');
                    break;
                }
            }
            continue;
        }
        out.push(ch);
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn split_unescaped_ampersands(line: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in line.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '&' {
            parts.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);
    parts
}

fn sanitize_latex_key(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ':' | '.' | '/'))
        .collect()
}

fn sanitize_includegraphics_path(raw: &str) -> String {
    // Strip control bytes and TeX grouping/command/caret-hex characters so image paths cannot inject TeX macros.
    raw.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '{' | '}' | '\\' | '%' | '#' | '^'))
        .collect()
}

fn escape_latex_opt_brackets(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '[' => out.push_str("{[}"),
            ']' => out.push_str("{]}"),
            c => out.push(c),
        }
    }
    out
}

fn inlines_to_latex(inlines: &[Inline]) -> String {
    let mut out = String::new();
    for inl in inlines {
        match inl {
            Inline::Text(s) => out.push_str(&latex_escape(s)),
            Inline::Bold(s) => out.push_str(&format!("\\textbf{{{}}}", latex_escape(s))),
            Inline::Italic(s) => out.push_str(&format!("\\textit{{{}}}", latex_escape(s))),
            Inline::Code(s) => out.push_str(&format!("\\texttt{{{}}}", latex_escape(s))),
            Inline::Strike(s) => out.push_str(&format!("\\sout{{{}}}", latex_escape(s))),
            Inline::Subscript(s) => {
                out.push_str(&format!("\\textsubscript{{{}}}", latex_escape(s)))
            }
            Inline::Superscript(s) => {
                out.push_str(&format!("\\textsuperscript{{{}}}", latex_escape(s)))
            }
            Inline::Link { text, url } => {
                let trimmed = url.trim();
                if let Some(anchor) = trimmed.strip_prefix('#') {
                    out.push_str(&format!(
                        "\\hyperref[{}]{{{}}}",
                        escape_latex_opt_brackets(&latex_url_escape(anchor)),
                        latex_escape(text)
                    ));
                } else if trimmed == text.trim() {
                    out.push_str(&format!("\\url{{{}}}", latex_url_escape(trimmed)));
                } else {
                    out.push_str(&format!(
                        "\\href{{{}}}{{{}}}",
                        latex_url_escape(trimmed),
                        latex_escape(text)
                    ));
                }
            }
            Inline::Citation(keys) => {
                let clean: Vec<String> = keys
                    .iter()
                    .map(|k| sanitize_latex_key(k))
                    .filter(|k| !k.is_empty())
                    .collect();
                if !clean.is_empty() {
                    out.push_str(&format!("\\cite{{{}}}", clean.join(",")));
                }
            }
            Inline::Math(m) => out.push_str(&format!("${}$", sanitize_latex_math(m))),
            Inline::CriticInsert(s) => out.push_str(&format!("\\underline{{{}}}", latex_escape(s))),
            Inline::CriticDelete(s) => out.push_str(&format!("\\sout{{{}}}", latex_escape(s))),
            Inline::CriticSub { old, new } => out.push_str(&format!(
                "\\sout{{{}}}\\underline{{{}}}",
                latex_escape(old),
                latex_escape(new)
            )),
            Inline::CriticComment(s) => {
                out.push_str(&format!("\\marginpar{{{}}}", latex_escape(s)))
            }
            Inline::CriticHighlight(s) => out.push_str(&format!("\\emph{{{}}}", latex_escape(s))),
        }
    }
    out
}

/// Strips TeX `%` comments (treating `\r\n`, `\n`, and bare `\r` as TeX EOL) and all ASCII
/// whitespace so comment-split env names (e.g. `in%\rput`, `min%\nted`) are faithfully reassembled.
fn strip_tex_comments_and_ws(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            if !b.is_ascii_whitespace() {
                out.push('\\');
                let ch = input[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            } else {
                i += 1;
            }
            escaped = false;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'%' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'\r' {
                i += 1;
                if i < bytes.len() && bytes[i] == b'\n' {
                    i += 1;
                }
            } else if i < bytes.len() && bytes[i] == b'\n' {
                i += 1;
            }
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    if escaped {
        out.push('\\');
    }
    out
}

/// Skips TeX whitespace and `%...(\r\n|\n|\r)` comments starting at `start`.
fn skip_tex_ws_and_comments(s: &str, mut pos: usize) -> usize {
    let bytes = s.as_bytes();
    while pos < bytes.len() {
        if bytes[pos].is_ascii_whitespace() {
            pos += 1;
        } else if bytes[pos] == b'%' {
            pos += 1;
            while pos < bytes.len() && bytes[pos] != b'\n' && bytes[pos] != b'\r' {
                pos += 1;
            }
            if pos < bytes.len() && bytes[pos] == b'\r' {
                pos += 1;
                if pos < bytes.len() && bytes[pos] == b'\n' {
                    pos += 1;
                }
            } else if pos < bytes.len() && bytes[pos] == b'\n' {
                pos += 1;
            }
        } else {
            break;
        }
    }
    pos
}

/// Reads a balanced `{...}` group while respecting `%...(\r\n|\n|\r)` comments and `\` escapes.
fn read_tex_braced_arg_comment_aware(s: &str, open_pos: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(open_pos) != Some(&b'{') {
        return None;
    }
    let start = open_pos + 1;
    let mut i = start;
    let mut depth = 1usize;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += s[i..].chars().next().map_or(1, char::len_utf8);
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'%' {
            i += 1;
            while i < bytes.len() && bytes[i] != b'\n' && bytes[i] != b'\r' {
                i += 1;
            }
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some((s[start..i].to_string(), i + 1));
            }
        }
        i += s[i..].chars().next().map_or(1, char::len_utf8);
    }
    None
}

fn is_expl3_colon_cmd(raw_cmd: &str) -> bool {
    let Some((lhs, rhs)) = raw_cmd.split_once(':') else {
        return false;
    };
    if lhs.is_empty() {
        return false;
    }
    // Any underscore-containing expl3 signature (`foo_bar:Nn`, `__sys_shell:n`, `scan_stop:`) is expl3.
    if lhs.contains('_') {
        return true;
    }
    // Short kernel expl3 primitives (`\use:c`, `\use:n`, `\exp:w`, etc.) with ASCII arg-spec letters.
    if !rhs.is_empty() && rhs.bytes().all(|b| b.is_ascii_alphabetic()) {
        let base = lhs.trim_start_matches('@').to_ascii_lowercase();
        return matches!(
            base.as_str(),
            "use"
                | "exp"
                | "cs"
                | "tl"
                | "str"
                | "int"
                | "fp"
                | "dim"
                | "skip"
                | "box"
                | "clist"
                | "seq"
                | "prop"
                | "flag"
                | "regex"
                | "file"
                | "iow"
                | "ior"
                | "sys"
                | "lua"
                | "tex"
                | "token"
                | "char"
                | "cctab"
                | "group"
                | "prg"
                | "bool"
                | "msg"
                | "kernel"
                | "scan"
                | "peek"
                | "keys"
                | "mode"
                | "pdf"
                | "l3"
        );
    }
    false
}

fn is_dangerous_tex_cmd(raw_cmd: &str) -> bool {
    if is_expl3_colon_cmd(raw_cmd) {
        return true;
    }
    let stripped = raw_cmd.trim_start_matches(['@', '_']).to_ascii_lowercase();
    matches!(
        stripped.as_str(),
        "write"
            | "write18"
            | "immediate"
            | "openin"
            | "openout"
            | "closein"
            | "closeout"
            | "newwrite"
            | "newread"
            | "input"
            | "include"
            | "includeonly"
            | "inputiffileexists"
            | "iffileexists"
            | "import"
            | "subimport"
            | "includefrom"
            | "subfile"
            | "includepdf"
            | "includepdfmerge"
            | "includestandalone"
            | "externaldocument"
            | "catcode"
            | "directlua"
            | "latelua"
            | "luaexec"
            | "luafunction"
            | "luabytecode"
            | "luabytecodecall"
            | "luadef"
            | "luaescapestring"
            | "luadirect"
            | "special"
            | "readline"
            | "read"
            | "newhelp"
            | "csname"
            | "endcsname"
            | "expandafter"
            | "noexpand"
            | "usename"
            | "expandargs"
            | "csuse"
            | "csdef"
            | "csgdef"
            | "csedef"
            | "csxdef"
            | "cslet"
            | "letcs"
            | "csletcs"
            | "undef"
            | "csundef"
            | "def"
            | "edef"
            | "xdef"
            | "gdef"
            | "let"
            | "futurelet"
            | "toks"
            | "newcommand"
            | "renewcommand"
            | "providecommand"
            | "newenvironment"
            | "renewenvironment"
            | "newenvironmentcopy"
            | "renewenvironmentcopy"
            | "declareenvironmentcopy"
            | "shellescape"
            | "pdfshellescape"
            | "pdffilesize"
            | "pdffiledump"
            | "pdfmdfivesum"
            | "pdffilemoddate"
            | "pdfextension"
            | "pdffeedback"
            | "pdfannot"
            | "pdfcatalog"
            | "pdfstartlink"
            | "pdfendlink"
            | "pdfnames"
            | "pdfliteral"
            | "pdftrailer"
            | "pdfximage"
            | "pdfrefximage"
            | "pdfxform"
            | "pdfrefxform"
            | "pdfinfo"
            | "pdfpageattr"
            | "pdfpagesattr"
            | "pdfpageresources"
            | "pdfoutline"
            | "pdfdest"
            | "pdfthread"
            | "usepackage"
            | "requirepackage"
            | "requirepackagewithoptions"
            | "documentclass"
            | "loadclass"
            | "loadclasswithoptions"
            | "catchfiledef"
            | "catchfileedef"
            | "catchfilebetweentags"
            | "providesexplfile"
            | "providesexplpackage"
            | "providesexplclass"
            | "explsyntaxon"
            | "explsyntaxoff"
            | "makeatletter"
            | "verbatiminput"
            | "bverbatiminput"
            | "lverbatiminput"
            | "verbatimtabinput"
            | "verbatimwrite"
            | "lstinputlisting"
            | "listinginput"
            | "tcbinputlisting"
            | "tcblisting"
            | "tcboutputlisting"
            | "tcbuselibrary"
            | "tcbset"
            | "usetikzlibrary"
            | "usepgfplotslibrary"
            | "tikzset"
            | "pgfplotsset"
            | "pgfkeys"
            | "pgfqkeys"
            | "pgfplotstableread"
            | "pgfplotstabletypeset"
            | "pgfplotstablesave"
            | "embedfile"
            | "attachfile"
            | "textattachfile"
            | "dtlloaddb"
            | "dtlloadrawdb"
            | "csvreader"
            | "csvautotabular"
            | "csvautobooktabular"
            | "csvloop"
            | "executemetadata"
            | "atbegindocument"
            | "everypar"
            | "everymath"
            | "everydisplay"
            | "everyeof"
            | "output"
            | "scantokens"
            | "pdfprimitive"
            | "sys_shell_now"
            | "sys_get_shell"
            | "iow_open"
            | "iow_now"
            | "iow_close"
            | "ior_open"
            | "ior_close"
            | "ior_get"
            | "file_input"
    )
}

fn is_dangerous_latex_env(raw_env: &str) -> bool {
    let clean = strip_tex_comments_and_ws(raw_env);
    if clean.is_empty() {
        return false;
    }
    // Block ANY LaTeX2e internal `@`-macro or expl3 `:` command launched via `\begin{...}` / `\end{...}`.
    if clean.contains('@') || clean.contains(':') {
        return true;
    }
    let base = clean.trim_end_matches('*').to_ascii_lowercase();
    if matches!(
        base.as_str(),
        "filecontents"
            | "filecontentsdef"
            | "filecontentsdefmacro"
            | "verbatimout"
            | "verbatimwrite"
            | "minted"
            | "luacode"
            | "pycode"
            | "pyverbatim"
            | "pyconsole"
            | "pyblock"
            | "bashful"
            | "gnuplot"
            | "asy"
            | "asydef"
            | "sageblock"
            | "sagesilent"
            | "sagecommandline"
            | "perlcode"
            | "rchunk"
            | "knitr"
            | "tcblisting"
            | "tcboutputlisting"
    ) {
        return true;
    }
    is_dangerous_tex_cmd(&clean) || is_dangerous_tex_cmd(&base)
}

fn is_dangerous_pass_options_call(expr: &str, after_cmd: usize) -> bool {
    let p1 = skip_tex_ws_and_comments(expr, after_cmd);
    let Some((raw_opts, after_opts)) = read_tex_braced_arg_comment_aware(expr, p1) else {
        return true;
    };
    let p2 = skip_tex_ws_and_comments(expr, after_opts);
    let Some((raw_pkg, _)) = read_tex_braced_arg_comment_aware(expr, p2) else {
        return true;
    };
    let opts = strip_tex_comments_and_ws(&raw_opts).to_ascii_lowercase();
    let pkg = strip_tex_comments_and_ws(&raw_pkg).to_ascii_lowercase();

    const DANGEROUS_OPTS: &[&str] = &[
        "minted",
        "all",
        "shell",
        "shell-escape",
        "shellescape",
        "escape",
        "external",
        "externalize",
        "write18",
        "lua",
        "python",
        "pythontex",
        "pyluatex",
        "bash",
        "gnuplot",
        "asy",
        "sage",
        "finalizecache",
        "frozencache",
        "systemcall",
        "system call",
        "listing",
        ".code",
        "pdfliteral",
        "tcblisting",
    ];
    if opts.split(',').any(|tok| {
        let key = tok.split('=').next().unwrap_or(tok);
        DANGEROUS_OPTS.iter().any(|d| key == *d || tok.contains(*d))
    }) {
        return true;
    }

    const DANGEROUS_PKGS: &[&str] = &[
        "minted",
        "tcolorbox",
        "svg",
        "shellesc",
        "luacode",
        "pythontex",
        "pyluatex",
        "bashful",
        "gnuplottex",
        "asymptote",
        "sagetex",
        "perltex",
        "texosquery",
        "catchfile",
        "filecontents",
        "pgf",
        "pgfkeys",
        "tikz",
        "pgfplots",
        "standalone",
        "pdfpages",
        "embedfile",
        "attachfile",
    ];
    DANGEROUS_PKGS.iter().any(|p| pkg == *p)
}

/// Scans an optional expl3 command name `[A-Za-z@_]+(:[A-Za-z]*)?` starting at `name_start`.
fn scan_expl3_cmd_end(bytes: &[u8], name_start: usize) -> usize {
    let mut j = name_start;
    while j < bytes.len()
        && (bytes[j].is_ascii_alphabetic() || bytes[j] == b'@' || bytes[j] == b'_')
    {
        j += 1;
    }
    if j > name_start && j < bytes.len() && bytes[j] == b':' {
        j += 1;
        while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
            j += 1;
        }
    }
    j
}

/// Neutralizes dangerous TeX/Lua/expl3 execution, macro-definition, `\begin{<primitive>}`
/// environment launchers, `\PassOptionsToPackage` dangerous options, and file-I/O primitives
/// plus TeX `^^` caret/hex escapes inside raw LaTeX math expressions (`Inline::Math` and
/// `Block::MathBlock`) while preserving standard math macros.
fn sanitize_latex_math(expr: &str) -> String {
    let normalized = expr.replace("\r\n", "\n").replace('\r', "\n");
    let expr = normalized.as_str();
    let bytes = expr.as_bytes();
    let mut out = String::with_capacity(expr.len());
    let mut i = 0usize;

    let should_neutralize_at = |name_start: usize| -> Option<usize> {
        let mut j_std = name_start;
        while j_std < bytes.len() && (bytes[j_std].is_ascii_alphabetic() || bytes[j_std] == b'@') {
            j_std += 1;
        }
        let j_expl3 = scan_expl3_cmd_end(bytes, name_start);

        if j_expl3 > j_std && is_dangerous_tex_cmd(&expr[name_start..j_expl3]) {
            return Some(j_expl3);
        }
        if j_std > name_start {
            let cmd = &expr[name_start..j_std];
            if is_dangerous_tex_cmd(cmd) {
                return Some(j_std);
            }
            let cmd_lower = cmd.to_ascii_lowercase();
            if matches!(cmd_lower.as_str(), "begin" | "end") {
                let arg_pos = skip_tex_ws_and_comments(expr, j_std);
                if let Some((env_raw, _)) = read_tex_braced_arg_comment_aware(expr, arg_pos) {
                    if is_dangerous_latex_env(&env_raw) {
                        return Some(j_std);
                    }
                }
            } else if matches!(
                cmd_lower.as_str(),
                "passoptionstopackage" | "passoptionstoclass"
            ) && is_dangerous_pass_options_call(expr, j_std)
            {
                return Some(j_std);
            }
        }
        None
    };

    while i < bytes.len() {
        // Unconditionally neutralize TeX `^^` hex/caret sequences (including `^^^` / `^^^^`).
        if bytes[i] == b'^' && i + 1 < bytes.len() && bytes[i + 1] == b'^' {
            while i < bytes.len() && bytes[i] == b'^' {
                out.push_str("\\textasciicircum{}");
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'\\' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                out.push_str("\\\\");
                if should_neutralize_at(i + 2).is_some() {
                    out.push(' ');
                }
                i += 2;
                continue;
            }
            let name_start = i + 1;
            if let Some(end) = should_neutralize_at(name_start) {
                out.push_str("\\backslash{}");
                out.push_str(&expr[name_start..end]);
                i = end;
                continue;
            }
            let mut j_std = name_start;
            while j_std < bytes.len()
                && (bytes[j_std].is_ascii_alphabetic() || bytes[j_std] == b'@')
            {
                j_std += 1;
            }
            if j_std > name_start {
                out.push_str(&expr[i..j_std]);
                i = j_std;
                continue;
            }
        }
        let ch = expr[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Escapes special LaTeX characters safely.
#[must_use]
pub fn latex_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\textbackslash{}"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '$' => out.push_str("\\$"),
            '&' => out.push_str("\\&"),
            '#' => out.push_str("\\#"),
            '_' => out.push_str("\\_"),
            '%' => out.push_str("\\%"),
            '^' => out.push_str("\\textasciicircum{}"),
            '~' => out.push_str("\\textasciitilde{}"),
            '`' => out.push_str("\\textasciigrave{}"),
            c => out.push(c),
        }
    }
    out
}

fn extract_braced_cmd_with_rest<'a>(line: &'a str, cmd: &str) -> Option<(String, &'a str)> {
    let rest = line.strip_prefix(cmd)?;
    let rest = skip_optional_brackets(rest);
    let (arg, end) = read_balanced_braces(rest, 0)?;
    Some((arg, &rest[end..]))
}

fn extract_setcounter_page(line: &str) -> Option<u32> {
    let rest = line.strip_prefix("\\setcounter{page}{")?;
    let end = rest.find('}')?;
    rest[..end].trim().parse::<u32>().ok()
}

pub(crate) fn convert_inline_latex(input: &str) -> String {
    let mut s = input.to_string();
    s = replace_href(&s);
    s = replace_hyperref(&s);
    s = replace_url_cmd(&s, "\\url");
    s = replace_url_cmd(&s, "\\nolinkurl");
    s = replace_ref_cmds(&s);
    s = replace_cmd_with_wrap(&s, "\\textbf", "**", "**");
    s = replace_cmd_with_wrap(&s, "\\textit", "*", "*");
    s = replace_cmd_with_wrap(&s, "\\emph", "*", "*");
    s = replace_cmd_with_wrap(&s, "\\texttt", "`", "`");
    s = replace_cmd_with_wrap(&s, "\\code", "`", "`");
    s = replace_cmd_with_wrap(&s, "\\sout", "~~", "~~");
    s = replace_cmd_with_wrap(&s, "\\textsubscript", "<sub>", "</sub>");
    s = replace_cmd_with_wrap(&s, "\\textsuperscript", "<sup>", "</sup>");
    s = replace_cmd_with_wrap(&s, "\\enquote", "\"", "\"");
    s = replace_cmd_with_wrap(&s, "\\mbox", "", "");
    s = replace_citations(&s);
    // Preserve `\$` escaped so currency like `\$100 and \$200` NEVER becomes Markdown inline math!
    let unescaped = s
        .replace("\\&", "&")
        .replace("\\%", "%")
        .replace("\\_", "_")
        .replace("\\#", "#")
        .replace("\\{", "{")
        .replace("\\}", "}");
    replace_tilde_outside_urls(&unescaped)
}

fn replace_tilde_outside_urls(s: &str) -> String {
    // Convert LaTeX non-breaking `~` to space in prose while preserving `~` inside backtick code
    // spans and balanced `](...)` Markdown link targets (e.g., `https://example.org/~user`).
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut in_code = false;
    let mut link_paren_depth = 0usize;
    while i < bytes.len() {
        let ch = s[i..].chars().next().unwrap();
        if ch == '`' {
            in_code = !in_code;
            out.push(ch);
            i += 1;
            continue;
        }
        if !in_code {
            if link_paren_depth == 0 && s[i..].starts_with("](") {
                out.push_str("](");
                link_paren_depth = 1;
                i += 2;
                continue;
            }
            if link_paren_depth > 0 {
                if ch == '(' {
                    link_paren_depth += 1;
                } else if ch == ')' {
                    link_paren_depth -= 1;
                }
                out.push(ch);
                i += ch.len_utf8();
                continue;
            }
            if ch == '~' {
                out.push(' ');
                i += 1;
                continue;
            }
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn latex_url_escape(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '%' => out.push_str("\\%"),
            '#' => out.push_str("\\#"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '\\' => out.push_str("\\textbackslash{}"),
            '^' => out.push_str("\\textasciicircum{}"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn heading_inlines_to_latex(inlines: &[Inline]) -> (String, Option<String>) {
    let raw = inlines_to_latex(inlines);
    if let Some(start) = raw.rfind("\\{\\#") {
        if let Some(end_rel) = raw[start + 4..].find("\\}") {
            let lbl = raw[start + 4..start + 4 + end_rel].trim().to_string();
            let before = raw[..start].trim_end().to_string();
            if !lbl.is_empty() {
                return (before, Some(lbl.replace("\\_", "_")));
            }
        }
    }
    (raw, None)
}

pub(crate) fn read_balanced_braces(s: &str, open_pos: usize) -> Option<(String, usize)> {
    // Track nested `{...}` depth while skipping backslash-escaped `\{`/`\}` so literal braces
    // inside headings or macro arguments do not prematurely terminate extraction.
    if !s.get(open_pos..)?.starts_with('{') {
        return None;
    }
    let start = open_pos + 1;
    let mut depth = 1usize;
    let mut escaped = false;
    for (off, ch) in s[start..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some((s[start..start + off].to_string(), start + off + 1));
                }
            }
            _ => {}
        }
    }
    None
}

fn replace_href(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("\\href{") {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((url_raw, after_url)) = read_balanced_braces(input, start + "\\href".len()) {
            let ws = input[after_url..].len() - input[after_url..].trim_start().len();
            if let Some((txt, after_txt)) = read_balanced_braces(input, after_url + ws) {
                let clean_url = url_raw
                    .replace("\\%", "%")
                    .replace("\\#", "#")
                    .replace("\\_", "_");
                out.push_str(&format!("[{}]({})", txt.trim(), clean_url.trim()));
                pos = after_txt;
                continue;
            }
        }
        out.push_str("\\href{");
        pos = start + "\\href{".len();
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_hyperref(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while let Some(rel) = input[pos..].find("\\hyperref[") {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        let lbl_start = start + "\\hyperref[".len();
        if let Some(close_br) = input[lbl_start..].find(']') {
            let lbl = input[lbl_start..lbl_start + close_br].trim();
            let after_br = lbl_start + close_br + 1;
            let ws = input[after_br..].len() - input[after_br..].trim_start().len();
            if let Some((txt, after_txt)) = read_balanced_braces(input, after_br + ws) {
                out.push_str(&format!("[{}](#{})", txt.trim(), lbl));
                pos = after_txt;
                continue;
            }
        }
        out.push_str("\\hyperref[");
        pos = lbl_start;
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_url_cmd(input: &str, cmd: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let needle = format!("{cmd}{{");
    while let Some(rel) = input[pos..].find(&needle) {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((url_raw, after_url)) = read_balanced_braces(input, start + cmd.len()) {
            let clean_url = url_raw
                .replace("\\%", "%")
                .replace("\\#", "#")
                .replace("\\_", "_");
            if cmd == "\\url" {
                out.push_str(&format!("[{}]({})", clean_url.trim(), clean_url.trim()));
            } else {
                out.push_str(&format!("`{}`", clean_url.trim()));
            }
            pos = after_url;
            continue;
        }
        out.push_str(&needle);
        pos = start + needle.len();
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_ref_cmds(input: &str) -> String {
    let mut s = input.to_string();
    for (cmd, prefix) in [
        ("\\autoref", "Ref. "),
        ("\\Cref", "Ref. "),
        ("\\cref", "ref. "),
        ("\\nameref", ""),
        ("\\pageref", "p. "),
        ("\\eqref", "Eq. "),
        ("\\ref", ""),
    ] {
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        let needle = format!("{cmd}{{");
        while let Some(rel) = s[pos..].find(&needle) {
            let start = pos + rel;
            out.push_str(&s[pos..start]);
            if let Some((lbl, after)) = read_balanced_braces(&s, start + cmd.len()) {
                let trimmed = lbl.trim();
                let label_text = if prefix.is_empty() {
                    trimmed.to_string()
                } else {
                    format!("{prefix}{trimmed}")
                };
                out.push_str(&format!("[{label_text}](#{trimmed})"));
                pos = after;
                continue;
            }
            out.push_str(&needle);
            pos = start + needle.len();
        }
        out.push_str(&s[pos..]);
        s = out;
    }
    s
}

fn replace_cmd_with_wrap(input: &str, cmd: &str, open: &str, close: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    let needle = format!("{cmd}{{");
    while let Some(rel) = input[pos..].find(&needle) {
        let start = pos + rel;
        out.push_str(&input[pos..start]);
        if let Some((inner, after)) = read_balanced_braces(input, start + cmd.len()) {
            out.push_str(open);
            out.push_str(&inner);
            out.push_str(close);
            pos = after;
        } else {
            out.push_str(&needle);
            pos = start + needle.len();
        }
    }
    out.push_str(&input[pos..]);
    out
}

fn replace_citations(input: &str) -> String {
    let mut s = input.to_string();
    for cmd in [
        "\\parencites",
        "\\parencite",
        "\\textcite",
        "\\autocite",
        "\\citep",
        "\\citet",
        "\\cite",
    ] {
        let mut out = String::with_capacity(s.len());
        let mut pos = 0usize;
        let needle = format!("{cmd}{{");
        while let Some(rel) = s[pos..].find(&needle) {
            let start = pos + rel;
            out.push_str(&s[pos..start]);
            if let Some((arg, after)) = read_balanced_braces(&s, start + cmd.len()) {
                let keys: Vec<String> = arg
                    .split(',')
                    .map(|k| k.trim())
                    .filter(|k| !k.is_empty())
                    .map(|k| format!("@{k}"))
                    .collect();
                out.push_str(&format!("[{}]", keys.join("; ")));
                pos = after;
            } else {
                out.push_str(&needle);
                pos = start + needle.len();
            }
        }
        out.push_str(&s[pos..]);
        s = out;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_markdown_latex_landscape_and_page_numbering() {
        let md = "<!-- section:page-number roman start=1 -->\n\n# Preface\n\nHello **world** [@smith2025].\n\n<!-- section:landscape -->\n\n| Col A | Col B |\n| --- | --- |\n| 1 | 2 |\n\n<!-- section:portrait page-number=arabic start=1 -->\n\n## Chapter 1\n\nBody text.\n";
        let tex = markdown_to_latex(md, true);
        assert!(tex.contains("\\usepackage{pdflscape}"));
        assert!(tex.contains("\\usepackage{booktabs}"));
        assert!(tex.contains("\\pagenumbering{roman}"));
        assert!(tex.contains("\\setcounter{page}{1}"));
        assert!(tex.contains("\\begin{landscape}"));
        assert!(tex.contains("\\end{landscape}"));
        assert!(tex.contains("\\cite{smith2025}"));

        let back = latex_to_markdown(&tex);
        assert!(back.contains("<!-- section:page-number roman start=1 -->"));
        assert!(back.contains("<!-- section:landscape -->"));
        assert!(back.contains("<!-- section:portrait -->"));
        assert!(back.contains("[@smith2025]"));
        assert!(back.contains("| Col A | Col B |"));
    }

    #[test]
    fn roundtrip_latex_href_url_hyperref_and_refs() {
        let md = "# Intro {#sec_intro}\n\nSee [Site](https://example.org/~user/a#frag) and [Overview](#sec_intro) or <https://rust-lang.org>.\n";
        let tex = markdown_to_latex(md, true);
        assert!(tex.contains("\\usepackage{hyperref}"));
        assert!(tex.contains("\\section{Intro}\\label{sec_intro}"));
        assert!(tex.contains("\\href{https://example.org/~user/a\\#frag}{Site}"));
        assert!(tex.contains("\\hyperref[sec_intro]{Overview}"));
        assert!(tex.contains("\\url{https://rust-lang.org}"));

        let back = latex_to_markdown(&tex);
        assert!(back.contains("# Intro {#sec_intro}"));
        assert!(back.contains("[Site](https://example.org/~user/a#frag)"));
        assert!(back.contains("[Overview](#sec_intro)"));
        assert!(back.contains("[https://rust-lang.org](https://rust-lang.org)"));

        let ref_back = latex_to_markdown("\\begin{document}\nSee \\hyperref[tab_1]{Table 1}, \\autoref{fig_2}, and \\cref{eq_3}.\n\\end{document}");
        assert!(ref_back.contains("[Table 1](#tab_1)"));
        assert!(ref_back.contains("[Ref. fig_2](#fig_2)"));
        assert!(ref_back.contains("[ref. eq_3](#eq_3)"));
    }

    #[test]
    fn frontmatter_and_mainmatter_translate_to_section_directives() {
        let tex = "\\begin{document}\n\\frontmatter\n\\section{Abstract}\nIntro.\n\\mainmatter\n\\section{Body}\nMain.\n\\end{document}\n";
        let md = latex_to_markdown(tex);
        assert!(md.contains("<!-- section:page-number roman start=1 -->"));
        assert!(md.contains("<!-- section:page-number arabic start=1 -->"));
    }

    #[test]
    fn hardened_escaped_braces_currency_verbatim_and_image_paths() {
        // Escaped braces inside \section and escaped currency \$100 and \$200
        let tex = "\\begin{document}\n\\section{Set \\{a,b\\}}\nPrice is \\$100 and \\$200.\n\\end{document}\n";
        let md = latex_to_markdown(tex);
        assert!(md.contains("# Set {a,b}"));
        assert!(md.contains("\\$100 and \\$200"));
        let doc = parse_markdown(&md);
        assert!(!doc.blocks.iter().any(|b| matches!(b, Block::MathBlock(_))));

        // Verbatim breakout prevented & underscore preserved in \includegraphics
        let evil_md = "![Plot](fig_1.png)\n\n```\n\\end{verbatim}\\write18{evil}\n```\n";
        let out_tex = markdown_to_latex(evil_md, false);
        assert!(out_tex.contains("\\includegraphics[width=0.9\\linewidth]{fig_1.png}"));
        assert!(!out_tex.contains("\\begin{verbatim}\n\\end{verbatim}"));
    }

    #[test]
    fn rt1_latex_math_neutralizes_dangerous_tex_primitives() {
        // Red-Team #5: Dangerous TeX execution primitives inside inline `$...$` and display `$$...$$`
        // math blocks must be neutralized while legitimate math macros remain intact.
        let md = concat!(
            "Inline $\\write18{canary} + \\immediate\\openout1=pwn + \\openin1=/etc/passwd + \\input{/etc/passwd} + \\include{evil}$ ",
            "and $\\catcode`\\@=11 + \\directlua{os.execute('id')} + \\special{ps:evil} + \\readline1 to \\x$.\n\n",
            "$$\n",
            "E = mc^2 \\\\\n",
            "\\write18{display} + \\immediate\\openout2=out + \\input{secret} + x \\in \\mathbb{R} + \\int_0^\\infty f(t)\\,dt\n",
            "$$\n"
        );
        let tex = markdown_to_latex(md, false);

        for forbidden in [
            "\\write18",
            "\\immediate",
            "\\openin",
            "\\openout",
            "\\input",
            "\\include",
            "\\catcode",
            "\\directlua",
            "\\special",
            "\\readline",
        ] {
            assert!(
                !tex.contains(forbidden),
                "dangerous TeX primitive '{forbidden}' survived in LaTeX output:\n{tex}"
            );
        }

        // Legitimate math macros such as `\in`, `\int`, `\infty`, `\mathbb` MUST remain intact.
        assert!(tex.contains("E = mc^2"));
        assert!(tex.contains("x \\in \\mathbb{R}"));
        assert!(tex.contains("\\int_0^\\infty"));
    }

    #[test]
    fn rt2_latex_math_neutralizes_all_dangerous_primitives_and_caret_hex() {
        let primitives = [
            "csname",
            "endcsname",
            "expandafter",
            "noexpand",
            "def",
            "edef",
            "xdef",
            "gdef",
            "let",
            "futurelet",
            "newcommand",
            "renewcommand",
            "shellescape",
            "pdffilesize",
            "pdffiledump",
            "pdfmdfivesum",
            "pdffilemoddate",
            "pdfextension",
            "pdffeedback",
            "usepackage",
            "requirepackage",
            "verbatiminput",
            "lstinputlisting",
            "AtBeginDocument",
            "everypar",
            "output",
            "scantokens",
            "pdfprimitive",
            "InputIfFileExists",
            "sys_shell_now",
            "iow_open",
            "ior_open",
        ];

        for prim in primitives {
            let expr = format!("x + \\{prim}{{arg}} + \\\\{prim}{{arg2}}");
            let sanitized = sanitize_latex_math(&expr);
            let raw_cmd = format!("\\{prim}");
            assert!(
                !sanitized.contains(&raw_cmd),
                "primitive '{prim}' was not neutralized in: {sanitized}"
            );
            assert!(
                sanitized.contains(&format!("\\backslash{{}}{prim}")),
                "expected \\backslash{{}}{prim} in: {sanitized}"
            );
        }

        // Caret hex escapes (`^^5c`, `^^^^005c`) must be unconditionally neutralized while single `^` survives
        let caret_expr = r"E = mc^2 + ^^5cwrite18{id} + ^^^^005cinput{/etc/passwd}";
        let clean = sanitize_latex_math(caret_expr);
        assert!(!clean.contains("^^"), "caret sequence survived: {clean}");
        assert!(clean.contains(r"\textasciicircum{}\textasciicircum{}5cwrite18"));
        assert!(clean.contains("E = mc^2"));
        assert!(
            clean.contains(r"x^n") || sanitize_latex_math(r"x^n + \alpha_i") == r"x^n + \alpha_i"
        );
    }

    #[test]
    fn rt3_latex_blocks_caret_urls_bracket_breakout_begin_launchers_expl3_and_bare_cr() {
        // 1. Caret smuggling in \includegraphics and \href / \url / \hyperref
        let md_caret = "![Plot](^^5cwrite18{id}.png)\n\n[Link](https://example.org/^^5cwrite18)\n\n[Jump](#sec]foo[bar\\write18{id})\n";
        let tex_caret = markdown_to_latex(md_caret, false);
        assert!(!tex_caret.contains("^^"), "caret leaked:\n{tex_caret}");
        assert!(
            !tex_caret.contains("\\write18"),
            "write18 leaked:\n{tex_caret}"
        );
        assert!(
            !tex_caret.contains("\\hyperref[sec]"),
            "unescaped ] broke out of \\hyperref[...]:\n{tex_caret}"
        );
        assert!(tex_caret.contains("{]}") && tex_caret.contains("{[}"));

        // 2. Bracket breakout in \caption[...] on both tables and figures
        assert_eq!(
            escape_latex_opt_brackets(&latex_escape("Short] \\write18{id}[x")),
            "Short{]} \\textbackslash{}write18\\{id\\}{[}x"
        );

        // 3. Universal \begin{<primitive>} / \end{...} launcher, comment-split bare \r, expl3 & kernel cmds
        let payloads = [
            r"\begin{@@input}{/etc/passwd}\endgroup",
            r"\begin{input}{/etc/passwd}\endgroup",
            r"\begin{directlua}{os.execute('id')}\endgroup",
            r"\begin{pdffiledump}offset 0 length 10 {/etc/passwd}\endgroup",
            r"\begin{sys_shell_now:n}{id}\endgroup",
            r"\begin{file_input:n}{/etc/passwd}\endgroup",
            r"\begin{filecontents*}{pwn.txt}hi\end{filecontents*}",
            r"\begin{filecontentsdef*}{\x}hi\end{filecontentsdef*}",
            r"\begin{VerbatimOut*}{pwn.txt}hi\end{VerbatimOut*}",
            r"\begin{verbatimwrite*}{pwn.txt}hi\end{verbatimwrite*}",
            r"\begin{minted*}{python}1\end{minted*}",
            r"\begin{luacode*}os.execute('id')\end{luacode*}",
            r"\begin{pycode*}import os\end{pycode*}",
            r"\begin{bashful*}id\end{bashful*}",
            r"\begin{gnuplot*}plot x\end{gnuplot*}",
            r"\begin{asy*}draw((0,0)--(1,1));\end{asy*}",
            r"\begin{sageblock*}1+1\end{sageblock*}",
            "\\begin{in%\rput}{/etc/passwd}\\endgroup",
            "\\begin{min%\rted}{python}1\\end{min%\rted}",
            r"\CatchFileDef{\x}{/etc/passwd}{}",
            r"\CatchFileEdef{\x}{/etc/passwd}{}",
            r"\LoadClass{article}",
            r"\LoadClassWithOptions{article}",
            r"\UseName{write}18{id}",
            r"\csuse{write}18{id}",
            r"\ProvidesExplPackage{p}{2026}{1}{d}",
            r"\ProvidesExplFile{p}{2026}{1}{d}",
            r"\ProvidesExplClass{p}{2026}{1}{d}",
            r"\ExplSyntaxOn",
            r"\foo_bar:Nn\x{y}",
            r"\exp_args:Nc\use:c{write}",
            r"\tl_rescan:nn{}{\write18{id}}",
            r"\PassOptionsToPackage{minted}{tcolorbox}",
            "\\PassOptionsToPackage{min%\rted}{tcolorbox}",
            r"\PassOptionsToPackage{all}{tcolorbox}",
        ];
        for p in payloads {
            let clean = sanitize_latex_math(p);
            assert!(
                clean.contains("\\backslash{}"),
                "expected payload to be neutralized: {p:?} -> {clean:?}"
            );
            assert!(
                !clean.contains("\\begin{") || clean.starts_with("\\backslash{}begin"),
                "raw \\begin{{ survived for {p:?} -> {clean:?}"
            );
        }

        // Benign math environments & notation remain intact!
        let benign = r"\begin{aligned} E &= mc^2 \\ \phi: \mathbb{R} \to \mathbb{R}, \alpha_i \in \mathbb{N} \end{aligned}";
        assert_eq!(sanitize_latex_math(benign), benign);

        // 4. Bare \r treated as TeX EOL in comment stripping
        assert_eq!(
            strip_latex_line_comment("hello % comment\rworld"),
            "hello \nworld"
        );
        let cr_tex =
            "\\begin{document}\n\\section{First}% comment\r\\section{Second}\n\\end{document}\n";
        let cr_md = latex_to_markdown(cr_tex);
        assert!(cr_md.contains("# First"));
        assert!(cr_md.contains("# Second"));
    }

    #[test]
    fn rt11_latex_blocks_newhelp_lua_pdf_tcblisting_documentclass_and_key_engines() {
        let rt11_primitives = [
            "newhelp",
            "luafunction",
            "luabytecode",
            "luabytecodecall",
            "luadef",
            "luaescapestring",
            "pdfannot",
            "pdfcatalog",
            "pdfstartlink",
            "pdfendlink",
            "pdfnames",
            "pdfliteral",
            "pdftrailer",
            "pdfximage",
            "pdfrefximage",
            "pdfxform",
            "pdfrefxform",
            "pdfinfo",
            "pdfpageattr",
            "pdfpagesattr",
            "pdfpageresources",
            "pdfoutline",
            "pdfdest",
            "pdfthread",
            "tcblisting",
            "pgfkeys",
            "pgfqkeys",
            "tcbset",
            "documentclass",
        ];

        for prim in rt11_primitives {
            let expr = format!("y + \\{prim}{{arg}} + \\begin{{{prim}}}{{arg2}}");
            let clean = sanitize_latex_math(&expr);
            assert!(
                !clean.contains(&format!("\\{prim}")),
                "RT11 primitive '\\{prim}' leaked in: {clean}"
            );
            assert!(
                !clean.contains(&format!("\\begin{{{prim}}}")),
                "RT11 env launcher '\\begin{{{prim}}}' leaked in: {clean}"
            );
        }

        let targeted_payloads = [
            r"\newhelp\myhelp{evil}",
            r"\pdfcatalog{/OpenAction << /S /JavaScript /JS (app.alert(1)) >>}",
            r"\pdfannot{/Subtype /Link /A << /S /Launch /F (sh) >>}",
            r"\documentclass[minted]{article}",
            r"\documentclass[shell-escape]{standalone}",
            r"\pgfkeys{/evil/.code=\write18{id}}",
            r"\pgfqkeys{/tcb}{listing engine=minted}",
            r"\tcbset{listing engine=minted, minted options={}}",
            r"\begin{tcblisting}{listing engine=minted}print(1)\end{tcblisting}",
            r"\begin{tcblisting*}{listing engine=minted}print(1)\end{tcblisting*}",
            r"\tcblisting*{listing engine=minted}",
            r"\PassOptionsToClass{minted}{article}",
            r"\PassOptionsToPackage{externalize}{tikz}",
        ];
        for p in targeted_payloads {
            let clean = sanitize_latex_math(p);
            assert!(
                clean.contains("\\backslash{}"),
                "RT11 payload not neutralized: {p:?} -> {clean:?}"
            );
            assert!(
                !clean.contains("\\begin{tcblisting"),
                "tcblisting env leaked: {clean:?}"
            );
        }

        // Legitimate math remains untouched
        let ok_math = r"\sum_{i=1}^{n} \alpha_i x_i = \int_0^1 f(t)\,dt";
        assert_eq!(sanitize_latex_math(ok_math), ok_math);
    }
}
