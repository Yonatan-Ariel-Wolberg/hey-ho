//! Pure-Rust lossless Markdown <-> LaTeX converter supporting Booktabs tables,
//! citations, `pdflscape` landscape sections, CriticMarkup, and per-section
//! page numbering (`\frontmatter`, `\mainmatter`, `\pagenumbering{...}`, `\setcounter{page}{N}`).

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
                    body.push_str(&format!("\\pagenumbering{{{}}}\n", fmt.to_latex_numbering()));
                    if fmt == PageNumberFormat::None {
                        body.push_str("\\thispagestyle{empty}\n");
                    }
                } else if dir.different_first_page {
                    body.push_str("\\thispagestyle{empty}\n");
                }
                if let Some(start) = dir.page_start {
                    body.push_str(&format!("\\setcounter{{page}}{{{start}}}\n"));
                }
                if dir.page_number.is_some()
                    || dir.page_start.is_some()
                    || dir.different_first_page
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
                // Guard against `\end{verbatim}` breakout / `\write18` injection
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
                body.push_str(expr);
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
                            latex_escape(short),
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
                            latex_escape(short),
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

    let lines: Vec<&str> = body.lines().collect();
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
                if let Some((lbl, _)) =
                    extract_braced_cmd_with_rest(lines[i + 1].trim(), "\\label")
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

fn strip_latex_line_comment(line: &str) -> &str {
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '%' {
            return &line[..idx];
        }
    }
    line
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
    raw.chars()
        .filter(|&c| !c.is_control() && !matches!(c, '{' | '}' | '\\' | '%' | '#'))
        .collect()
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
            Inline::Link { text, url } => {
                let trimmed = url.trim();
                if let Some(anchor) = trimmed.strip_prefix('#') {
                    out.push_str(&format!(
                        "\\hyperref[{}]{{{}}}",
                        latex_url_escape(anchor),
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
            Inline::Math(m) => out.push_str(&format!("${m}$")),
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
}
