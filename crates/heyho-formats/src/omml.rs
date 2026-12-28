//! **Typeset Studio** & **Folio Canvas** — Bidirectional LaTeX <-> OOXML Math (`<m:oMath>` / `<m:eqArr>`) codec.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory parser hardened against stack overflows (`MAX_MATH_DEPTH = 64`), UTF-8 char-boundary panics, malformed-script infinite loops, and nested-environment split corruption
//! - **Key Public APIs:** `MAX_MATH_DEPTH`, `OmmlEquationLine`, `latex_to_omml`, `latex_display_to_omml_lines`, `omml_to_latex`
//!
//! Converts inline and multiline LaTeX display environments (`equation`, `align`, `aligned`, `alignat`, `gather`, `split`, `multline`, `flalign`, `eqnarray`, matrices, `cases`) to and from ISO/IEC 29500 `<m:oMath>`/`<m:oMathPara>`/`<m:eqArr>` + `<m:aln/>` XML for lossless `.docx` round-trip.

use heyho_core::xml::{xml_escape, xml_unescape};
use std::collections::HashMap;

const OMML_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/math";
const W_NS: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";
const EQ_ARR_PR: &str = r#"<m:eqArrPr><m:baseJc m:val="center"/><m:maxDist m:val="1"/><m:objDist m:val="1"/><m:rSpRule m:val="0"/></m:eqArrPr>"#;
const W_RPR_MATH: &str = r#"<w:rPr><w:rFonts w:ascii="Cambria Math" w:hAnsi="Cambria Math" w:cs="Cambria Math" w:eastAsia="Cambria Math"/><w:color w:val="0F172A"/><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr>"#;
const W_RPR_MATH_BOLD: &str = r#"<w:rPr><w:rFonts w:ascii="Cambria Math" w:hAnsi="Cambria Math" w:cs="Cambria Math" w:eastAsia="Cambria Math"/><w:b/><w:color w:val="0F172A"/><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr>"#;

/// Maximum recursion depth for forward LaTeX->OMML and reverse OMML->LaTeX conversion.
pub const MAX_MATH_DEPTH: usize = 64;

/// One rendered display equation block returned by [`latex_display_to_omml_lines`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmmlEquationLine {
    /// Complete `<m:oMathPara xmlns:m="...">...</m:oMathPara>` XML fragment.
    pub omml_xml: String,
    /// Primary equation tag/number (without surrounding parentheses, e.g. `"4.1"` or `"1"`),
    /// extracted from `\tag{...}` / `\tag*{...}` or assigned from `auto_number` for numbered
    /// LaTeX display environments (`equation`, `align`, `gather`, `multline`, `flalign`, `eqnarray`, `alignat`).
    pub eq_number: Option<String>,
    /// True when this block contains a native Word `<m:eqArr>` multiline equation array.
    pub is_multiline: bool,
    /// Per-row equation numbers aligned with the visual rows of `<m:eqArr>` (length 1 for
    /// single-line or whole-block numbered equations like `equation`+`split`/`multline`, or
    /// length = row count for per-line numbered environments like `align`/`gather`/`flalign`/`eqnarray`).
    pub row_numbers: Vec<Option<String>>,
    /// Number of sequential auto-numbers consumed from `auto_number` (excludes explicit `\tag{...}`).
    pub auto_numbered_count: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MathEnvSpec {
    is_multiline_env: bool,
    use_align: bool,
    default_numbered: bool,
    per_row_numbering: bool,
    takes_mandatory_arg: bool,
}

fn math_env_spec(env: &str) -> Option<MathEnvSpec> {
    match env {
        "equation" => Some(MathEnvSpec {
            is_multiline_env: false,
            use_align: false,
            default_numbered: true,
            per_row_numbering: false,
            takes_mandatory_arg: false,
        }),
        "equation*" | "displaymath" => Some(MathEnvSpec {
            is_multiline_env: false,
            use_align: false,
            default_numbered: false,
            per_row_numbering: false,
            takes_mandatory_arg: false,
        }),
        "align" | "flalign" | "eqnarray" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: true,
            default_numbered: true,
            per_row_numbering: true,
            takes_mandatory_arg: false,
        }),
        "align*" | "flalign*" | "eqnarray*" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: true,
            default_numbered: false,
            per_row_numbering: true,
            takes_mandatory_arg: false,
        }),
        "alignat" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: true,
            default_numbered: true,
            per_row_numbering: true,
            takes_mandatory_arg: true,
        }),
        "alignat*" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: true,
            default_numbered: false,
            per_row_numbering: true,
            takes_mandatory_arg: true,
        }),
        "aligned" | "split" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: true,
            default_numbered: false,
            per_row_numbering: false,
            takes_mandatory_arg: false,
        }),
        "alignedat" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: true,
            default_numbered: false,
            per_row_numbering: false,
            takes_mandatory_arg: true,
        }),
        "gather" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: false,
            default_numbered: true,
            per_row_numbering: true,
            takes_mandatory_arg: false,
        }),
        "gather*" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: false,
            default_numbered: false,
            per_row_numbering: true,
            takes_mandatory_arg: false,
        }),
        "gathered" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: false,
            default_numbered: false,
            per_row_numbering: false,
            takes_mandatory_arg: false,
        }),
        "multline" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: false,
            default_numbered: true,
            per_row_numbering: false,
            takes_mandatory_arg: false,
        }),
        "multline*" => Some(MathEnvSpec {
            is_multiline_env: true,
            use_align: false,
            default_numbered: false,
            per_row_numbering: false,
            takes_mandatory_arg: false,
        }),
        _ => None,
    }
}

/// Converts a LaTeX math expression into an OOXML `<m:oMath>` (inline) or `<m:oMathPara>` (display) element string.
///
/// For display multiline environments (`align`, `align*`, `aligned`, `gather`, `gather*`, `gathered`,
/// `split`, `multline`, `multline*`, `flalign`, `flalign*`, `eqnarray`, `eqnarray*`) and bare top-level `\\`
/// display equations, emits `<m:oMathPara><m:oMath><m:eqArr>...</m:eqArr></m:oMath></m:oMathPara>` with `<m:aln/>`
/// alignment anchors at top-level `&` positions.
#[must_use]
pub fn latex_to_omml(latex: &str, display: bool) -> String {
    let trimmed = latex.trim();
    if display {
        let lines = latex_display_to_omml_lines(trimmed, None);
        if let Some(first) = lines.into_iter().next() {
            return first.omml_xml;
        }
        return format!(
            r#"<m:oMathPara xmlns:m="{OMML_NS}" xmlns:w="{W_NS}"><m:oMathParaPr><m:jc m:val="center"/></m:oMathParaPr><m:oMath xmlns:m="{OMML_NS}" xmlns:w="{W_NS}"></m:oMath></m:oMathPara>"#
        );
    }
    let inner = convert_expr_depth(trimmed, 0);
    format!(r#"<m:oMath xmlns:m="{OMML_NS}" xmlns:w="{W_NS}">{inner}</m:oMath>"#)
}

/// Converts a LaTeX display math block into one or more [`OmmlEquationLine`] entries,
/// handling all multiline LaTeX math environments, bare top-level `\\`, `\tag{...}`,
/// `\tag*{...}`, `\nonumber`, and `\notag`.
#[must_use]
pub fn latex_display_to_omml_lines(
    latex: &str,
    auto_number: Option<usize>,
) -> Vec<OmmlEquationLine> {
    let mut s = strip_outer_display_delims(latex.trim()).to_string();

    // Unwrap optional `\begin{subequations}...\end{subequations}` wrapper
    let mut is_subequations = false;
    if let Some((env, inner)) = unwrap_exact_env(&s) {
        if env == "subequations" {
            is_subequations = true;
            s = inner.trim().to_string();
        }
    }

    let mut default_numbered = false;
    let mut per_row_numbering = false;
    let mut is_multiline_env = false;
    let mut use_align_env = false;
    let mut outer_tag: Option<String> = None;
    let mut outer_suppressed = false;

    // Step 1: Unwrap outermost math environment (e.g. `equation`, `align`, `gather`, `multline`, ...)
    if let Some((env, raw_inner)) = unwrap_exact_env(&s) {
        if let Some(spec) = math_env_spec(&env) {
            default_numbered = spec.default_numbered;
            per_row_numbering = spec.per_row_numbering;
            is_multiline_env = spec.is_multiline_env;
            use_align_env = spec.use_align;
            s = strip_env_leading_args(&raw_inner, spec.takes_mandatory_arg);

            // Extract any top-level `\tag`/`\nonumber`/`\notag`/`\label` sitting outside an inner `split`/`aligned`/`gathered`
            if matches!(env.as_str(), "equation" | "equation*" | "displaymath") {
                let (cleaned_outer, tag, sup) = extract_line_tag_and_suppress(&s);
                if tag.is_some() {
                    outer_tag = tag;
                }
                if sup {
                    outer_suppressed = true;
                }
                s = cleaned_outer.trim().to_string();

                // Step 2: Check for inner `split` / `aligned` / `gathered` / `alignedat` inside `equation`/`equation*`
                if let Some((inner_env, inner_body)) = unwrap_exact_env(&s) {
                    if let Some(inner_spec) = math_env_spec(&inner_env) {
                        if inner_spec.is_multiline_env {
                            is_multiline_env = true;
                            use_align_env = inner_spec.use_align;
                            // Inner `split`/`aligned`/`gathered` inherits outer `equation` whole-block numbering!
                            per_row_numbering = false;
                            s = strip_env_leading_args(&inner_body, inner_spec.takes_mandatory_arg);
                        }
                    }
                }
            }
        }
    } else {
        // Also handle trailing/leading `\tag{...}` / `\nonumber` / `\notag` outside a wrapped `\begin{aligned}...\end{aligned}`
        let (cleaned_outer, tag, sup) = extract_line_tag_and_suppress(&s);
        if let Some((env, raw_inner)) = unwrap_exact_env(cleaned_outer.trim()) {
            if let Some(spec) = math_env_spec(&env) {
                if tag.is_some() {
                    outer_tag = tag;
                }
                if sup {
                    outer_suppressed = true;
                }
                default_numbered = spec.default_numbered;
                per_row_numbering = spec.per_row_numbering;
                is_multiline_env = spec.is_multiline_env;
                use_align_env = spec.use_align;
                s = strip_env_leading_args(&raw_inner, spec.takes_mandatory_arg);
            }
        }
    }

    let raw_rows = split_top_level_row_breaks(&s);
    let mut cleaned_rows: Vec<(String, Option<String>, bool)> = Vec::new();
    for raw in raw_rows {
        let (clean, tag, sup) = extract_line_tag_and_suppress(&raw);
        let trimmed_clean = clean.trim().to_string();
        if trimmed_clean.is_empty() {
            // Preserve tag/suppression if it sat alone on a trailing line
            if let Some(last) = cleaned_rows.last_mut() {
                if tag.is_some() && last.1.is_none() {
                    last.1 = tag;
                }
                if sup {
                    last.2 = true;
                }
            } else {
                if tag.is_some() && outer_tag.is_none() {
                    outer_tag = tag;
                }
                if sup {
                    outer_suppressed = true;
                }
            }
            continue;
        }
        cleaned_rows.push((trimmed_clean, tag, sup));
    }

    if cleaned_rows.is_empty() {
        let omml_xml = format!(
            r#"<m:oMathPara xmlns:m="{OMML_NS}" xmlns:w="{W_NS}"><m:oMathParaPr><m:jc m:val="center"/></m:oMathParaPr><m:oMath xmlns:m="{OMML_NS}" xmlns:w="{W_NS}"></m:oMath></m:oMathPara>"#
        );
        return vec![OmmlEquationLine {
            omml_xml,
            eq_number: outer_tag.clone(),
            is_multiline: false,
            row_numbers: vec![outer_tag],
            auto_numbered_count: 0,
        }];
    }

    let any_top_level_amp = cleaned_rows
        .iter()
        .any(|(line, _, _)| split_top_level_amp(line).len() > 1);
    let use_align =
        use_align_env || (!is_multiline_env && cleaned_rows.len() > 1 && any_top_level_amp);
    let is_multiline = cleaned_rows.len() > 1 || (is_multiline_env && any_top_level_amp);

    let mut next_auto = auto_number;
    let mut auto_numbered_count = 0usize;
    let mut row_numbers: Vec<Option<String>> = Vec::new();

    // Per-row environments (`align`/`gather`/`flalign`/`eqnarray`) assign independent tags or
    // sequential auto-numbers per line, honoring `\tag{...}` overrides without consuming the auto
    // counter and `\nonumber`/`\notag` suppressions; whole-block environments emit a single tag.
    if per_row_numbering
        || (cleaned_rows.len() > 1 && cleaned_rows.iter().any(|(_, t, _)| t.is_some()))
    {
        for (_, line_tag, line_sup) in &cleaned_rows {
            if let Some(t) = line_tag {
                row_numbers.push(Some(t.clone()));
            } else if *line_sup || outer_suppressed {
                row_numbers.push(None);
            } else if default_numbered {
                if let Some(n) = next_auto {
                    row_numbers.push(Some(n.to_string()));
                    next_auto = Some(n + 1);
                    auto_numbered_count += 1;
                } else {
                    row_numbers.push(None);
                }
            } else {
                row_numbers.push(None);
            }
        }
        // If no row had an explicit tag but an outer_tag existed, apply whole-block tag
        if row_numbers.iter().all(Option::is_none) && outer_tag.is_some() {
            row_numbers = vec![outer_tag.clone()];
        }
    } else {
        // Whole-block numbering (`equation`, `equation`+`split`, `multline`, single-line bare with `\tag`)
        let block_tag = outer_tag.or_else(|| cleaned_rows.iter().find_map(|(_, t, _)| t.clone()));
        let block_sup = outer_suppressed || cleaned_rows.iter().any(|(_, _, sup)| *sup);
        let num = if let Some(t) = block_tag {
            Some(t)
        } else if block_sup {
            None
        } else if default_numbered {
            if let Some(n) = next_auto {
                auto_numbered_count = 1;
                Some(n.to_string())
            } else {
                None
            }
        } else {
            None
        };
        row_numbers.push(num);
    }

    // Subequations (`(3.5a)`, `(3.5b)`, ...) emit one independent equation row per sub-equation
    // so every right-aligned `(X.Ya)` tag aligns vertically with its exact fraction/equation row in Word.
    if is_subequations && cleaned_rows.len() > 1 {
        let mut out_lines = Vec::with_capacity(cleaned_rows.len());
        for (idx_r, (line, _, _)) in cleaned_rows.iter().enumerate() {
            let rnum = row_numbers.get(idx_r).cloned().flatten();
            // Strip alignment `&` cleanly without emitting stray `<m:aln/>` outside `<m:eqArr>`
            let no_amp = split_top_level_amp(line)
                .into_iter()
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
            let row_inner = convert_expr_depth(&no_amp, 0);
            let omath =
                format!(r#"<m:oMath xmlns:m="{OMML_NS}" xmlns:w="{W_NS}">{row_inner}</m:oMath>"#);
            let omml_xml = format!(
                r#"<m:oMathPara xmlns:m="{OMML_NS}" xmlns:w="{W_NS}"><m:oMathParaPr><m:jc m:val="center"/></m:oMathParaPr>{omath}</m:oMathPara>"#
            );
            out_lines.push(OmmlEquationLine {
                omml_xml,
                eq_number: rnum.clone(),
                is_multiline: false,
                row_numbers: vec![rnum],
                auto_numbered_count: if idx_r == 0 { auto_numbered_count } else { 0 },
            });
        }
        return out_lines;
    }

    let eq_number = row_numbers.iter().find_map(|n| n.clone());

    let omath_inner = if is_multiline {
        let mut arr = format!("<m:eqArr>{EQ_ARR_PR}");
        for (line, _, _) in &cleaned_rows {
            arr.push_str("<m:e>");
            arr.push_str(&render_aligned_row(line, use_align, 0));
            arr.push_str("</m:e>");
        }
        arr.push_str("</m:eqArr>");
        arr
    } else {
        render_aligned_row(&cleaned_rows[0].0, use_align, 0)
    };

    let omath = format!(r#"<m:oMath xmlns:m="{OMML_NS}" xmlns:w="{W_NS}">{omath_inner}</m:oMath>"#);
    let omml_xml = format!(
        r#"<m:oMathPara xmlns:m="{OMML_NS}" xmlns:w="{W_NS}"><m:oMathParaPr><m:jc m:val="center"/></m:oMathParaPr>{omath}</m:oMathPara>"#
    );

    vec![OmmlEquationLine {
        omml_xml,
        eq_number,
        is_multiline,
        row_numbers,
        auto_numbered_count,
    }]
}

/// Converts an OOXML `<m:oMath>` or `<m:oMathPara>` XML fragment back to LaTeX,
/// decoding `<m:eqArr>` + `<m:aln/>` into `\begin{aligned} ... & ... \\ ... \end{aligned}`,
/// preserving `cases`, matrices (`<m:m>`), fractions, roots, scripts, n-ary operators, and XML entities.
#[must_use]
pub fn omml_to_latex(omml_xml: &str) -> String {
    let omaths = extract_all_omath_inners(omml_xml);
    if omaths.is_empty() {
        return parse_omml_seq_depth(omml_xml, 0).trim().to_string();
    }
    if omaths.len() == 1 {
        return parse_omml_seq_depth(omaths[0], 0).trim().to_string();
    }
    let parts: Vec<String> = omaths
        .into_iter()
        .map(|m| parse_omml_seq_depth(m, 0).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() <= 1 {
        parts.into_iter().next().unwrap_or_default()
    } else {
        format!(
            "\\begin{{aligned}} {} \\end{{aligned}}",
            parts.join(" \\\\ ")
        )
    }
}

/// Re-attaches equation tags recovered from a DOCX equation layout table onto decoded LaTeX
/// without splitting nested `cases` or matrix row breaks.
pub(crate) fn attach_row_tags_to_latex(latex: &str, row_tags: &[Option<String>]) -> String {
    let trimmed = latex.trim();
    if row_tags.iter().all(Option::is_none) {
        return trimmed.to_string();
    }
    if let Some((env, body)) = unwrap_exact_env(trimmed) {
        if env == "aligned" {
            let rows = split_top_level_row_breaks(body.trim());
            if row_tags.len() == rows.len() && rows.len() > 1 {
                let mut tagged_rows = Vec::with_capacity(rows.len());
                for (row, tag_opt) in rows.iter().zip(row_tags.iter()) {
                    let r = row.trim();
                    if let Some(tag) = tag_opt {
                        tagged_rows.push(format!("{r} \\tag{{{tag}}}"));
                    } else {
                        tagged_rows.push(r.to_string());
                    }
                }
                return format!(
                    "\\begin{{aligned}} {} \\end{{aligned}}",
                    tagged_rows.join(" \\\\ ")
                );
            }
        }
    }
    if let Some(single_tag) = row_tags.iter().find_map(|t| t.as_deref()) {
        format!("{trimmed} \\tag{{{single_tag}}}")
    } else {
        trimmed.to_string()
    }
}

fn m_run_styled(text: &str, upright: bool, bold: bool) -> String {
    if text.is_empty() {
        return String::new();
    }
    let mrpr = match (upright, bold) {
        (true, true) => r#"<m:rPr><m:nor/><m:sty m:val="b"/></m:rPr>"#,
        (true, false) => r#"<m:rPr><m:nor/></m:rPr>"#,
        (false, true) => r#"<m:rPr><m:sty m:val="bi"/></m:rPr>"#,
        (false, false) => r#"<m:rPr><m:sty m:val="i"/></m:rPr>"#,
    };
    let wrpr = if bold { W_RPR_MATH_BOLD } else { W_RPR_MATH };
    format!(
        r#"<m:r>{mrpr}{wrpr}<m:t xml:space="preserve">{}</m:t></m:r>"#,
        xml_escape(text)
    )
}

fn m_run(text: &str) -> String {
    m_run_styled(text, true, false)
}

fn is_italic_math_symbol(sym: &str) -> bool {
    let mut chars = sym.chars();
    let Some(c) = chars.next() else {
        return false;
    };
    if chars.next().is_some() {
        return false;
    }
    c.is_ascii_alphabetic() || matches!(c, 'α'..='ω' | 'ℓ' | 'ϑ' | 'ϱ')
}

fn strip_outer_display_delims(s: &str) -> &str {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix("$$").and_then(|x| x.strip_suffix("$$")) {
        return inner.trim();
    }
    if let Some(inner) = t.strip_prefix("\\[").and_then(|x| x.strip_suffix("\\]")) {
        return inner.trim();
    }
    t
}

fn unwrap_exact_env(s: &str) -> Option<(String, String)> {
    let t = s.trim();
    if !t.starts_with("\\begin{") {
        return None;
    }
    let (env_name, after_open) = read_braced(t, "\\begin".len())?;
    let (end_start, end_after) = find_matching_env_end(t, &env_name, after_open)?;
    if t[end_after..].trim().is_empty() {
        Some((env_name, t[after_open..end_start].to_string()))
    } else {
        None
    }
}

fn strip_env_leading_args(body: &str, takes_mandatory_arg: bool) -> String {
    let mut pos = 0usize;
    let bytes = body.as_bytes();
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    // Optional position argument like `[t]`, `[b]`, `[c]` on `aligned`/`gathered`
    if let Some((opt, after)) = read_bracketed(body, pos) {
        let ot = opt.trim();
        if matches!(ot, "t" | "b" | "c") {
            pos = after;
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
        }
    }
    if takes_mandatory_arg {
        if let Some((_, after)) = read_braced(body, pos) {
            pos = after;
        }
    }
    body[pos..].trim().to_string()
}

fn is_tex_spacing_dim(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if lower.starts_with('\\') {
        return matches!(
            lower.as_str(),
            "\\jot"
                | "\\baselineskip"
                | "\\smallskipamount"
                | "\\medskipamount"
                | "\\bigskipamount"
        );
    }
    let units = [
        "pt", "em", "ex", "mm", "cm", "in", "bp", "dd", "pc", "sp", "mu",
    ];
    units.iter().any(|u| {
        lower.strip_suffix(u).is_some_and(|num| {
            let n = num.trim().trim_start_matches(['+', '-']);
            !n.is_empty() && n.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
    })
}

/// Splits LaTeX math rows on top-level `\\` ONLY — never splitting `\\` nested inside
/// `\begin{cases}`, `\begin{bmatrix}`, `\begin{pmatrix}`, or `{...}` braces.
fn split_top_level_row_breaks(s: &str) -> Vec<String> {
    if !s.contains("\\\\") {
        return vec![s.to_string()];
    }
    // Track nested `\begin{...}`/`\end{...}` environment depth AND `{...}` brace depth together
    // so `\\` inside nested `cases` or matrices is never split into outer `<m:eqArr>` rows.
    let mut rows = Vec::new();
    let bytes = s.as_bytes();
    let mut braces: Option<BraceIndex> = None;
    let mut env_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut start = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let rest = &s[pos..];
        if rest.starts_with("\\begin{") {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(s));
            if let Some((_, after)) = idx.read_braced(s, pos + "\\begin".len()) {
                env_depth += 1;
                pos = after;
                continue;
            }
        }
        if rest.starts_with("\\end{") {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(s));
            if let Some((_, after)) = idx.read_braced(s, pos + "\\end".len()) {
                env_depth = env_depth.saturating_sub(1);
                pos = after;
                continue;
            }
        }
        if rest.starts_with("\\\\") {
            if env_depth == 0 && brace_depth == 0 {
                rows.push(s[start..pos].to_string());
                pos += 2;
                // Optional `\\*` (no page break)
                if bytes.get(pos) == Some(&b'*') {
                    pos += 1;
                }
                // Optional vertical spacing like `\\[6pt]`
                let mut ws = pos;
                while ws < bytes.len() && bytes[ws].is_ascii_whitespace() {
                    ws += 1;
                }
                if let Some((opt, after_opt)) = read_bracketed(s, ws) {
                    if is_tex_spacing_dim(&opt) {
                        pos = after_opt;
                    }
                }
                start = pos;
                continue;
            }
            pos += 2;
            continue;
        }
        if bytes[pos] == b'\\' {
            // Advance by full UTF-8 scalar width (`len_utf8`) after `\` so multi-byte escapes
            // never land mid-character and panic on subsequent `&s[pos..]` slices.
            pos += 1;
            if pos < bytes.len() {
                if let Some(ch) = s[pos..].chars().next() {
                    pos += ch.len_utf8();
                }
            }
            continue;
        }
        if bytes[pos] == b'{' {
            brace_depth += 1;
            pos += 1;
            continue;
        }
        if bytes[pos] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            pos += 1;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        pos += ch.len_utf8();
    }
    rows.push(s[start..].to_string());
    rows
}

/// Splits a single row on top-level unescaped `&` ONLY — never splitting `&` nested inside
/// `\begin{cases}`, `\begin{bmatrix}`, `{...}` braces, or escaped `\&`.
fn split_top_level_amp(s: &str) -> Vec<String> {
    if !s.as_bytes().contains(&b'&') {
        return vec![s.to_string()];
    }
    // Split alignment `&` strictly at `(env_depth == 0, brace_depth == 0)` while skipping `\&`
    // escapes, preserving inner matrix/`cases` column delimiters and literal ampersands.
    let mut cols = Vec::new();
    let bytes = s.as_bytes();
    let mut braces: Option<BraceIndex> = None;
    let mut env_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut start = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let rest = &s[pos..];
        if rest.starts_with("\\begin{") {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(s));
            if let Some((_, after)) = idx.read_braced(s, pos + "\\begin".len()) {
                env_depth += 1;
                pos = after;
                continue;
            }
        }
        if rest.starts_with("\\end{") {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(s));
            if let Some((_, after)) = idx.read_braced(s, pos + "\\end".len()) {
                env_depth = env_depth.saturating_sub(1);
                pos = after;
                continue;
            }
        }
        if bytes[pos] == b'\\' {
            // Advance by full UTF-8 scalar width (`len_utf8`) after `\` so multi-byte escapes
            // never land mid-character and panic on subsequent `&s[pos..]` slices.
            pos += 1;
            if pos < bytes.len() {
                if let Some(ch) = s[pos..].chars().next() {
                    pos += ch.len_utf8();
                }
            }
            continue;
        }
        if bytes[pos] == b'{' {
            brace_depth += 1;
            pos += 1;
            continue;
        }
        if bytes[pos] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            pos += 1;
            continue;
        }
        if bytes[pos] == b'&' && env_depth == 0 && brace_depth == 0 {
            cols.push(s[start..pos].to_string());
            pos += 1;
            start = pos;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        pos += ch.len_utf8();
    }
    cols.push(s[start..].to_string());
    cols
}

/// Strips top-level `\tag{...}`, `\tag*{...}`, `\nonumber`, `\notag`, and `\label{...}` from a math row.
fn extract_line_tag_and_suppress(line: &str) -> (String, Option<String>, bool) {
    if !line.as_bytes().contains(&b'\\') {
        return (line.to_string(), None, false);
    }
    // Only strip `\tag`/`\tag*`/`\nonumber`/`\notag`/`\label` at top-level `(env_depth=0, brace_depth=0)`
    // with a non-alphabetic boundary check so commands never leak into `<m:t>` runs.
    let mut out = String::with_capacity(line.len());
    let mut explicit_tag: Option<String> = None;
    let mut suppressed = false;
    let bytes = line.as_bytes();
    let mut braces: Option<BraceIndex> = None;
    let mut env_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut pos = 0usize;

    while pos < bytes.len() {
        let rest = &line[pos..];
        if rest.starts_with("\\begin{") {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(line));
            if let Some((_, after)) = idx.read_braced(line, pos + "\\begin".len()) {
                env_depth += 1;
                out.push_str(&line[pos..after]);
                pos = after;
                continue;
            }
        }
        if rest.starts_with("\\end{") {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(line));
            if let Some((_, after)) = idx.read_braced(line, pos + "\\end".len()) {
                env_depth = env_depth.saturating_sub(1);
                out.push_str(&line[pos..after]);
                pos = after;
                continue;
            }
        }
        if env_depth == 0 && brace_depth == 0 {
            if rest.starts_with("\\tag")
                && bytes.get(pos + 4).is_none_or(|b| !b.is_ascii_alphabetic())
            {
                let mut cur = pos + 4;
                if bytes.get(cur) == Some(&b'*') {
                    cur += 1;
                }
                let idx = braces.get_or_insert_with(|| BraceIndex::build(line));
                if let Some((arg, after)) = idx.read_braced(line, cur) {
                    let clean_tag = arg.trim().to_string();
                    if !clean_tag.is_empty() {
                        explicit_tag = Some(clean_tag);
                    }
                    pos = after;
                    continue;
                }
            }
            if rest.starts_with("\\nonumber")
                && bytes
                    .get(pos + "\\nonumber".len())
                    .is_none_or(|b| !b.is_ascii_alphabetic())
            {
                suppressed = true;
                pos += "\\nonumber".len();
                continue;
            }
            if rest.starts_with("\\notag")
                && bytes
                    .get(pos + "\\notag".len())
                    .is_none_or(|b| !b.is_ascii_alphabetic())
            {
                suppressed = true;
                pos += "\\notag".len();
                continue;
            }
            if rest.starts_with("\\label")
                && bytes
                    .get(pos + "\\label".len())
                    .is_none_or(|b| !b.is_ascii_alphabetic())
            {
                let idx = braces.get_or_insert_with(|| BraceIndex::build(line));
                if let Some((_, after)) = idx.read_braced(line, pos + "\\label".len()) {
                    pos = after;
                    continue;
                }
            }
        }
        if bytes[pos] == b'\\' {
            out.push('\\');
            pos += 1;
            if pos < bytes.len() {
                if let Some(ch) = line[pos..].chars().next() {
                    out.push(ch);
                    pos += ch.len_utf8();
                }
            }
            continue;
        }
        if bytes[pos] == b'{' {
            brace_depth += 1;
            out.push('{');
            pos += 1;
            continue;
        }
        if bytes[pos] == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            out.push('}');
            pos += 1;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        out.push(ch);
        pos += ch.len_utf8();
    }

    (out, explicit_tag, suppressed)
}

/// Attaches a native ISO/IEC 29500 `<m:aln/>` alignment marker at the start of an OMML column,
/// preserving strict CT_RPR XSD child order (`lit -> nor -> scr -> sty -> brk -> aln`).
fn attach_leading_aln(col_xml: &str) -> String {
    if let Some(rest) = col_xml.strip_prefix("<m:r><m:rPr>") {
        if let Some(end_rpr) = rest.find("</m:rPr>") {
            let mut out = String::with_capacity(col_xml.len() + 8);
            out.push_str("<m:r><m:rPr>");
            out.push_str(&rest[..end_rpr]);
            if !rest[..end_rpr].contains("<m:aln") {
                out.push_str("<m:aln/>");
            }
            out.push_str(&rest[end_rpr..]);
            return out;
        }
    } else if let Some(rest) = col_xml.strip_prefix("<m:r>") {
        return format!("<m:r><m:rPr><m:aln/></m:rPr>{rest}");
    }
    format!(
        r#"<m:r><m:rPr><m:aln/></m:rPr>{W_RPR_MATH}<m:t xml:space="preserve"></m:t></m:r>{col_xml}"#
    )
}

fn render_aligned_row(line: &str, use_align: bool, depth: usize) -> String {
    if !use_align {
        return convert_expr_depth(line.trim(), depth);
    }
    let cols = split_top_level_amp(line);
    if cols.len() <= 1 {
        return convert_expr_depth(line.trim(), depth);
    }
    let mut row_xml = convert_expr_depth(cols[0].trim(), depth);
    for col in &cols[1..] {
        let col_xml = convert_expr_depth(col.trim(), depth);
        row_xml.push_str(&attach_leading_aln(&col_xml));
    }
    row_xml
}

fn render_eq_arr_env(env_name: &str, body: &str, depth: usize) -> String {
    let spec = math_env_spec(env_name);
    let takes_arg = spec.is_some_and(|s| s.takes_mandatory_arg);
    let use_align = spec.is_some_and(|s| s.use_align);
    let cleaned_body = strip_env_leading_args(body, takes_arg);
    let raw_rows = split_top_level_row_breaks(&cleaned_body);
    let mut arr = format!("<m:eqArr>{EQ_ARR_PR}");
    for raw in raw_rows {
        let (clean, _, _) = extract_line_tag_and_suppress(&raw);
        let t = clean.trim();
        if t.is_empty() {
            continue;
        }
        arr.push_str("<m:e>");
        arr.push_str(&render_aligned_row(t, use_align, depth));
        arr.push_str("</m:e>");
    }
    arr.push_str("</m:eqArr>");
    arr
}

/// Precomputed O(N) brace-match table mapping each unescaped `{` offset to its matching `}`
/// offset, guaranteeing O(1) lookup on unclosed `{` payloads such as `"{++".repeat(50_000)`
/// and `"{".repeat(50_000)`.
struct BraceIndex {
    matches: HashMap<usize, usize>,
}

impl BraceIndex {
    fn build(s: &str) -> Self {
        let mut matches = HashMap::new();
        let bytes = s.as_bytes();
        // Fast path: if `s` has no closing `}`, no `{` can ever match.
        if !bytes.contains(&b'}') {
            return Self { matches };
        }
        let mut stack: Vec<usize> = Vec::new();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    i += 1;
                    if i < bytes.len() {
                        if bytes[i].is_ascii() {
                            i += 1;
                        } else if let Some(ch) = s[i..].chars().next() {
                            i += ch.len_utf8();
                        }
                    }
                }
                b'{' => {
                    stack.push(i);
                    i += 1;
                }
                b'}' => {
                    if let Some(open_idx) = stack.pop() {
                        matches.insert(open_idx, i);
                    }
                    i += 1;
                }
                _ => i += 1,
            }
        }
        Self { matches }
    }

    fn read_braced(&self, s: &str, pos: usize) -> Option<(String, usize)> {
        let bytes = s.as_bytes();
        let mut i = pos;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        if bytes[i] == b'{' {
            if self.matches.is_empty() {
                return None;
            }
            let close = *self.matches.get(&i)?;
            return Some((s[i + 1..close].to_string(), close + 1));
        }
        read_braced_single_token(s, i)
    }
}

fn read_braced_single_token(s: &str, i: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    // Single-token shorthand (e.g. \frac12, \sqrt2, x^2, x_i, x^\α)
    if bytes[i] == b'\\' {
        let mut end = i + 1;
        while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
            end += 1;
        }
        if end == i + 1 && end < bytes.len() {
            if let Some(ch) = s[end..].chars().next() {
                end += ch.len_utf8();
            }
        }
        return Some((s[i..end].to_string(), end));
    }
    let ch = s[i..].chars().next()?;
    Some((ch.to_string(), i + ch.len_utf8()))
}

fn read_braced(s: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = pos;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return None;
    }
    if bytes[i] == b'{' {
        let start = i + 1;
        if !bytes[start..].contains(&b'}') {
            return None;
        }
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
        return None;
    }
    read_braced_single_token(s, i)
}

fn read_bracketed(s: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut i = pos;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'[' {
        return None;
    }
    let start = i + 1;
    let mut depth = 1usize;
    let mut escaped = false;
    for (off, ch) in s[start..].char_indices() {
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
                    return Some((s[start..start + off].to_string(), start + off + 1));
                }
            }
            _ => {}
        }
    }
    None
}

/// Finds the matching `\end{env_name}` respecting nested `\begin{env_name}` environments.
fn find_matching_env_end(s: &str, env_name: &str, from: usize) -> Option<(usize, usize)> {
    let begin_tag = format!("\\begin{{{env_name}}}");
    let end_tag = format!("\\end{{{env_name}}}");
    let mut depth = 1usize;
    let mut pos = from;
    while pos < s.len() {
        let rest = &s[pos..];
        let next_b = rest.find(&begin_tag);
        let next_e = rest.find(&end_tag);
        match (next_b, next_e) {
            (Some(b), Some(e)) if b < e => {
                depth += 1;
                pos += b + begin_tag.len();
            }
            (_, Some(e)) => {
                depth -= 1;
                if depth == 0 {
                    return Some((pos + e, pos + e + end_tag.len()));
                }
                pos += e + end_tag.len();
            }
            _ => return None,
        }
    }
    None
}

/// Finds the matching `\right` for a `\left` starting at `from`, respecting nested `\left...\right`.
fn find_matching_right(s: &str, from: usize) -> Option<usize> {
    let mut depth = 1usize;
    let mut pos = from;
    let bytes = s.as_bytes();
    while pos < s.len() {
        let rest = &s[pos..];
        let next_l = rest.find("\\left");
        let next_r = rest.find("\\right");
        match (next_l, next_r) {
            (Some(l), Some(r)) if l < r => {
                let abs = pos + l;
                let after = abs + "\\left".len();
                let is_word = bytes.get(after).is_none_or(|b| !b.is_ascii_alphabetic());
                if is_word {
                    depth += 1;
                }
                pos = after;
            }
            (_, Some(r)) => {
                let abs = pos + r;
                let after = abs + "\\right".len();
                let is_word = bytes.get(after).is_none_or(|b| !b.is_ascii_alphabetic());
                if is_word {
                    depth -= 1;
                    if depth == 0 {
                        return Some(abs);
                    }
                }
                pos = after;
            }
            _ => return None,
        }
    }
    None
}

/// Splits top-level `\middle|` occurrences (not inside nested `\left...\right`).
fn split_top_level_middle(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut pos = 0usize;
    let mut depth = 0usize;
    let bytes = s.as_bytes();
    while pos < s.len() {
        let rest = &s[pos..];
        if rest.starts_with("\\left") && bytes.get(pos + 5).is_none_or(|b| !b.is_ascii_alphabetic())
        {
            depth += 1;
            pos += 5;
            continue;
        }
        if rest.starts_with("\\right")
            && bytes.get(pos + 6).is_none_or(|b| !b.is_ascii_alphabetic())
        {
            depth = depth.saturating_sub(1);
            pos += 6;
            continue;
        }
        if depth == 0 && rest.starts_with("\\middle|") {
            parts.push(&s[start..pos]);
            pos += "\\middle|".len();
            start = pos;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        pos += ch.len_utf8();
    }
    parts.push(&s[start..]);
    parts
}

fn latex_symbol(cmd: &str) -> Option<&'static str> {
    match cmd {
        "alpha" => Some("α"),
        "beta" => Some("β"),
        "gamma" => Some("γ"),
        "delta" => Some("δ"),
        "epsilon" | "varepsilon" => Some("ε"),
        "zeta" => Some("ζ"),
        "eta" => Some("η"),
        "theta" | "vartheta" => Some("θ"),
        "iota" => Some("ι"),
        "kappa" => Some("κ"),
        "lambda" => Some("λ"),
        "mu" => Some("μ"),
        "nu" => Some("ν"),
        "xi" => Some("ξ"),
        "pi" => Some("π"),
        "rho" => Some("ρ"),
        "sigma" => Some("σ"),
        "tau" => Some("τ"),
        "phi" | "varphi" => Some("φ"),
        "chi" => Some("χ"),
        "psi" => Some("ψ"),
        "omega" => Some("ω"),
        "Gamma" => Some("Γ"),
        "Delta" => Some("Δ"),
        "Theta" => Some("Θ"),
        "Lambda" => Some("Λ"),
        "Xi" => Some("Ξ"),
        "Pi" => Some("Π"),
        "Sigma" => Some("Σ"),
        "Phi" => Some("Φ"),
        "Psi" => Some("Ψ"),
        "Omega" => Some("Ω"),
        "pm" => Some("±"),
        "mp" => Some("∓"),
        "times" => Some("×"),
        "div" => Some("÷"),
        "cdot" => Some("·"),
        "leq" | "le" | "leqslant" => Some("≤"),
        "geq" | "ge" | "geqslant" => Some("≥"),
        "neq" | "ne" => Some("≠"),
        "approx" => Some("≈"),
        "sim" => Some("∼"),
        "simeq" => Some("≃"),
        "cong" => Some("≅"),
        "doteq" => Some("≐"),
        "equiv" => Some("≡"),
        "propto" => Some("∝"),
        "infty" => Some("∞"),
        "partial" => Some("∂"),
        "nabla" => Some("∇"),
        "in" => Some("∈"),
        "notin" => Some("∉"),
        "subset" => Some("⊂"),
        "subseteq" => Some("⊆"),
        "supset" => Some("⊃"),
        "supseteq" => Some("⊇"),
        "cup" => Some("∪"),
        "cap" => Some("∩"),
        "forall" => Some("∀"),
        "exists" => Some("∃"),
        "emptyset" | "varnothing" => Some("∅"),
        "to" | "rightarrow" => Some("→"),
        "leftarrow" => Some("←"),
        "leftrightarrow" => Some("↔"),
        "mapsto" => Some("↦"),
        "Rightarrow" | "implies" => Some("⇒"),
        "Leftarrow" => Some("⇐"),
        "Leftrightarrow" | "iff" => Some("⇔"),
        "mid" => Some("|"),
        "ell" => Some("ℓ"),
        "circ" => Some("∘"),
        "oplus" => Some("⊕"),
        "otimes" => Some("⊗"),
        "dagger" => Some("†"),
        "ddagger" => Some("‡"),
        "neg" | "lnot" => Some("¬"),
        "land" | "wedge" => Some("∧"),
        "lor" | "vee" => Some("∨"),
        "dots" | "ldots" | "cdots" => Some("…"),
        "quad" | "qquad" => Some(" "),
        "setminus" => Some("∖"),
        "lceil" => Some("⌈"),
        "rceil" => Some("⌉"),
        "lfloor" => Some("⌊"),
        "rfloor" => Some("⌋"),
        "langle" => Some("⟨"),
        "rangle" => Some("⟩"),
        "lvert" | "rvert" => Some("|"),
        "lVert" | "rVert" => Some("‖"),
        "ast" => Some("∗"),
        "star" => Some("★"),
        "textunderscore" => Some("_"),
        _ => None,
    }
}

fn clean_omml_text_arg(raw: &str) -> String {
    let mut s = raw
        .replace("\\textunderscore{}", "_")
        .replace("\\textunderscore", "_")
        .replace("\\_", "_")
        .replace("\\%", "%")
        .replace("\\&", "&")
        .replace("\\{", "{")
        .replace("\\}", "}")
        .replace("\\,", " ")
        .replace("\\;", " ")
        .replace("\\:", " ")
        .replace("\\!", "")
        .replace("\\ ", " ")
        .replace('~', " ")
        .replace("---", "—")
        .replace("--", "–");

    // Unwrap nested text/code/enquote wrappers inside `\text{...}` (e.g. `\text{missing (VCF \enquote{\code{.}})}`)
    for _ in 0..4 {
        let before = s.clone();
        while let Some(pos) = s.find("\\enquote{") {
            if let Some((inner, after)) = read_braced(&s, pos + "\\enquote".len()) {
                s.replace_range(pos..after, &format!("“{inner}”"));
            } else {
                break;
            }
        }
        for cmd in [
            "\\code", "\\texttt", "\\text", "\\textrm", "\\textup", "\\textbf", "\\textit",
            "\\textsf", "\\mathrm", "\\mathbf",
        ] {
            let needle = format!("{cmd}{{");
            while let Some(pos) = s.find(&needle) {
                if let Some((inner, after)) = read_braced(&s, pos + cmd.len()) {
                    s.replace_range(pos..after, &inner);
                } else {
                    break;
                }
            }
        }
        if s == before {
            break;
        }
    }
    s
}

fn map_blackboard_bold(s: &str) -> Option<&'static str> {
    match s.trim() {
        "C" => Some("ℂ"),
        "E" => Some("𝔼"),
        "H" => Some("ℍ"),
        "I" => Some("𝕀"),
        "N" => Some("ℕ"),
        "P" => Some("ℙ"),
        "Q" => Some("ℚ"),
        "R" => Some("ℝ"),
        "Z" => Some("ℤ"),
        _ => None,
    }
}

fn map_calligraphic(s: &str) -> Option<&'static str> {
    match s.trim() {
        "A" => Some("𝒜"),
        "B" => Some("ℬ"),
        "C" => Some("𝒞"),
        "D" => Some("𝒟"),
        "E" => Some("ℰ"),
        "F" => Some("ℱ"),
        "G" => Some("𝒢"),
        "H" => Some("ℋ"),
        "I" => Some("ℐ"),
        "J" => Some("𝒥"),
        "K" => Some("𝒦"),
        "L" => Some("ℒ"),
        "M" => Some("ℳ"),
        "N" => Some("𝒩"),
        "O" => Some("𝒪"),
        "P" => Some("𝒫"),
        "Q" => Some("𝒬"),
        "R" => Some("ℛ"),
        "S" => Some("𝒮"),
        "T" => Some("𝒯"),
        "U" => Some("𝒰"),
        "V" => Some("𝒱"),
        "W" => Some("𝒲"),
        "X" => Some("𝒳"),
        "Y" => Some("𝒴"),
        "Z" => Some("𝒵"),
        _ => None,
    }
}

struct TokenBuf {
    out: String,
    last_start: usize,
}

impl TokenBuf {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: String::with_capacity(cap),
            last_start: 0,
        }
    }

    fn push(&mut self, s: String) {
        self.last_start = self.out.len();
        self.out.push_str(&s);
    }

    fn push_str_run(&mut self, text: &str) {
        self.last_start = self.out.len();
        if text.is_empty() {
            return;
        }
        let mrpr = if is_italic_math_symbol(text) {
            r#"<m:rPr><m:sty m:val="i"/></m:rPr>"#
        } else {
            r#"<m:rPr><m:nor/></m:rPr>"#
        };
        self.out.push_str("<m:r>");
        self.out.push_str(mrpr);
        self.out.push_str(W_RPR_MATH);
        self.out.push_str(r#"<m:t xml:space="preserve">"#);
        if text
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
        {
            self.out.push_str(text);
        } else {
            self.out.push_str(&xml_escape(text));
        }
        self.out.push_str("</m:t></m:r>");
    }

    fn push_char_run(&mut self, ch: char) {
        let out_ch = if ch == '-' { '−' } else { ch };
        let mrpr = if out_ch.is_ascii_alphabetic() || matches!(out_ch, 'α'..='ω' | 'ℓ') {
            r#"<m:rPr><m:sty m:val="i"/></m:rPr>"#
        } else {
            r#"<m:rPr><m:nor/></m:rPr>"#
        };
        self.last_start = self.out.len();
        self.out.push_str("<m:r>");
        self.out.push_str(mrpr);
        self.out.push_str(W_RPR_MATH);
        self.out.push_str(r#"<m:t xml:space="preserve">"#);
        match out_ch {
            '&' => self.out.push_str("&amp;"),
            '<' => self.out.push_str("&lt;"),
            '>' => self.out.push_str("&gt;"),
            '"' => self.out.push_str("&quot;"),
            '\'' => self.out.push_str("&apos;"),
            c if matches!(
                c as u32,
                0x09 | 0x0a
                    | 0x0d
                    | 0x20..=0x7e
                    | 0x85
                    | 0xa0..=0xd7ff
                    | 0xe000..=0xfffd
                    | 0x10000..=0x10ffff
            ) =>
            {
                self.out.push(c);
            }
            _ => {}
        }
        self.out.push_str("</m:t></m:r>");
    }

    fn pop(&mut self) -> Option<String> {
        if self.last_start < self.out.len() {
            Some(self.out.split_off(self.last_start))
        } else {
            None
        }
    }

    fn concat(self) -> String {
        self.out
    }
}

fn convert_expr_depth(input: &str, depth: usize) -> String {
    // Recursion ceiling (`MAX_MATH_DEPTH = 64`) prevents stack overflow on deeply nested `{...}` or `\frac`.
    if depth >= MAX_MATH_DEPTH {
        return m_run(input);
    }

    let mut tokens = TokenBuf::with_capacity(input.len().saturating_mul(240).min(16 * 1024 * 1024));
    let bytes = input.as_bytes();
    let mut braces: Option<BraceIndex> = None;
    let has_rbrace = bytes.contains(&b'}');
    let has_rbracket = bytes.contains(&b']');
    let has_right = input.contains("\\right");
    let mut pos = 0usize;

    while pos < bytes.len() {
        let b0 = bytes[pos];

        // Skip whitespace runs cleanly
        if b0.is_ascii_whitespace() {
            pos += 1;
            continue;
        }

        // Fast-path backslash commands, environments, \prescript, and \left...\right
        if b0 == b'\\' {
            let rest = &input[pos..];

            // Pre-script: \prescript{sup}{sub}{base}
            if rest.starts_with("\\prescript") {
                let after_cmd = pos + "\\prescript".len();
                let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                if let Some((sup, p1)) = idx.read_braced(input, after_cmd) {
                    if let Some((sub, p2)) = idx.read_braced(input, p1) {
                        if let Some((base, p3)) = idx.read_braced(input, p2) {
                            tokens.push(format!(
                                "<m:sPre><m:sub>{}</m:sub><m:sup>{}</m:sup><m:e>{}</m:e></m:sPre>",
                                convert_expr_depth(&sub, depth + 1),
                                convert_expr_depth(&sup, depth + 1),
                                convert_expr_depth(&base, depth + 1)
                            ));
                            pos = p3;
                            continue;
                        }
                    }
                }
            }

            // Environments: multiline eqArr (`align`, `aligned`, `split`, `gather`, `multline`, ...)
            // vs matrices (`pmatrix`, `bmatrix`, `Bmatrix`, `vmatrix`, `Vmatrix`, `smallmatrix`, `cases`, `array`)
            if has_rbrace && rest.starts_with("\\begin{") {
                let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                if let Some((env_name, after_open)) = idx.read_braced(input, pos + "\\begin".len())
                {
                    if let Some((end_start, end_after)) =
                        find_matching_env_end(input, &env_name, after_open)
                    {
                        let body = &input[after_open..end_start];
                        let env_xml = if let Some(spec) = math_env_spec(&env_name) {
                            if spec.is_multiline_env {
                                render_eq_arr_env(&env_name, body, depth + 1)
                            } else {
                                convert_expr_depth(body.trim(), depth + 1)
                            }
                        } else {
                            render_matrix_env(&env_name, body, depth + 1)
                        };
                        tokens.push(env_xml);
                        pos = end_after;
                        continue;
                    }
                }
            }

            // \left ... \right delimiters (with nesting support and optional \middle|)
            if has_right
                && rest.starts_with("\\left")
                && bytes.get(pos + 5).is_none_or(|b| !b.is_ascii_alphabetic())
            {
                let mut cur = pos + "\\left".len();
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() {
                    let (beg_chr, after_beg) = read_delim_token(input, cur);
                    if let Some(r_abs) = find_matching_right(input, after_beg) {
                        let inner_raw = &input[after_beg..r_abs];
                        let mut r_cur = r_abs + "\\right".len();
                        while r_cur < bytes.len() && bytes[r_cur].is_ascii_whitespace() {
                            r_cur += 1;
                        }
                        let (end_chr, after_end) = if r_cur < bytes.len() {
                            read_delim_token(input, r_cur)
                        } else {
                            (")".to_string(), r_cur)
                        };
                        let parts = split_top_level_middle(inner_raw);
                        let sep_attr = if parts.len() > 1 {
                            r#"<m:sepChr m:val="|"/>"#
                        } else {
                            ""
                        };
                        let mut d_xml = format!(
                            r#"<m:d><m:dPr><m:begChr m:val="{}"/><m:endChr m:val="{}"/><m:grow m:val="1"/>{sep_attr}</m:dPr>"#,
                            xml_escape(&beg_chr),
                            xml_escape(&end_chr)
                        );
                        for p in parts {
                            d_xml.push_str("<m:e>");
                            d_xml.push_str(&convert_expr_depth(p, depth + 1));
                            d_xml.push_str("</m:e>");
                        }
                        d_xml.push_str("</m:d>");
                        tokens.push(d_xml);
                        pos = after_end;
                        continue;
                    }
                }
            }

            // Commands starting with backslash
            let mut end = pos + 1;
            while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            if end == pos + 1 && end < bytes.len() {
                let ch = input[pos + 1..].chars().next().unwrap();
                let next_pos = pos + 1 + ch.len_utf8();
                match ch {
                    ',' | ';' | ':' | ' ' => tokens.push(m_run(" ")),
                    '!' => {}
                    _ => tokens.push(m_run(&ch.to_string())),
                }
                pos = next_pos;
                continue;
            }
            let cmd = &input[pos + 1..end];
            pos = end;

            match cmd {
                "frac" | "dfrac" | "tfrac" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((num, p1)) = idx.read_braced(input, pos) {
                        if let Some((den, p2)) = idx.read_braced(input, p1) {
                            tokens.push(format!(
                                "<m:f><m:num>{}</m:num><m:den>{}</m:den></m:f>",
                                convert_expr_depth(&num, depth + 1),
                                convert_expr_depth(&den, depth + 1)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "binom" | "tbinom" | "dbinom" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((top, p1)) = idx.read_braced(input, pos) {
                        if let Some((bot, p2)) = idx.read_braced(input, p1) {
                            tokens.push(format!(
                                r#"<m:d><m:dPr><m:begChr m:val="("/><m:endChr m:val=")"/></m:dPr><m:e><m:f><m:fPr><m:type m:val="noBar"/></m:fPr><m:num>{}</m:num><m:den>{}</m:den></m:f></m:e></m:d>"#,
                                convert_expr_depth(&top, depth + 1),
                                convert_expr_depth(&bot, depth + 1)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "sqrt" => {
                    let (deg_opt, p1) = if has_rbracket {
                        match read_bracketed(input, pos) {
                            Some((d, next)) => (Some(d), next),
                            None => (None, pos),
                        }
                    } else {
                        (None, pos)
                    };
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((rad, p2)) = idx.read_braced(input, p1) {
                        let rad_xml = match deg_opt {
                            Some(d) => format!(
                                "<m:rad><m:deg>{}</m:deg><m:e>{}</m:e></m:rad>",
                                convert_expr_depth(&d, depth + 1),
                                convert_expr_depth(&rad, depth + 1)
                            ),
                            None => format!(
                                r#"<m:rad><m:radPr><m:degHide m:val="1"/></m:radPr><m:deg/><m:e>{}</m:e></m:rad>"#,
                                convert_expr_depth(&rad, depth + 1)
                            ),
                        };
                        tokens.push(rad_xml);
                        pos = p2;
                        continue;
                    }
                }
                "boxed" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(format!(
                            "<m:borderBox><m:e>{}</m:e></m:borderBox>",
                            convert_expr_depth(&inner, depth + 1)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "overset" | "stackrel" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((lim, p1)) = idx.read_braced(input, pos) {
                        if let Some((base, p2)) = idx.read_braced(input, p1) {
                            tokens.push(format!(
                                "<m:limUpp><m:e>{}</m:e><m:lim>{}</m:lim></m:limUpp>",
                                convert_expr_depth(&base, depth + 1),
                                convert_expr_depth(&lim, depth + 1)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "underset" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((lim, p1)) = idx.read_braced(input, pos) {
                        if let Some((base, p2)) = idx.read_braced(input, p1) {
                            tokens.push(format!(
                                "<m:limLow><m:e>{}</m:e><m:lim>{}</m:lim></m:limLow>",
                                convert_expr_depth(&base, depth + 1),
                                convert_expr_depth(&lim, depth + 1)
                            ));
                            pos = p2;
                            continue;
                        }
                    }
                }
                "sum" | "int" | "prod" | "bigcup" | "bigcap" => {
                    let (sym, lim_loc) = match cmd {
                        "sum" => ("∑", "undOvr"),
                        "int" => ("∫", "subSup"),
                        "prod" => ("∏", "undOvr"),
                        "bigcup" => ("⋃", "undOvr"),
                        _ => ("⋂", "undOvr"),
                    };
                    let mut sub = String::new();
                    let mut sup = String::new();
                    let mut cur = pos;
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    for _ in 0..2 {
                        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                            cur += 1;
                        }
                        if cur < bytes.len() && bytes[cur] == b'_' {
                            if let Some((s, nxt)) = idx.read_braced(input, cur + 1) {
                                sub = s;
                                cur = nxt;
                            } else {
                                break;
                            }
                        } else if cur < bytes.len() && bytes[cur] == b'^' {
                            if let Some((s, nxt)) = idx.read_braced(input, cur + 1) {
                                sup = s;
                                cur = nxt;
                            } else {
                                break;
                            }
                        }
                    }
                    let (body_slice, after_body) = extract_nary_body(input, cur);
                    let sub_xml = convert_expr_depth(&sub, depth + 1);
                    let sup_xml = convert_expr_depth(&sup, depth + 1);
                    let body_xml = if body_slice.is_empty() {
                        m_run(" ")
                    } else {
                        convert_expr_depth(body_slice, depth + 1)
                    };
                    // ISO/IEC 29500 CT_NaryPr XSD order: chr -> limLoc -> grow -> subHide -> supHide
                    let sub_hide = if sub_xml.is_empty() {
                        r#"<m:subHide m:val="1"/>"#
                    } else {
                        ""
                    };
                    let sup_hide = if sup_xml.is_empty() {
                        r#"<m:supHide m:val="1"/>"#
                    } else {
                        ""
                    };
                    tokens.push(format!(
                        r#"<m:nary><m:naryPr><m:chr m:val="{sym}"/><m:limLoc m:val="{lim_loc}"/><m:grow m:val="1"/>{sub_hide}{sup_hide}</m:naryPr><m:sub>{sub_xml}</m:sub><m:sup>{sup_xml}</m:sup><m:e>{body_xml}</m:e></m:nary>"#
                    ));
                    pos = after_body;
                    continue;
                }
                "hat" | "widehat" | "bar" | "tilde" | "widetilde" | "vec" | "dot" => {
                    let acc = match cmd {
                        "hat" | "widehat" => "̂",
                        "bar" => "̄",
                        "tilde" | "widetilde" => "̃",
                        "vec" => "⃗",
                        _ => "̇",
                    };
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:acc><m:accPr><m:chr m:val="{acc}"/></m:accPr><m:e>{}</m:e></m:acc>"#,
                            convert_expr_depth(&inner, depth + 1)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "overline" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:bar><m:barPr><m:pos m:val="top"/></m:barPr><m:e>{}</m:e></m:bar>"#,
                            convert_expr_depth(&inner, depth + 1)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "text" | "textrm" | "textup" | "textit" | "textbf" | "texttt" | "textsf"
                | "operatorname" | "code" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(m_run(&clean_omml_text_arg(&inner)));
                        pos = p1;
                        continue;
                    }
                }
                "enquote" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(m_run(&format!("“{}”", clean_omml_text_arg(&inner))));
                        pos = p1;
                        continue;
                    }
                }
                "mathbb" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        if let Some(bb) = map_blackboard_bold(&inner) {
                            tokens.push(m_run(bb));
                        } else if inner.contains('\\') || inner.contains('_') || inner.contains('^')
                        {
                            tokens.push(convert_expr_depth(&inner, depth + 1));
                        } else {
                            tokens.push(m_run(&inner));
                        }
                        pos = p1;
                        continue;
                    }
                }
                "mathcal" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        if let Some(cal) = map_calligraphic(&inner) {
                            tokens.push(m_run(cal));
                        } else if inner.contains('\\') || inner.contains('_') || inner.contains('^')
                        {
                            tokens.push(convert_expr_depth(&inner, depth + 1));
                        } else {
                            tokens.push(m_run(&inner));
                        }
                        pos = p1;
                        continue;
                    }
                }
                "mathbf" | "bm" | "boldsymbol" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        if inner.contains('\\') || inner.contains('_') || inner.contains('^') {
                            tokens.push(convert_expr_depth(&inner, depth + 1));
                        } else {
                            tokens.push(m_run_styled(&inner, cmd == "mathbf", true));
                        }
                        pos = p1;
                        continue;
                    }
                }
                "mathrm" | "mathfrak" | "mathscr" | "mathsf" | "mathtt" | "mathit" | "mathbin"
                | "mathrel" | "mathord" | "mathop" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        if inner.contains('\\') || inner.contains('_') || inner.contains('^') {
                            tokens.push(convert_expr_depth(&inner, depth + 1));
                        } else {
                            tokens.push(m_run_styled(&inner, cmd != "mathit", false));
                        }
                        pos = p1;
                        continue;
                    }
                }
                "substack" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        let rows = split_top_level_row_breaks(&inner);
                        if rows.len() > 1 {
                            let mut arr = format!("<m:eqArr>{EQ_ARR_PR}");
                            for r in rows {
                                let rt = r.trim();
                                if !rt.is_empty() {
                                    arr.push_str("<m:e>");
                                    arr.push_str(&convert_expr_depth(rt, depth + 1));
                                    arr.push_str("</m:e>");
                                }
                            }
                            arr.push_str("</m:eqArr>");
                            tokens.push(arr);
                        } else {
                            tokens.push(convert_expr_depth(inner.trim(), depth + 1));
                        }
                        pos = p1;
                        continue;
                    }
                }
                "big" | "Big" | "bigg" | "Bigg" | "bigl" | "bigr" | "Bigl" | "Bigr" | "biggl"
                | "biggr" | "Biggl" | "Biggr" | "bigm" | "Bigm" | "biggm" | "Biggm" => {
                    continue;
                }
                "bra" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:d><m:dPr><m:begChr m:val="⟨"/><m:endChr m:val="|"/></m:dPr><m:e>{}</m:e></m:d>"#,
                            convert_expr_depth(&inner, depth + 1)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "ket" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(format!(
                            r#"<m:d><m:dPr><m:begChr m:val="|"/><m:endChr m:val="⟩"/></m:dPr><m:e>{}</m:e></m:d>"#,
                            convert_expr_depth(&inner, depth + 1)
                        ));
                        pos = p1;
                        continue;
                    }
                }
                "sin" | "cos" | "tan" | "log" | "ln" | "exp" | "lim" | "max" | "min" | "sup"
                | "inf" | "arg" | "Pr" | "det" | "dim" | "ker" | "clip" | "Var" | "Cov"
                | "Corr" | "logit" | "sgn" | "sign" => {
                    // Emit upright Cambria Math runs rather than empty `<m:func><m:e/></m:func>`
                    // (which Word renders as a dotted placeholder box □). Limit-bearing operators
                    // followed by `_{...}` attach their subscript underneath via `<m:limLow>`.
                    let fn_run = m_run_styled(cmd, true, false);
                    let is_lim_fn = matches!(cmd, "lim" | "max" | "min" | "sup" | "inf");
                    if is_lim_fn {
                        let mut cur = pos;
                        while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                            cur += 1;
                        }
                        if cur < bytes.len() && bytes[cur] == b'_' {
                            let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                            if let Some((sub_lim, nxt)) = idx.read_braced(input, cur + 1) {
                                tokens.push(format!(
                                    "<m:limLow><m:e>{fn_run}</m:e><m:lim>{}</m:lim></m:limLow>",
                                    convert_expr_depth(&sub_lim, depth + 1)
                                ));
                                pos = nxt;
                                continue;
                            }
                        }
                    }
                    tokens.push(fn_run);
                    continue;
                }
                "lfloor" | "lceil" => {
                    let (close_cmd, beg_ch, end_ch) = if cmd == "lfloor" {
                        ("\\rfloor", "⌊", "⌋")
                    } else {
                        ("\\rceil", "⌈", "⌉")
                    };
                    if let Some((inner_end, after_close)) =
                        find_matching_cmd_pair(input, pos, &format!("\\{cmd}"), close_cmd)
                    {
                        let inner_xml = convert_expr_depth(&input[pos..inner_end], depth + 1);
                        tokens.push(format!(
                            r#"<m:d><m:dPr><m:begChr m:val="{beg_ch}"/><m:endChr m:val="{end_ch}"/><m:grow m:val="1"/></m:dPr><m:e>{inner_xml}</m:e></m:d>"#
                        ));
                        pos = after_close;
                        continue;
                    }
                    tokens.push_str_run(beg_ch);
                    continue;
                }
                "displaystyle" | "textstyle" | "scriptstyle" | "limits" | "nolimits" | "notag"
                | "nonumber" => {
                    continue;
                }
                "label" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((_, p1)) = idx.read_braced(input, pos) {
                        pos = p1;
                    }
                    continue;
                }
                "tag" => {
                    let mut cur = pos;
                    if bytes.get(cur) == Some(&b'*') {
                        cur += 1;
                    }
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((_, p1)) = idx.read_braced(input, cur) {
                        pos = p1;
                    }
                    continue;
                }
                "intertext" | "shortintertext" => {
                    let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
                    if let Some((inner, p1)) = idx.read_braced(input, pos) {
                        tokens.push(m_run(&inner));
                        pos = p1;
                    }
                    continue;
                }
                _ => {
                    if let Some(sym) = latex_symbol(cmd) {
                        tokens.push_str_run(sym);
                    } else if !cmd.is_empty() {
                        tokens.push_str_run(cmd);
                    }
                    continue;
                }
            }
            continue;
        }

        // Subscript / Superscript attached to preceding token
        if bytes[pos] == b'^' || bytes[pos] == b'_' {
            let op_ch = bytes[pos] as char;
            let base = tokens.pop().unwrap_or_else(|| m_run(""));
            let mut sub: Option<String> = None;
            let mut sup: Option<String> = None;
            let mut cur = pos;
            let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
            for _ in 0..2 {
                while cur < bytes.len() && bytes[cur].is_ascii_whitespace() {
                    cur += 1;
                }
                if cur < bytes.len() && bytes[cur] == b'_' && sub.is_none() {
                    if let Some((s, nxt)) = idx.read_braced(input, cur + 1) {
                        sub = Some(s);
                        cur = nxt;
                    } else {
                        break;
                    }
                } else if cur < bytes.len() && bytes[cur] == b'^' && sup.is_none() {
                    if let Some((s, nxt)) = idx.read_braced(input, cur + 1) {
                        sup = Some(s);
                        cur = nxt;
                    } else {
                        break;
                    }
                }
            }
            match (sub, sup) {
                (Some(sb), Some(sp)) => {
                    tokens.push(format!(
                        "<m:sSubSup><m:e>{base}</m:e><m:sub>{}</m:sub><m:sup>{}</m:sup></m:sSubSup>",
                        convert_expr_depth(&sb, depth + 1),
                        convert_expr_depth(&sp, depth + 1)
                    ));
                    pos = cur.max(pos + 1);
                }
                (Some(sb), None) => {
                    tokens.push(format!(
                        "<m:sSub><m:e>{base}</m:e><m:sub>{}</m:sub></m:sSub>",
                        convert_expr_depth(&sb, depth + 1)
                    ));
                    pos = cur.max(pos + 1);
                }
                (None, Some(sp)) => {
                    tokens.push(format!(
                        "<m:sSup><m:e>{base}</m:e><m:sup>{}</m:sup></m:sSup>",
                        convert_expr_depth(&sp, depth + 1)
                    ));
                    pos = cur.max(pos + 1);
                }
                (None, None) => {
                    // Prevent infinite loop on trailing `^`, `_`, or unclosed `x^{abc`.
                    if !base.is_empty() {
                        tokens.push(base);
                    }
                    tokens.push(m_run(&op_ch.to_string()));
                    pos += 1;
                }
            }
            continue;
        }

        // Grouped braces { ... }
        if b0 == b'{' && has_rbrace {
            let idx = braces.get_or_insert_with(|| BraceIndex::build(input));
            if let Some((inner, nxt)) = idx.read_braced(input, pos) {
                tokens.push(convert_expr_depth(&inner, depth + 1));
                pos = nxt;
                continue;
            }
        }

        // Plain character (fast ASCII path avoids UTF-8 char decoding per byte)
        if b0 < 0x80 {
            tokens.push_char_run(b0 as char);
            pos += 1;
        } else {
            let ch = input[pos..].chars().next().unwrap();
            tokens.push_char_run(ch);
            pos += ch.len_utf8();
        }
    }

    tokens.concat()
}

fn read_delim_token(s: &str, pos: usize) -> (String, usize) {
    if s[pos..].starts_with("\\{") {
        ("{".into(), pos + 2)
    } else if s[pos..].starts_with("\\}") {
        ("}".into(), pos + 2)
    } else if s[pos..].starts_with("\\|") {
        ("‖".into(), pos + 2)
    } else if s[pos..].starts_with("\\langle") {
        ("⟨".into(), pos + "\\langle".len())
    } else if s[pos..].starts_with("\\rangle") {
        ("⟩".into(), pos + "\\rangle".len())
    } else if s[pos..].starts_with("\\lceil") {
        ("⌈".into(), pos + "\\lceil".len())
    } else if s[pos..].starts_with("\\rceil") {
        ("⌉".into(), pos + "\\rceil".len())
    } else if s[pos..].starts_with("\\lfloor") {
        ("⌊".into(), pos + "\\lfloor".len())
    } else if s[pos..].starts_with("\\rfloor") {
        ("⌋".into(), pos + "\\rfloor".len())
    } else if s[pos..].starts_with("\\lvert") {
        ("|".into(), pos + "\\lvert".len())
    } else if s[pos..].starts_with("\\rvert") {
        ("|".into(), pos + "\\rvert".len())
    } else if s[pos..].starts_with("\\lVert") {
        ("‖".into(), pos + "\\lVert".len())
    } else if s[pos..].starts_with("\\rVert") {
        ("‖".into(), pos + "\\rVert".len())
    } else if s[pos..].starts_with('.') {
        (String::new(), pos + 1)
    } else {
        let ch = s[pos..].chars().next().unwrap_or('(');
        (ch.to_string(), pos + ch.len_utf8())
    }
}

fn find_matching_cmd_pair(
    s: &str,
    from: usize,
    open_cmd: &str,
    close_cmd: &str,
) -> Option<(usize, usize)> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut pos = from;
    while pos < s.len() {
        let rest = &s[pos..];
        let next_o = rest.find(open_cmd);
        let next_c = rest.find(close_cmd);
        match (next_o, next_c) {
            (Some(o), Some(c)) if o < c => {
                let abs = pos + o;
                let after = abs + open_cmd.len();
                if bytes.get(after).is_none_or(|b| !b.is_ascii_alphabetic()) {
                    depth += 1;
                }
                pos = after;
            }
            (_, Some(c)) => {
                let abs = pos + c;
                let after = abs + close_cmd.len();
                if bytes.get(after).is_none_or(|b| !b.is_ascii_alphabetic()) {
                    depth -= 1;
                    if depth == 0 {
                        return Some((abs, after));
                    }
                }
                pos = after;
            }
            _ => return None,
        }
    }
    None
}

/// Scans the summand/integrand body following `\sum_{...}^{...}` up to the next top-level
/// relation, separator, or additive operator so `<m:nary><m:e>` wraps its body natively in Word.
fn extract_nary_body(s: &str, from: usize) -> (&str, usize) {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut pos = from;
    while pos < n && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let start = pos;
    let mut j = pos;
    let mut bdepth = 0usize;
    let mut pdepth = 0usize;
    let mut sdepth = 0usize;
    let mut ldepth = 0usize;
    let mut edepth = 0usize;

    while j < n {
        let rest = &s[j..];
        if rest.starts_with("\\begin{") {
            edepth += 1;
            j += 7;
            continue;
        }
        if rest.starts_with("\\end{") {
            if edepth == 0 {
                break;
            }
            edepth -= 1;
            j += 5;
            continue;
        }
        if rest.starts_with("\\left") && bytes.get(j + 5).is_none_or(|b| !b.is_ascii_alphabetic()) {
            let (_, nxt) = read_delim_token(s, j + 5);
            ldepth += 1;
            j = nxt.max(j + 5);
            continue;
        }
        if rest.starts_with("\\right") && bytes.get(j + 6).is_none_or(|b| !b.is_ascii_alphabetic())
        {
            if ldepth == 0 {
                break;
            }
            let (_, nxt) = read_delim_token(s, j + 6);
            ldepth -= 1;
            j = nxt.max(j + 6);
            continue;
        }
        let at_top = bdepth == 0 && pdepth == 0 && sdepth == 0 && ldepth == 0 && edepth == 0;
        let b = bytes[j];
        if b == b'\\' {
            if j + 1 >= n {
                j += 1;
                break;
            }
            if bytes[j + 1] == b'\\' {
                if at_top {
                    break;
                }
                j += 2;
                continue;
            }
            if !bytes[j + 1].is_ascii_alphabetic() {
                if let Some(ch) = s[j + 1..].chars().next() {
                    j += 1 + ch.len_utf8();
                } else {
                    j += 1;
                }
                continue;
            }
            let mut end = j + 1;
            while end < n && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            let cname = &s[j + 1..end];
            if at_top {
                if matches!(
                    cname,
                    "le" | "leq"
                        | "leqslant"
                        | "ge"
                        | "geq"
                        | "geqslant"
                        | "ne"
                        | "neq"
                        | "approx"
                        | "equiv"
                        | "sim"
                        | "simeq"
                        | "propto"
                        | "iff"
                        | "implies"
                        | "Rightarrow"
                        | "Leftarrow"
                        | "Leftrightarrow"
                        | "leftrightarrow"
                        | "to"
                        | "rightarrow"
                        | "leftarrow"
                        | "quad"
                        | "qquad"
                ) {
                    break;
                }
                if matches!(cname, "pm" | "mp") && !s[start..j].trim().is_empty() {
                    break;
                }
            }
            j = end;
            continue;
        }
        match b {
            b'{' => bdepth += 1,
            b'}' => {
                if bdepth == 0 {
                    break;
                }
                bdepth -= 1;
            }
            b'(' => pdepth += 1,
            b')' => {
                if pdepth == 0 {
                    break;
                }
                pdepth -= 1;
            }
            b'[' => sdepth += 1,
            b']' => {
                if sdepth == 0 {
                    break;
                }
                sdepth -= 1;
            }
            b'=' | b',' | b';' | b'<' | b'>' | b'&' if at_top => break,
            b'+' | b'-' if at_top && !s[start..j].trim().is_empty() => break,
            _ => {}
        }
        if b < 0x80 {
            j += 1;
        } else if let Some(ch) = rest.chars().next() {
            j += ch.len_utf8();
        } else {
            break;
        }
    }
    (s[start..j].trim(), j)
}

fn render_matrix_env(env_name: &str, body: &str, depth: usize) -> String {
    let (beg, end) = match env_name {
        "pmatrix" => ("(", ")"),
        "bmatrix" => ("[", "]"),
        "Bmatrix" => ("{", "}"),
        "vmatrix" => ("|", "|"),
        "Vmatrix" => ("‖", "‖"),
        "cases" => ("{", ""),
        _ => ("", ""),
    };
    let effective_body = if env_name == "array" {
        strip_env_leading_args(body, true)
    } else {
        body.to_string()
    };
    let mut m_xml = if env_name == "cases" {
        String::from(
            r#"<m:m><m:mPr><m:mcs><m:mc><m:mcPr><m:count m:val="2"/><m:mcJc m:val="left"/></m:mcPr></m:mc></m:mcs></m:mPr>"#,
        )
    } else {
        String::from("<m:m>")
    };
    for row in split_top_level_row_breaks(&effective_body) {
        let trimmed = row.trim();
        if trimmed.is_empty() {
            continue;
        }
        m_xml.push_str("<m:mr>");
        for cell in split_top_level_amp(trimmed) {
            m_xml.push_str("<m:e>");
            m_xml.push_str(&convert_expr_depth(cell.trim(), depth));
            m_xml.push_str("</m:e>");
        }
        m_xml.push_str("</m:mr>");
    }
    m_xml.push_str("</m:m>");
    if beg.is_empty() && end.is_empty() {
        m_xml
    } else {
        format!(
            r#"<m:d><m:dPr><m:begChr m:val="{}"/><m:endChr m:val="{}"/><m:grow m:val="1"/></m:dPr><m:e>{m_xml}</m:e></m:d>"#,
            xml_escape(beg),
            xml_escape(end)
        )
    }
}

// --- Reverse OMML -> LaTeX parser ---

fn is_omml_tag_start(s: &str, open_prefix: &str) -> bool {
    if !s.starts_with(open_prefix) {
        return false;
    }
    matches!(
        s.as_bytes().get(open_prefix.len()),
        Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
    )
}

/// Extracts the inner XML of every `<m:oMath>` element (correctly ignoring `<m:oMathPara>`).
fn extract_all_omath_inners(xml: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let prefix = "<m:oMath";
    while let Some(rel) = xml[pos..].find(prefix) {
        let start = pos + rel;
        if !is_omml_tag_start(&xml[start..], prefix) {
            pos = start + prefix.len();
            continue;
        }
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt_rel + 1;
        if xml.as_bytes().get(start + gt_rel.saturating_sub(1)) == Some(&b'/') {
            pos = open_end;
            continue;
        }
        if let Some((inner_end, full_end)) = find_matching_close(xml, "m:oMath", open_end) {
            out.push(&xml[open_end..inner_end]);
            pos = full_end;
        } else {
            pos = open_end;
        }
    }
    out
}

fn find_matching_close(xml: &str, tag: &str, after_open_gt: usize) -> Option<(usize, usize)> {
    let open_prefix = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut depth = 1usize;
    let mut pos = after_open_gt;
    let bytes = xml.as_bytes();
    while pos < xml.len() {
        let rest = &xml[pos..];
        let next_o = rest.find(&open_prefix);
        let next_c = rest.find(&close);
        match (next_o, next_c) {
            (Some(o), Some(c)) if o < c => {
                let abs = pos + o;
                let after_name = abs + open_prefix.len();
                let is_tag = matches!(
                    bytes.get(after_name),
                    Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
                );
                if is_tag {
                    if let Some(gt_rel) = xml[abs..].find('>') {
                        let gt_abs = abs + gt_rel;
                        let self_closing = bytes.get(gt_abs.saturating_sub(1)) == Some(&b'/');
                        if !self_closing {
                            depth += 1;
                        }
                        pos = gt_abs + 1;
                        continue;
                    }
                }
                pos = after_name;
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some((pos + c, pos + c + close.len()));
                }
                pos += c + close.len();
            }
            _ => return None,
        }
    }
    None
}

fn extract_child_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_prefix = format!("<{tag}");
    let mut pos = 0usize;
    let bytes = xml.as_bytes();
    while let Some(rel) = xml[pos..].find(&open_prefix) {
        let start = pos + rel;
        let after_name = start + open_prefix.len();
        if matches!(
            bytes.get(after_name),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        ) {
            let gt = start + xml[start..].find('>')?;
            if bytes.get(gt.saturating_sub(1)) == Some(&b'/') {
                return Some("");
            }
            let (end_inner, _) = find_matching_close(xml, tag, gt + 1)?;
            return Some(&xml[gt + 1..end_inner]);
        }
        pos = after_name;
    }
    None
}

fn extract_m_val(chunk: &str, child_tag: &str) -> Option<String> {
    let needle = format!("<{child_tag}");
    let pos = chunk.find(&needle)?;
    let gt = pos + chunk[pos..].find('>')?;
    let tag = &chunk[pos..=gt];
    let v_pos = tag.find(r#"m:val=""#)? + r#"m:val=""#.len();
    let v_end = tag[v_pos..].find('"')?;
    Some(xml_unescape(&tag[v_pos..v_pos + v_end]))
}

fn parse_omml_seq_depth(xml: &str, depth: usize) -> String {
    // Mirror forward `MAX_MATH_DEPTH` ceiling on reverse `<m:oMath>` / `<m:eqArr>` traversal.
    if depth >= MAX_MATH_DEPTH {
        return String::new();
    }
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(lt_rel) = xml[pos..].find("<m:") else {
            break;
        };
        let start = pos + lt_rel;
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt_rel + 1;
        let header = &xml[start + 1..start + gt_rel];
        let self_closing = header.ends_with('/');
        let tag_name = header
            .trim_end_matches('/')
            .split_whitespace()
            .next()
            .unwrap_or("");
        if self_closing {
            if tag_name == "m:aln" {
                if !out.is_empty() && !out.ends_with(' ') {
                    out.push(' ');
                }
                out.push_str("& ");
            }
            pos = open_end;
            continue;
        }
        let Some((inner_end, full_end)) = find_matching_close(xml, tag_name, open_end) else {
            pos = open_end;
            continue;
        };
        let inner = &xml[open_end..inner_end];

        match tag_name {
            "m:r" => {
                let has_aln =
                    extract_child_inner(inner, "m:rPr").is_some_and(|rpr| rpr.contains("<m:aln"));
                let text = extract_child_inner(inner, "m:t")
                    .map(xml_unescape)
                    .unwrap_or_default()
                    .replace('−', "-");
                let escaped_text = if text.contains('&') {
                    text.replace('&', "\\&")
                } else {
                    text
                };
                if has_aln {
                    if !out.is_empty() && !out.ends_with(' ') {
                        out.push(' ');
                    }
                    out.push('&');
                    if escaped_text.is_empty() {
                        out.push(' ');
                    } else {
                        let first_ch = escaped_text.chars().next().unwrap_or(' ');
                        let is_rel = matches!(
                            first_ch,
                            '=' | '<'
                                | '>'
                                | '+'
                                | '-'
                                | '≤'
                                | '≥'
                                | '≠'
                                | '≈'
                                | '≡'
                                | '∼'
                                | '∈'
                                | '⊂'
                                | '⊆'
                                | '→'
                                | '⇒'
                                | '⇔'
                        );
                        if !is_rel && !first_ch.is_whitespace() {
                            out.push(' ');
                        }
                    }
                }
                out.push_str(&escaped_text);
            }
            "m:f" => {
                let num = extract_child_inner(inner, "m:num")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let den = extract_child_inner(inner, "m:den")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                if inner.contains(r#"m:val="noBar""#) {
                    out.push_str(&format!("\\binom{{{num}}}{{{den}}}"));
                } else {
                    out.push_str(&format!("\\frac{{{num}}}{{{den}}}"));
                }
            }
            "m:rad" => {
                let deg = extract_child_inner(inner, "m:deg")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                if deg.trim().is_empty() {
                    out.push_str(&format!("\\sqrt{{{e}}}"));
                } else {
                    out.push_str(&format!("\\sqrt[{deg}]{{{e}}}"));
                }
            }
            "m:sSup" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("{e}^{{{sp}}}"));
            }
            "m:sSub" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let sb = extract_child_inner(inner, "m:sub")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("{e}_{{{sb}}}"));
            }
            "m:sSubSup" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let sb = extract_child_inner(inner, "m:sub")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("{e}_{{{sb}}}^{{{sp}}}"));
            }
            "m:sPre" => {
                let sb = extract_child_inner(inner, "m:sub")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("\\prescript{{{sp}}}{{{sb}}}{{{e}}}"));
            }
            "m:nary" => {
                let sym = extract_m_val(inner, "m:chr").unwrap_or_else(|| "∫".into());
                let cmd = match sym.as_str() {
                    "∑" => "\\sum",
                    "∏" => "\\prod",
                    "⋃" => "\\bigcup",
                    "⋂" => "\\bigcap",
                    _ => "\\int",
                };
                let sb = extract_child_inner(inner, "m:sub")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let sp = extract_child_inner(inner, "m:sup")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(cmd);
                if !sb.is_empty() {
                    out.push_str(&format!("_{{{sb}}}"));
                }
                if !sp.is_empty() {
                    out.push_str(&format!("^{{{sp}}}"));
                }
                if !e.is_empty() {
                    out.push(' ');
                    out.push_str(&e);
                }
            }
            "m:borderBox" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("\\boxed{{{e}}}"));
            }
            "m:limUpp" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let lim = extract_child_inner(inner, "m:lim")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("\\overset{{{lim}}}{{{e}}}"));
            }
            "m:limLow" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let lim = extract_child_inner(inner, "m:lim")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("\\underset{{{lim}}}{{{e}}}"));
            }
            "m:bar" => {
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("\\overline{{{e}}}"));
            }
            "m:acc" => {
                let chr = extract_m_val(inner, "m:chr").unwrap_or_else(|| "̂".into());
                let cmd = match chr.as_str() {
                    "̄" => "\\bar",
                    "̃" => "\\tilde",
                    "⃗" => "\\vec",
                    "̇" => "\\dot",
                    _ => "\\hat",
                };
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("{cmd}{{{e}}}"));
            }
            "m:func" => {
                let fname = extract_child_inner(inner, "m:fName")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                let e = extract_child_inner(inner, "m:e")
                    .map(|s| parse_omml_seq_depth(s, depth + 1))
                    .unwrap_or_default();
                out.push_str(&format!("\\{fname}"));
                if !e.is_empty() {
                    out.push_str(&format!("({e})"));
                }
            }
            "m:d" => {
                let beg = extract_m_val(inner, "m:begChr").unwrap_or_else(|| "(".into());
                let end = extract_m_val(inner, "m:endChr").unwrap_or_else(|| ")".into());
                let sep = extract_m_val(inner, "m:sepChr").unwrap_or_default();
                let mut e_parts = Vec::new();
                let mut scan = inner;
                while let Some(ep) = scan.find("<m:e") {
                    if !is_omml_tag_start(&scan[ep..], "<m:e") {
                        scan = &scan[ep + 4..];
                        continue;
                    }
                    let Some(gt) = scan[ep..].find('>') else {
                        break;
                    };
                    let after_e = ep + gt + 1;
                    if scan.as_bytes().get(ep + gt.saturating_sub(1)) == Some(&b'/') {
                        e_parts.push(String::new());
                        scan = &scan[after_e..];
                        continue;
                    }
                    if let Some((e_end, e_full)) = find_matching_close(scan, "m:e", after_e) {
                        e_parts.push(parse_omml_seq_depth(&scan[after_e..e_end], depth + 1));
                        scan = &scan[e_full..];
                    } else {
                        break;
                    }
                }
                let joined = if sep.is_empty() {
                    e_parts.join(", ")
                } else {
                    e_parts.join(&format!(" \\middle{sep} "))
                };
                if e_parts.len() == 1 && e_parts[0].starts_with("\\binom{") {
                    out.push_str(&e_parts[0]);
                } else if e_parts.len() == 1 && beg == "{" && end.is_empty() {
                    let only = e_parts[0].trim();
                    if let Some(mat_body) = only
                        .strip_prefix("\\begin{matrix}")
                        .and_then(|s| s.strip_suffix("\\end{matrix}"))
                    {
                        out.push_str(&format!("\\begin{{cases}}{mat_body}\\end{{cases}}"));
                    } else if let Some(aln_body) = only
                        .strip_prefix("\\begin{aligned}")
                        .and_then(|s| s.strip_suffix("\\end{aligned}"))
                    {
                        out.push_str(&format!(
                            "\\begin{{cases}}{}\\end{{cases}}",
                            aln_body.trim()
                        ));
                    } else {
                        out.push_str(&format!("\\left\\{{{only}\\right."));
                    }
                } else if e_parts.len() == 1
                    && e_parts[0].trim().starts_with("\\begin{matrix}")
                    && e_parts[0].trim().ends_with("\\end{matrix}")
                {
                    let only = e_parts[0].trim();
                    let mat_body =
                        &only["\\begin{matrix}".len()..only.len() - "\\end{matrix}".len()];
                    match (beg.as_str(), end.as_str()) {
                        ("[", "]") => {
                            out.push_str(&format!("\\begin{{bmatrix}}{mat_body}\\end{{bmatrix}}"));
                        }
                        ("{", "}") => {
                            out.push_str(&format!("\\begin{{Bmatrix}}{mat_body}\\end{{Bmatrix}}"));
                        }
                        ("|", "|") => {
                            out.push_str(&format!("\\begin{{vmatrix}}{mat_body}\\end{{vmatrix}}"));
                        }
                        ("‖", "‖") => {
                            out.push_str(&format!("\\begin{{Vmatrix}}{mat_body}\\end{{Vmatrix}}"));
                        }
                        ("(", ")") => {
                            out.push_str(&format!("\\left({only}\\right)"));
                        }
                        _ => {
                            out.push_str(&format!("{beg}{only}{end}"));
                        }
                    }
                } else if !sep.is_empty() {
                    let beg_tex = reverse_delim_to_latex(&beg);
                    let end_tex = reverse_delim_to_latex(&end);
                    out.push_str(&format!("\\left{beg_tex}{joined}\\right{end_tex}"));
                } else {
                    out.push_str(&format!("{beg}{joined}{end}"));
                }
            }
            "m:eqArr" => {
                // Reverse-decode `<m:eqArr>` rows (`<m:e>`) + `<m:aln/>` anchors back into a canonical
                // `\begin{aligned} ... \\ ... \end{aligned}` block for idempotent LaTeX <-> DOCX round-trip.
                let mut rows = Vec::new();
                let mut scan = inner;
                while let Some(ep) = scan.find("<m:e") {
                    if !is_omml_tag_start(&scan[ep..], "<m:e") {
                        scan = &scan[ep + 4..];
                        continue;
                    }
                    let Some(gt) = scan[ep..].find('>') else {
                        break;
                    };
                    let after_e = ep + gt + 1;
                    if scan.as_bytes().get(ep + gt.saturating_sub(1)) == Some(&b'/') {
                        scan = &scan[after_e..];
                        continue;
                    }
                    if let Some((e_end, e_full)) = find_matching_close(scan, "m:e", after_e) {
                        let row_tex = parse_omml_seq_depth(&scan[after_e..e_end], depth + 1)
                            .trim()
                            .to_string();
                        if !row_tex.is_empty() {
                            rows.push(row_tex);
                        }
                        scan = &scan[e_full..];
                    } else {
                        break;
                    }
                }
                if !rows.is_empty() {
                    out.push_str(&format!(
                        "\\begin{{aligned}} {} \\end{{aligned}}",
                        rows.join(" \\\\ ")
                    ));
                }
            }
            "m:m" => {
                let mut rows = Vec::new();
                let mut scan = inner;
                while let Some(rp) = scan.find("<m:mr") {
                    if !is_omml_tag_start(&scan[rp..], "<m:mr") {
                        scan = &scan[rp + 5..];
                        continue;
                    }
                    let Some(rgt) = scan[rp..].find('>') else {
                        break;
                    };
                    let after_r = rp + rgt + 1;
                    if let Some((r_end, r_full)) = find_matching_close(scan, "m:mr", after_r) {
                        let r_inner = &scan[after_r..r_end];
                        let mut cells = Vec::new();
                        let mut cscan = r_inner;
                        while let Some(cp) = cscan.find("<m:e") {
                            if !is_omml_tag_start(&cscan[cp..], "<m:e") {
                                cscan = &cscan[cp + 4..];
                                continue;
                            }
                            let Some(cgt) = cscan[cp..].find('>') else {
                                break;
                            };
                            let after_c = cp + cgt + 1;
                            if cscan.as_bytes().get(cp + cgt.saturating_sub(1)) == Some(&b'/') {
                                cells.push(String::new());
                                cscan = &cscan[after_c..];
                                continue;
                            }
                            if let Some((c_end, c_full)) =
                                find_matching_close(cscan, "m:e", after_c)
                            {
                                cells.push(
                                    parse_omml_seq_depth(&cscan[after_c..c_end], depth + 1)
                                        .trim()
                                        .to_string(),
                                );
                                cscan = &cscan[c_full..];
                            } else {
                                break;
                            }
                        }
                        rows.push(cells.join(" & "));
                        scan = &scan[r_full..];
                    } else {
                        break;
                    }
                }
                out.push_str(&format!(
                    "\\begin{{matrix}}{}\\end{{matrix}}",
                    rows.join(" \\\\ ")
                ));
            }
            "m:eqArrPr" | "m:dPr" | "m:mPr" | "m:rPr" | "m:fPr" | "m:radPr" | "m:naryPr"
            | "m:accPr" | "m:barPr" | "m:sSubPr" | "m:sSupPr" | "m:sSubSupPr" | "m:sPrePr"
            | "m:borderBoxPr" | "m:limUppPr" | "m:limLowPr" | "m:funcPr" | "m:oMathParaPr" => {}
            _ => out.push_str(&parse_omml_seq_depth(inner, depth + 1)),
        }
        pos = full_end;
    }
    out
}

fn reverse_delim_to_latex(d: &str) -> String {
    match d {
        "" => ".".to_string(),
        "{" => "\\{".to_string(),
        "}" => "\\}".to_string(),
        "‖" => "\\|".to_string(),
        "⟨" => "\\langle".to_string(),
        "⟩" => "\\rangle".to_string(),
        "⌈" => "\\lceil".to_string(),
        "⌉" => "\\rceil".to_string(),
        "⌊" => "\\lfloor".to_string(),
        "⌋" => "\\rfloor".to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn forward_and_reverse_omml_roundtrips_core_math_edge_cases() {
        let eq = r"\frac{1}{2} + \sqrt[3]{x^2 + 1} + \sum_{i=1}^{n} \binom{n}{k} + \boxed{\overset{*}{y}} + \prescript{14}{6}{C}";
        let omml = latex_to_omml(eq, true);
        validate_well_formed_xml(&omml).unwrap();
        assert!(omml.contains("<m:oMathPara"));
        assert!(omml.contains("<m:f>"));
        assert!(omml.contains("<m:rad>"));
        assert!(omml.contains("<m:nary>"));
        assert!(omml.contains(r#"m:val="noBar""#));
        assert!(omml.contains("<m:borderBox>"));
        assert!(omml.contains("<m:limUpp>"));
        assert!(omml.contains("<m:sPre>"));

        let rev = omml_to_latex(&omml);
        assert!(rev.contains("\\frac{1}{2}"));
        assert!(rev.contains("\\sqrt[3]{x^{2}+1}"));
        assert!(rev.contains("\\sum_{i=1}^{n}"));
        assert!(rev.contains("\\binom{n}{k}"));
        assert!(rev.contains("\\boxed{\\overset{*}{y}}"));
        assert!(rev.contains("\\prescript{14}{6}{C}"));
    }

    #[test]
    fn handles_matrices_delimiters_and_shorthands() {
        let omml = latex_to_omml(
            r"\left( a \middle| b \right) + \frac12 + \begin{pmatrix} 1 & 2 \\ 3 & 4 \end{pmatrix}",
            false,
        );
        validate_well_formed_xml(&omml).unwrap();
        assert!(omml.contains(r#"<m:sepChr m:val="|"/>"#));
        assert!(omml.contains("<m:m><m:mr>"));
        let rev = omml_to_latex(&omml);
        assert!(rev.contains("\\middle|"));
        assert!(rev.contains("\\frac{1}{2}"));
        assert!(rev.contains("\\begin{matrix}"));
    }

    #[test]
    fn terminates_on_malformed_scripts_utf8_shorthand_and_deep_recursion() {
        // NEW-02: previously 100% CPU infinite loop
        for hostile in ["x^", "x_", "x^{unclosed", "x_{unclosed", "^", "_", "a^_"] {
            let out = latex_to_omml(hostile, false);
            validate_well_formed_xml(&out).unwrap();
        }
        // NEW-03: previously instant UTF-8 char-boundary panic
        for utf8_hostile in [r"x^\α", r"\frac\β\γ", r"y_\Ω"] {
            let out = latex_to_omml(utf8_hostile, false);
            validate_well_formed_xml(&out).unwrap();
        }
        // Stack-overflow cap (<= 64)
        let deep = format!("{}{}", "{".repeat(500), "x".to_string() + &"}".repeat(500));
        let out_deep = latex_to_omml(&deep, false);
        validate_well_formed_xml(&out_deep).unwrap();

        let deep_xml = format!(
            "<m:oMath>{}x{}</m:oMath>",
            "<m:f><m:num>".repeat(200),
            "</m:num><m:den><m:r><m:t>1</m:t></m:r></m:den></m:f>".repeat(200)
        );
        let _ = omml_to_latex(&deep_xml);

        // Reverse accent distinction
        let bar_xml = latex_to_omml(r"\bar{x} + \tilde{y} + \vec{z} + \dot{t}", false);
        let rev_acc = omml_to_latex(&bar_xml);
        assert!(rev_acc.contains(r"\bar{x}"));
        assert!(rev_acc.contains(r"\tilde{y}"));
        assert!(rev_acc.contains(r"\vec{z}"));
        assert!(rev_acc.contains(r"\dot{t}"));
    }

    #[test]
    fn multiline_environments_emit_native_eqarr_aln_and_roundtrip() {
        let aligned_cases = [
            ("align", "\\begin{align}\na &= b + c \\\\\nd &= e + f\n\\end{align}"),
            ("align*", "\\begin{align*}\na &= b + c \\\\\nd &= e + f\n\\end{align*}"),
            ("aligned", "\\begin{aligned}\na &= b + c \\\\\nd &= e + f\n\\end{aligned}"),
            ("alignat", "\\begin{alignat}{2}\na &= b & c &= d \\\\\ne &= f & g &= h\n\\end{alignat}"),
            ("split", "\\begin{split}\nf(x) &= a + b \\\\\n     &= c + d\n\\end{split}"),
            (
                "equation+split",
                "\\begin{equation}\n\\begin{split}\nf(x) &= a + b \\\\\n     &= c + d\n\\end{split}\n\\end{equation}",
            ),
            (
                "equation+aligned",
                "\\begin{equation}\n\\begin{aligned}\nx &= 1 \\\\\ny &= 2\n\\end{aligned}\n\\end{equation}",
            ),
            ("flalign", "\\begin{flalign}\na &= b & c &= d \\\\\ne &= f & g &= h\n\\end{flalign}"),
            ("flalign*", "\\begin{flalign*}\na &= b \\\\\nc &= d\n\\end{flalign*}"),
            ("eqnarray", "\\begin{eqnarray}\nx & = & y + 1 \\\\\nz & = & w + 2\n\\end{eqnarray}"),
            ("eqnarray*", "\\begin{eqnarray*}\nx & = & y + 1 \\\\\nz & = & w + 2\n\\end{eqnarray*}"),
            ("bare_aligned", "a &= b + c \\\\\nd &= e + f"),
        ];

        for (label, tex) in aligned_cases {
            let omml = latex_to_omml(tex, true);
            validate_well_formed_xml(&omml).unwrap_or_else(|e| panic!("{label}: invalid XML: {e}"));
            assert!(omml.contains("<m:oMathPara"), "{label}: missing oMathPara");
            assert!(omml.contains("<m:eqArr>"), "{label}: missing m:eqArr");
            assert!(
                omml.contains(EQ_ARR_PR),
                "{label}: missing standard m:eqArrPr"
            );
            assert!(
                omml.matches("<m:aln/>").count() >= 2,
                "{label}: expected >= 2 <m:aln/> anchors, got {omml}"
            );

            let rev = omml_to_latex(&omml);
            assert!(
                rev.starts_with("\\begin{aligned}") && rev.ends_with("\\end{aligned}"),
                "{label}: expected \\begin{{aligned}}...\\end{{aligned}}, got: {rev}"
            );
            assert!(
                rev.contains("\\\\"),
                "{label}: missing row separator in {rev}"
            );
            assert!(rev.contains('&'), "{label}: missing & alignment in {rev}");

            // Second round-trip: LaTeX -> OMML -> LaTeX -> OMML must preserve <m:eqArr> + <m:aln/>
            let omml2 = latex_to_omml(&rev, true);
            validate_well_formed_xml(&omml2).unwrap();
            assert!(omml2.contains("<m:eqArr>"), "{label}: 2nd pass lost eqArr");
            assert_eq!(
                omml.matches("<m:aln/>").count(),
                omml2.matches("<m:aln/>").count(),
                "{label}: 2nd pass altered <m:aln/> count ({rev})"
            );
        }

        let unaligned_multiline = [
            (
                "gather",
                "\\begin{gather}\nx = a + b \\\\\ny = c + d\n\\end{gather}",
            ),
            (
                "gather*",
                "\\begin{gather*}\nx = a + b \\\\\ny = c + d\n\\end{gather*}",
            ),
            (
                "gathered",
                "\\begin{gathered}\nx = a + b \\\\\ny = c + d\n\\end{gathered}",
            ),
            (
                "multline",
                "\\begin{multline}\na + b + c \\\\\n+ d + e\n\\end{multline}",
            ),
            (
                "multline*",
                "\\begin{multline*}\na + b + c \\\\\n+ d + e\n\\end{multline*}",
            ),
            ("bare_gather", "x = 1 \\\\\ny = 2"),
        ];

        for (label, tex) in unaligned_multiline {
            let omml = latex_to_omml(tex, true);
            validate_well_formed_xml(&omml).unwrap_or_else(|e| panic!("{label}: invalid XML: {e}"));
            assert!(omml.contains("<m:eqArr>"), "{label}: missing m:eqArr");
            assert!(omml.contains(EQ_ARR_PR), "{label}: missing m:eqArrPr");
            let rev = omml_to_latex(&omml);
            assert!(rev.starts_with("\\begin{aligned}"), "{label}: got {rev}");
            assert!(rev.contains("\\\\"), "{label}: missing \\\\ in {rev}");
            let omml2 = latex_to_omml(&rev, true);
            validate_well_formed_xml(&omml2).unwrap();
            assert!(omml2.contains("<m:eqArr>"), "{label}: 2nd pass lost eqArr");
        }
    }

    #[test]
    fn multiline_preserves_nested_cases_and_matrices_without_splitting_inner_rows() {
        let tex = concat!(
            "\\begin{align*}\n",
            "f(x) &= \\begin{cases} x^2 & x \\ge 0 \\\\ -x & x < 0 \\end{cases} \\\\[6pt]\n",
            "g(x) &= \\begin{bmatrix} 1 & 2 \\\\ 3 & 4 \\end{bmatrix} + \\begin{pmatrix} a \\\\ b \\end{pmatrix} \\\\\n",
            "h(x) &= \\frac{1}{2} + \\sqrt{x} + \\sum_{i=1}^{n} x_i \\& y_i\n",
            "\\end{align*}"
        );
        let omml = latex_to_omml(tex, true);
        validate_well_formed_xml(&omml).unwrap();
        assert!(omml.contains("<m:eqArr>"));
        // Exactly 3 top-level alignment points (NOT splitting inner `&` inside cases/bmatrix or escaped `\&`)
        assert_eq!(omml.matches("<m:aln/>").count(), 3, "omml: {omml}");
        assert!(
            !omml.contains("6pt"),
            "vertical spacing [6pt] leaked into OMML"
        );
        // Verify inner matrices are preserved as `<m:m>`
        assert_eq!(omml.matches("<m:m>").count(), 3);
        assert!(omml.contains("&amp;"));
        assert!(omml.contains("&lt;"));

        let rev = omml_to_latex(&omml);
        assert!(rev.starts_with("\\begin{aligned}") && rev.ends_with("\\end{aligned}"));
        assert!(rev.contains("\\begin{cases}"), "rev missing cases: {rev}");
        assert!(
            rev.contains("\\begin{bmatrix}"),
            "rev missing bmatrix: {rev}"
        );
        assert!(
            rev.contains("\\begin{matrix}"),
            "rev missing pmatrix inner: {rev}"
        );
        assert!(rev.contains("\\frac{1}{2}"), "rev missing frac: {rev}");
        assert!(rev.contains("\\sqrt{x}"), "rev missing sqrt: {rev}");
        assert!(rev.contains("\\sum_{i=1}^{n}"), "rev missing sum: {rev}");
        assert!(
            rev.contains("\\&"),
            "rev must escape literal ampersand: {rev}"
        );
        assert!(rev.contains("x<0"), "rev must unescape &lt;: {rev}");

        // Second pass must preserve exact row count, alignment count, and matrix count!
        let omml2 = latex_to_omml(&rev, true);
        validate_well_formed_xml(&omml2).unwrap();
        assert_eq!(omml2.matches("<m:aln/>").count(), 3);
        assert_eq!(omml2.matches("<m:m>").count(), 3);
    }

    #[test]
    fn display_lines_handles_tag_nonumber_notag_and_standalone_aln() {
        // 1. Auto-numbered equation
        let eq1 =
            latex_display_to_omml_lines("\\begin{equation}\nE = mc^2\n\\end{equation}", Some(1));
        assert_eq!(eq1.len(), 1);
        assert_eq!(eq1[0].eq_number.as_deref(), Some("1"));
        assert!(!eq1[0].is_multiline);
        assert_eq!(eq1[0].auto_numbered_count, 1);
        validate_well_formed_xml(&eq1[0].omml_xml).unwrap();

        // 2. Starred equation* stays unnumbered
        let eq_star =
            latex_display_to_omml_lines("\\begin{equation*}\nE = mc^2\n\\end{equation*}", Some(1));
        assert_eq!(eq_star[0].eq_number, None);
        assert_eq!(eq_star[0].auto_numbered_count, 0);

        // 3. Explicit \tag{4.1} overrides auto-numbering without consuming counter or leaking "tag"
        let eq_tag = latex_display_to_omml_lines(
            "\\begin{equation}\nE = mc^2 \\tag{4.1}\n\\end{equation}",
            Some(5),
        );
        assert_eq!(eq_tag[0].eq_number.as_deref(), Some("4.1"));
        assert_eq!(eq_tag[0].auto_numbered_count, 0);
        assert!(!eq_tag[0].omml_xml.contains("tag"));
        assert!(!eq_tag[0].omml_xml.contains("4.1"));

        // 4. Multiline align with \tag{4.1}, \nonumber, \notag, and auto-numbered row
        let align_mix = latex_display_to_omml_lines(
            "\\begin{align}\na &= b \\tag{4.1} \\\\\nc &= d \\nonumber \\\\\ne &= f \\notag \\\\\ng &= h\n\\end{align}",
            Some(2),
        );
        assert_eq!(align_mix.len(), 1);
        assert!(align_mix[0].is_multiline);
        assert_eq!(align_mix[0].eq_number.as_deref(), Some("4.1"));
        assert_eq!(
            align_mix[0].row_numbers,
            vec![Some("4.1".into()), None, None, Some("2".into())]
        );
        assert_eq!(align_mix[0].auto_numbered_count, 1);
        assert!(!align_mix[0].omml_xml.contains("nonumber"));
        assert!(!align_mix[0].omml_xml.contains("notag"));
        assert!(!align_mix[0].omml_xml.contains("4.1"));
        validate_well_formed_xml(&align_mix[0].omml_xml).unwrap();

        // 5. equation + split gets ONE whole-block equation number
        let eq_split = latex_display_to_omml_lines(
            "\\begin{equation}\n\\begin{split}\ny &= x^2 \\\\\n  &= z\n\\end{split}\n\\end{equation}",
            Some(7),
        );
        assert!(eq_split[0].is_multiline);
        assert_eq!(eq_split[0].eq_number.as_deref(), Some("7"));
        assert_eq!(eq_split[0].row_numbers, vec![Some("7".into())]);
        assert_eq!(eq_split[0].auto_numbered_count, 1);

        // 6. Standalone self-closing <m:aln/> also decodes cleanly to `&`
        let bare_aln_xml = concat!(
            r#"<m:oMathPara xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">"#,
            r#"<m:oMath><m:eqArr><m:e><m:r><m:t>x</m:t></m:r><m:aln/><m:r><m:t>=1</m:t></m:r></m:e>"#,
            r#"<m:e><m:r><m:t>y</m:t></m:r><m:aln/><m:r><m:t>=2</m:t></m:r></m:e></m:eqArr></m:oMath></m:oMathPara>"#
        );
        let rev_bare = omml_to_latex(bare_aln_xml);
        assert_eq!(
            rev_bare,
            "\\begin{aligned} x & =1 \\\\ y & =2 \\end{aligned}"
        );
    }

    #[test]
    fn rt2_omml_50k_unclosed_braces_linear_time() {
        // Under unoptimized debug builds with 100+ concurrent test threads, allow 600 ms scheduling
        // headroom (vs >30,000 ms quadratic hang before BraceIndex); enforce strict <150 ms in release.
        let strict_ms: u128 = if cfg!(debug_assertions) { 600 } else { 150 };
        for (label, payload, limit_ms) in [
            ("50k {++", "{++".repeat(50_000), strict_ms),
            ("50k {", "{".repeat(50_000), strict_ms),
            (
                "50k { + single }",
                format!("{}}}", "{".repeat(50_000)),
                strict_ms,
            ),
            ("50k \\begin{", "\\begin{".repeat(50_000), strict_ms * 2),
        ] {
            let t0 = std::time::Instant::now();
            let omml = latex_to_omml(&payload, false);
            let elapsed_ms = t0.elapsed().as_millis();
            assert!(
                elapsed_ms < limit_ms,
                "omml inline '{label}' took {elapsed_ms} ms (expected < {limit_ms} ms)"
            );
            assert!(omml.contains("<m:oMath"));
        }

        // Also verify display path (split_top_level_row_breaks + extract_line_tag_and_suppress)
        let disp_payload = "{++".repeat(50_000);
        let t1 = std::time::Instant::now();
        let disp = latex_to_omml(&disp_payload, true);
        let elapsed_ms = t1.elapsed().as_millis();
        assert!(
            elapsed_ms < strict_ms,
            "omml display 50k `{{++` took {elapsed_ms} ms (expected < {strict_ms} ms)"
        );
        assert!(disp.contains("<m:oMathPara"));
    }

    #[test]
    fn converts_thesis_delimiters_substack_text_macros_and_mathbb_cleanly() {
        let eq = r"\begin{equation} N_{\text{events}} = \left\lceil \frac{\bigl(a + b\bigr)^2}{c} \right\rceil + \max_{\substack{1 \le j \le k \\ k < n}} \mathbb{Z} \setminus \{0\} = \mathbf{66\text{ truth events}} \tag{B.12} \end{equation}";
        let lines = latex_display_to_omml_lines(eq, None);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].eq_number.as_deref(), Some("B.12"));
        let xml = &lines[0].omml_xml;
        validate_well_formed_xml(xml).unwrap();
        assert!(
            xml.contains("⌈") && xml.contains("⌉"),
            "missing ceiling delimiters: {xml}"
        );
        assert!(
            xml.contains("ℤ") && xml.contains("∖"),
            "missing blackboard/setminus: {xml}"
        );
        assert!(
            xml.contains("truth events"),
            "missing nested text inside mathbf: {xml}"
        );
        for bad in [
            "bigl", "bigr", "lceil", "rceil", "substack", "setminus", "\\text",
        ] {
            assert!(!xml.contains(bad), "leaked `{bad}` in OMML: {xml}");
        }

        let eq2 = r"\text{scale\textunderscore{}pos\textunderscore{}weight} + \text{missing (VCF \enquote{\code{.}})}";
        let omml2 = latex_to_omml(eq2, false);
        validate_well_formed_xml(&omml2).unwrap();
        assert!(omml2.contains("scale_pos_weight"), "omml2: {omml2}");
        assert!(omml2.contains("“.”"), "omml2: {omml2}");
        for bad in ["textunderscore", "enquote", "code"] {
            assert!(!omml2.contains(bad), "leaked `{bad}` in omml2: {omml2}");
        }
    }

    #[test]
    fn cambria_math_nary_body_no_empty_func_and_split_subequations() {
        let eq = r"\begin{equation} K_{\text{allowed}} = \max\!\left(1, \lfloor \alpha \cdot \sum_{i=1}^{N} x_i \rfloor\right) + \min(a, b) \tag{7.2} \end{equation}";
        let lines = latex_display_to_omml_lines(eq, None);
        assert_eq!(lines.len(), 1);
        let xml = &lines[0].omml_xml;
        validate_well_formed_xml(xml).unwrap();
        assert!(xml.contains("Cambria Math"), "missing Cambria Math font");
        assert!(
            xml.contains("<m:oMathParaPr>"),
            "missing centered oMathParaPr"
        );
        assert!(
            !xml.contains("<m:func>") && !xml.contains("<m:e/>"),
            "must never emit empty <m:func><m:e/> or <m:nary><m:e/> dotted boxes: {xml}"
        );
        assert!(
            xml.contains(r#"<m:limLoc m:val="undOvr"/><m:grow m:val="1"/>"#),
            "nary must specify undOvr + grow: {xml}"
        );
        assert!(
            xml.contains(r#"<m:begChr m:val="⌊"/><m:endChr m:val="⌋"/><m:grow m:val="1"/>"#),
            "floor must emit stretchy <m:d>: {xml}"
        );

        let subeq = concat!(
            "\\begin{subequations}\n\\begin{align}\n",
            "\\text{Recall} &= \\frac{\\text{TP}}{\\text{TP}+\\text{FN}} \\tag{3.5a} \\\\\n",
            "\\text{Precision} &= \\frac{\\text{TP}}{\\text{TP}+\\text{FP}} \\tag{3.5b}\n",
            "\\end{align}\n\\end{subequations}"
        );
        let sub_lines = latex_display_to_omml_lines(subeq, None);
        assert_eq!(
            sub_lines.len(),
            2,
            "subequations must split into 1 row per sub-eq"
        );
        assert_eq!(sub_lines[0].eq_number.as_deref(), Some("3.5a"));
        assert_eq!(sub_lines[1].eq_number.as_deref(), Some("3.5b"));
        assert!(!sub_lines[0].omml_xml.contains("<m:aln/>"));
    }
}
