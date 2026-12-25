// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **Folio Canvas** / **Typeset Studio** / **MarkWeave** — 28 SIL OFL Fonts, 8–72 pt Scale, 40-Language Highlighter & 508-Symbol Catalog.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; zero web-font CDNs or system font installation required; strict `xml_escape` XSS protection on all highlighted `<span>` and OOXML `<w:r>` outputs; full 10-metacharacter TeX escaping on `\rashi{...}` formatting.
//! - **Key Public APIs:** `CODE_BLOCK_FONT_SIZE_PT`, `CODE_BLOCK_LINE_HEIGHT`, `FONT_SIZES_PT`, `validate_font_size_pt`, `FontEntry`, `FONT_CATALOG`, `BundledHebrewFont`, `BUNDLED_HEBREW_SCRIPT_FONTS`, `CODE_LANGUAGES`, `highlight_code_html`, `SymbolEntry`, `SYMBOL_CATEGORIES`, `format_hebrew_script_html_span`, `format_hebrew_script_docx_run_xml`, `format_rashi_latex`, `format_rashi_html`, `format_rashi_ooxml_run`, `symbol_catalog`, `search_symbols`, `typography_catalog_to_json`
//!
//! Centralizes the 28-entry commercial-safe font catalog (including 5 SIL OFL Hebrew fonts:
//! `Noto Rashi Hebrew`, `Gveret Levin` Cursive Ktav Yad, `Solitreo` Sephardic Cursive,
//! `Noto Serif Hebrew`, and `Frank Ruhl Libre`), 19-step 8–72 pt scale, 40-language offline HTML
//! syntax highlighter, RTL Hebrew script LaTeX/HTML/OOXML formatters, and 508-symbol 14-category
//! cross-editor picker.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::xml::xml_escape;
use std::collections::BTreeMap;

/// Standardized monospace font size for all Code Blocks across DOCX/ODT/LaTeX/HTML/EPUB/Studio.
pub const CODE_BLOCK_FONT_SIZE_PT: f32 = 10.0;
/// Standardized line spacing for Code Blocks to preserve alignment and topology.
pub const CODE_BLOCK_LINE_HEIGHT: f32 = 1.15;

/// Full publication font size scale (pt) plus custom numeric input support.
pub const FONT_SIZES_PT: [f32; 19] = [
    8.0, 9.0, 10.0, 10.5, 11.0, 12.0, 13.0, 14.0, 16.0, 18.0, 20.0, 22.0, 24.0, 26.0, 28.0, 32.0,
    36.0, 48.0, 72.0,
];

/// Validates a custom numeric font size in points (`4.0..=144.0 pt`).
pub fn validate_font_size_pt(pt: f32) -> Result<f32> {
    if !pt.is_finite() || !(4.0..=144.0).contains(&pt) {
        return Err(HeyHoError::InvalidFormat(format!(
            "font size {pt} pt out of supported range (4.0..=144.0 pt)"
        )));
    }
    Ok(pt)
}

/// Commercial-safe font metadata entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FontEntry {
    pub name: &'static str,
    pub category: &'static str,
    pub license: &'static str,
    pub css_stack: &'static str,
    pub latex_font: &'static str,
    pub is_office_alias: bool,
}

/// Metadata for bundled offline SIL OFL 1.1 Hebrew script fonts (`Noto Rashi Hebrew`,
/// `Gveret Levin` Cursive Ktav Yad, and `Solitreo` Sephardic Cursive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BundledHebrewFont {
    pub name: &'static str,
    pub style_label: &'static str,
    pub css_class: &'static str,
    pub css_stack: &'static str,
    pub license: &'static str,
    pub woff_file: &'static str,
    pub ttf_file: &'static str,
}

/// All 3 bundled offline SIL OFL 1.1 Hebrew script fonts (`Rashi Script`, `Cursive Hebrew (Ktav Yad)`,
/// and `Sephardic Cursive Hebrew (Solitreo)`).
pub const BUNDLED_HEBREW_SCRIPT_FONTS: [BundledHebrewFont; 3] = [
    BundledHebrewFont {
        name: "Noto Rashi Hebrew",
        style_label: "Rashi Script",
        css_class: "rashi-hebrew",
        css_stack: "'Noto Rashi Hebrew','Rashi',serif",
        license: "SIL OFL 1.1",
        woff_file: "NotoRashiHebrew-Regular.woff",
        ttf_file: "NotoRashiHebrew-Regular.ttf",
    },
    BundledHebrewFont {
        name: "Gveret Levin",
        style_label: "Cursive Hebrew (Ktav Yad)",
        css_class: "ktav-hebrew",
        css_stack: "'Gveret Levin','Cursive Hebrew',cursive",
        license: "SIL OFL 1.1",
        woff_file: "GveretLevin-Regular.woff",
        ttf_file: "GveretLevin-Regular.ttf",
    },
    BundledHebrewFont {
        name: "Solitreo",
        style_label: "Sephardic Cursive Hebrew (Solitreo)",
        css_class: "solitreo-hebrew",
        css_stack: "'Solitreo','Sephardic Cursive Hebrew',cursive",
        license: "SIL OFL 1.1",
        woff_file: "Solitreo-Regular.woff",
        ttf_file: "Solitreo-Regular.ttf",
    },
];

/// Expanded SIL OFL 1.1 commercial-safe Font Catalog (including Hebrew Rashi Script, Cursive
/// Hebrew Ktav Yad `Gveret Levin`, and Sephardic Cursive `Solitreo`) + Office system-ref aliases.
pub const FONT_CATALOG: [FontEntry; 28] = [
    // SIL OFL 1.1 / Apache-2.0 open publication fonts
    FontEntry {
        name: "Carlito",
        category: "sans",
        license: "SIL OFL 1.1",
        css_stack: "'Carlito', 'Calibri', sans-serif",
        latex_font: "carlito",
        is_office_alias: false,
    },
    FontEntry {
        name: "Caladea",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'Caladea', 'Cambria', Georgia, serif",
        latex_font: "caladea",
        is_office_alias: false,
    },
    FontEntry {
        name: "Liberation Serif",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'Liberation Serif', 'Times New Roman', serif",
        latex_font: "Liberation Serif",
        is_office_alias: false,
    },
    FontEntry {
        name: "Liberation Sans",
        category: "sans",
        license: "SIL OFL 1.1",
        css_stack: "'Liberation Sans', 'Arial', sans-serif",
        latex_font: "Liberation Sans",
        is_office_alias: false,
    },
    FontEntry {
        name: "Inter",
        category: "sans",
        license: "SIL OFL 1.1",
        css_stack: "'Inter', system-ui, sans-serif",
        latex_font: "Inter",
        is_office_alias: false,
    },
    FontEntry {
        name: "IBM Plex Sans",
        category: "sans",
        license: "SIL OFL 1.1",
        css_stack: "'IBM Plex Sans', sans-serif",
        latex_font: "IBM Plex Sans",
        is_office_alias: false,
    },
    FontEntry {
        name: "IBM Plex Serif",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'IBM Plex Serif', Georgia, serif",
        latex_font: "IBM Plex Serif",
        is_office_alias: false,
    },
    FontEntry {
        name: "Source Serif 4",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'Source Serif 4', Georgia, serif",
        latex_font: "Source Serif 4",
        is_office_alias: false,
    },
    FontEntry {
        name: "Source Sans 3",
        category: "sans",
        license: "SIL OFL 1.1",
        css_stack: "'Source Sans 3', sans-serif",
        latex_font: "Source Sans 3",
        is_office_alias: false,
    },
    FontEntry {
        name: "EB Garamond",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'EB Garamond', Garamond, serif",
        latex_font: "EB Garamond",
        is_office_alias: false,
    },
    FontEntry {
        name: "Libertinus Serif",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'Libertinus Serif', Georgia, serif",
        latex_font: "Libertinus Serif",
        is_office_alias: false,
    },
    FontEntry {
        name: "Latin Modern Roman",
        category: "serif",
        license: "GUST Font License (Permissive)",
        css_stack: "'Latin Modern Roman', 'Computer Modern', Georgia, serif",
        latex_font: "lmodern",
        is_office_alias: false,
    },
    FontEntry {
        name: "STIX Two Text",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'STIX Two Text', 'Times New Roman', serif",
        latex_font: "STIX Two Text",
        is_office_alias: false,
    },
    FontEntry {
        name: "JetBrains Mono",
        category: "mono",
        license: "SIL OFL 1.1",
        css_stack: "'JetBrains Mono', ui-monospace, monospace",
        latex_font: "JetBrains Mono",
        is_office_alias: false,
    },
    FontEntry {
        name: "Fira Code",
        category: "mono",
        license: "SIL OFL 1.1",
        css_stack: "'Fira Code', ui-monospace, monospace",
        latex_font: "Fira Code",
        is_office_alias: false,
    },
    FontEntry {
        name: "Source Code Pro",
        category: "mono",
        license: "SIL OFL 1.1",
        css_stack: "'Source Code Pro', ui-monospace, monospace",
        latex_font: "Source Code Pro",
        is_office_alias: false,
    },
    FontEntry {
        name: "Noto Sans",
        category: "sans",
        license: "SIL OFL 1.1",
        css_stack: "'Noto Sans', sans-serif",
        latex_font: "Noto Sans",
        is_office_alias: false,
    },
    FontEntry {
        name: "Noto Serif",
        category: "serif",
        license: "SIL OFL 1.1",
        css_stack: "'Noto Serif', serif",
        latex_font: "Noto Serif",
        is_office_alias: false,
    },
    // SIL OFL 1.1 Hebrew, Rashi Script & Cursive (Ktav Yad / Solitreo) publication fonts
    FontEntry {
        name: "Noto Rashi Hebrew",
        category: "hebrew-rashi",
        license: "SIL OFL 1.1",
        css_stack: "'Noto Rashi Hebrew', 'Rashi', serif",
        latex_font: "Noto Rashi Hebrew",
        is_office_alias: false,
    },
    FontEntry {
        name: "Gveret Levin",
        category: "hebrew-cursive",
        license: "SIL OFL 1.1",
        css_stack: "'Gveret Levin', 'Cursive Hebrew', cursive",
        latex_font: "Gveret Levin",
        is_office_alias: false,
    },
    FontEntry {
        name: "Solitreo",
        category: "hebrew-solitreo",
        license: "SIL OFL 1.1",
        css_stack: "'Solitreo', 'Sephardic Cursive Hebrew', cursive",
        latex_font: "Solitreo",
        is_office_alias: false,
    },
    FontEntry {
        name: "Noto Serif Hebrew",
        category: "hebrew-serif",
        license: "SIL OFL 1.1",
        css_stack: "'Noto Serif Hebrew', 'Frank Ruhl Libre', serif",
        latex_font: "Noto Serif Hebrew",
        is_office_alias: false,
    },
    FontEntry {
        name: "Frank Ruhl Libre",
        category: "hebrew-serif",
        license: "SIL OFL 1.1",
        css_stack: "'Frank Ruhl Libre', 'Noto Serif Hebrew', serif",
        latex_font: "Frank Ruhl Libre",
        is_office_alias: false,
    },
    // Office system-reference aliases
    FontEntry {
        name: "Calibri",
        category: "sans",
        license: "System-Ref Alias (Carlito-compatible)",
        css_stack: "'Calibri', 'Carlito', sans-serif",
        latex_font: "Carlito",
        is_office_alias: true,
    },
    FontEntry {
        name: "Times New Roman",
        category: "serif",
        license: "System-Ref Alias (Liberation Serif-compatible)",
        css_stack: "'Times New Roman', 'Liberation Serif', serif",
        latex_font: "Liberation Serif",
        is_office_alias: true,
    },
    FontEntry {
        name: "Arial",
        category: "sans",
        license: "System-Ref Alias (Liberation Sans-compatible)",
        css_stack: "'Arial', 'Liberation Sans', sans-serif",
        latex_font: "Liberation Sans",
        is_office_alias: true,
    },
    FontEntry {
        name: "Georgia",
        category: "serif",
        license: "System-Ref Alias",
        css_stack: "'Georgia', 'Caladea', serif",
        latex_font: "Caladea",
        is_office_alias: true,
    },
    FontEntry {
        name: "Consolas",
        category: "mono",
        license: "System-Ref Alias (JetBrains Mono-compatible)",
        css_stack: "'Consolas', 'JetBrains Mono', monospace",
        latex_font: "JetBrains Mono",
        is_office_alias: true,
    },
];

/// All 40 supported Code Block & inline-code syntax languages.
pub const CODE_LANGUAGES: [&str; 40] = [
    "python",
    "r",
    "bash",
    "nextflow",
    "latex",
    "javascript",
    "typescript",
    "rust",
    "c",
    "cpp",
    "csharp",
    "go",
    "java",
    "kotlin",
    "swift",
    "julia",
    "matlab",
    "fortran",
    "perl",
    "awk",
    "ruby",
    "php",
    "scala",
    "sql",
    "html",
    "css",
    "json",
    "yaml",
    "toml",
    "xml",
    "markdown",
    "snakemake",
    "groovy",
    "dockerfile",
    "powershell",
    "makefile",
    "diff",
    "typst",
    "graphql",
    "plain",
];

/// Lightweight pure-Rust offline syntax highlighter returning XSS-safe HTML `<span>` markup.
#[must_use]
pub fn highlight_code_html(code: &str, lang: &str) -> String {
    let l = lang.trim().to_ascii_lowercase();
    if l.is_empty() || l == "plain" {
        return xml_escape(code);
    }
    let keywords: &[&str] = match l.as_str() {
        "python" | "snakemake" => &[
            "def", "class", "import", "from", "return", "if", "elif", "else", "for", "while",
            "with", "as", "in", "not", "and", "or", "True", "False", "None", "rule", "input",
            "output", "shell",
        ],
        "rust" => &[
            "fn", "let", "mut", "pub", "struct", "enum", "impl", "trait", "match", "if", "else",
            "for", "while", "loop", "return", "use", "mod", "const", "type", "where", "async",
            "await",
        ],
        "r" => &[
            "function", "if", "else", "for", "while", "in", "return", "library", "TRUE", "FALSE",
            "NULL", "NA",
        ],
        "bash" | "powershell" | "makefile" => &[
            "if", "then", "else", "fi", "for", "do", "done", "case", "esac", "function", "export",
            "local", "echo", "set",
        ],
        "nextflow" | "groovy" => &[
            "process",
            "workflow",
            "input",
            "output",
            "script",
            "publishDir",
            "container",
            "cpus",
            "memory",
            "def",
            "if",
            "else",
            "return",
            "emit",
            "take",
            "main",
        ],
        "sql" => &[
            "SELECT", "FROM", "WHERE", "JOIN", "LEFT", "INNER", "GROUP", "BY", "ORDER", "LIMIT",
            "WITH", "AS", "AND", "OR", "COUNT", "SUM", "AVG", "DISTINCT", "HAVING",
        ],
        "javascript" | "typescript" => &[
            "function",
            "const",
            "let",
            "var",
            "return",
            "if",
            "else",
            "for",
            "while",
            "class",
            "import",
            "export",
            "async",
            "await",
            "type",
            "interface",
            "true",
            "false",
            "null",
        ],
        "c" | "cpp" | "csharp" | "java" | "kotlin" | "swift" | "go" | "scala" => &[
            "int", "void", "char", "float", "double", "struct", "class", "public", "private",
            "static", "return", "if", "else", "for", "while", "func", "package", "import", "const",
        ],
        _ => &[
            "if", "else", "for", "while", "return", "true", "false", "null",
        ],
    };

    let hash_comments = matches!(
        l.as_str(),
        "python"
            | "r"
            | "bash"
            | "yaml"
            | "toml"
            | "perl"
            | "ruby"
            | "snakemake"
            | "makefile"
            | "dockerfile"
            | "powershell"
            | "awk"
            | "julia"
            | "graphql"
            | "diff"
    );
    let dash_comments = matches!(l.as_str(), "sql");

    let mut out = String::with_capacity(code.len() + 64);
    for (line_idx, line) in code.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        let trimmed = line.trim_start();
        if (hash_comments && trimmed.starts_with('#'))
            || trimmed.starts_with("//")
            || (dash_comments && trimmed.starts_with("--"))
            || (l == "latex" && trimmed.starts_with('%'))
        {
            out.push_str(r#"<span class="tok-cmt">"#);
            out.push_str(&xml_escape(line));
            out.push_str("</span>");
            continue;
        }
        let mut i = 0usize;
        let bytes = line.as_bytes();
        while i < bytes.len() {
            let b = bytes[i];
            // Disambiguate single quotes: in Rust, only match char literals (`'a'`, `'\n'`)
            // so lifetimes (`'a`, `'static`) never swallow code; elsewhere require a closing
            // quote on the same line so English apostrophes in comments/text stay isolated.
            let is_single_quote_string = if b == b'\'' {
                if l == "rust" {
                    // Only treat single quotes as char literals in Rust (e.g. 'a', '\n'), not lifetimes ('a, 'static)
                    let rest = &line[i + 1..];
                    let mut rc = rest.chars();
                    match rc.next() {
                        Some('\\') => rc.next().is_some() && rc.next() == Some('\''),
                        Some(_) => rc.next() == Some('\''),
                        None => false,
                    }
                } else {
                    // Require a closing quote on the same line so English apostrophes don't swallow the line
                    line[i + 1..].contains('\'')
                }
            } else {
                false
            };

            if b == b'"' || is_single_quote_string {
                let q = b;
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i] != q {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        let next_len = line[i + 1..].chars().next().map_or(0, char::len_utf8);
                        i += 1 + next_len;
                    } else {
                        let ch_len = line[i..].chars().next().map_or(1, char::len_utf8);
                        i += ch_len;
                    }
                }
                if i < bytes.len() {
                    i += 1;
                }
                out.push_str(r#"<span class="tok-str">"#);
                out.push_str(&xml_escape(&line[start..i]));
                out.push_str("</span>");
            } else if b == b'\\' && l == "latex" {
                let start = i;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                out.push_str(r#"<span class="tok-kw">"#);
                out.push_str(&xml_escape(&line[start..i]));
                out.push_str("</span>");
            } else if b.is_ascii_alphabetic() || b == b'_' {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let tok = &line[start..i];
                let is_kw = keywords.iter().any(|&k| {
                    if l == "sql" {
                        k.eq_ignore_ascii_case(tok)
                    } else {
                        k == tok
                    }
                });
                if is_kw {
                    out.push_str(r#"<span class="tok-kw">"#);
                    out.push_str(&xml_escape(tok));
                    out.push_str("</span>");
                } else {
                    out.push_str(&xml_escape(tok));
                }
            } else if b.is_ascii_digit() {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                out.push_str(r#"<span class="tok-num">"#);
                out.push_str(&xml_escape(&line[start..i]));
                out.push_str("</span>");
            } else {
                let ch = line[i..].chars().next().unwrap();
                out.push_str(&xml_escape(&ch.to_string()));
                i += ch.len_utf8();
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// 508-Symbol 14-Category Cross-Editor Symbol Picker & Hebrew Script Formatters
// ---------------------------------------------------------------------------

/// One symbol entry usable in Markdown/Word (Unicode) and LaTeX (`latex`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolEntry {
    pub unicode: &'static str,
    pub latex: &'static str,
    pub name: &'static str,
    pub category: &'static str,
}

/// The 14 canonical Cross-Editor Symbol Picker categories (12 core + 2 Hebrew categories).
pub const SYMBOL_CATEGORIES: [&str; 14] = [
    "Greek Lower/Upper",
    "Operators",
    "Relations",
    "Sets & Logic",
    "Calculus & Linear Algebra",
    "Arrows",
    "Accents",
    "Delimiters",
    "Science & Units",
    "Typographic & Legal",
    "Currency",
    "Super/Subscripts & Fractions",
    "Hebrew Letters & Punctuation",
    "Hebrew Vowelisation (Niqqud & Vocalised)",
];

fn resolve_bundled_hebrew_font(script_or_font: &str) -> &'static BundledHebrewFont {
    match script_or_font.trim().to_ascii_lowercase().as_str() {
        "gveret levin" | "gveret_levin" | "gveret-levin" | "ktav" | "ktav yad" | "cursive"
        | "cursive hebrew" | "hebrew-cursive" => &BUNDLED_HEBREW_SCRIPT_FONTS[1],
        "solitreo"
        | "sephardic"
        | "sephardic cursive"
        | "sephardic cursive hebrew"
        | "hebrew-solitreo" => &BUNDLED_HEBREW_SCRIPT_FONTS[2],
        _ => &BUNDLED_HEBREW_SCRIPT_FONTS[0],
    }
}

/// Wraps Hebrew text in an XSS-safe RTL HTML `<span>` styled with a bundled SIL OFL 1.1 Hebrew
/// script font (`"Noto Rashi Hebrew"` / `"rashi"`, `"Gveret Levin"` / `"ktav"`, or `"Solitreo"`).
#[must_use]
pub fn format_hebrew_script_html_span(text: &str, font: &str) -> String {
    let spec = resolve_bundled_hebrew_font(font);
    format!(
        "<span class=\"{}\" style=\"font-family:{}\" dir=\"rtl\">{}</span>",
        spec.css_class,
        spec.css_stack,
        xml_escape(text)
    )
}

/// Wraps Hebrew text in an XML-safe OOXML WordprocessingML `<w:r>` run styled with a bundled
/// SIL OFL 1.1 Hebrew script font (`w:cs`, `<w:rtl/>`, and `he-IL` bidi metadata).
#[must_use]
pub fn format_hebrew_script_docx_run_xml(text: &str, font: &str) -> String {
    let spec = resolve_bundled_hebrew_font(font);
    format!(
        "<w:r><w:rPr><w:rFonts w:cs=\"{0}\" w:ascii=\"{0}\" w:hAnsi=\"{0}\"/><w:rtl/><w:lang w:bidi=\"he-IL\"/></w:rPr><w:t xml:space=\"preserve\">{1}</w:t></w:r>",
        spec.name,
        xml_escape(text)
    )
}

/// Formats Hebrew text as a LaTeX `\rashi{...}` command (escaping TeX metacharacters safely).
#[must_use]
pub fn format_rashi_latex(text: &str) -> String {
    // Escape all 10 LaTeX metacharacters before wrapping inside `\rashi{...}` so untrusted
    // Hebrew/commentary strings cannot break out of braces or inject arbitrary TeX commands.
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => escaped.push_str("\\textbackslash{}"),
            '{' => escaped.push_str("\\{"),
            '}' => escaped.push_str("\\}"),
            '%' => escaped.push_str("\\%"),
            '$' => escaped.push_str("\\$"),
            '&' => escaped.push_str("\\&"),
            '#' => escaped.push_str("\\#"),
            '_' => escaped.push_str("\\_"),
            '^' => escaped.push_str("\\textasciicircum{}"),
            '~' => escaped.push_str("\\textasciitilde{}"),
            c => escaped.push(c),
        }
    }
    format!("\\rashi{{{escaped}}}")
}

/// Wraps Hebrew text in an XSS-safe RTL Rashi-script HTML `<span>` using SIL OFL `Noto Rashi Hebrew`.
#[must_use]
pub fn format_rashi_html(text: &str) -> String {
    format_hebrew_script_html_span(text, "Noto Rashi Hebrew")
}

/// Wraps Hebrew text in an XML-safe OOXML WordprocessingML `<w:r>` run styled with SIL OFL `Noto Rashi Hebrew` and `<w:rtl/>`.
#[must_use]
pub fn format_rashi_ooxml_run(text: &str) -> String {
    format_hebrew_script_docx_run_xml(text, "Noto Rashi Hebrew")
}

/// Full 508-entry 14-Category Cross-Editor Symbol Catalog.
#[must_use]
pub fn symbol_catalog() -> &'static [SymbolEntry] {
    SYMBOL_ENTRIES
}

/// Searches symbols by name, category, Unicode glyph, or LaTeX command.
#[must_use]
pub fn search_symbols(query: &str, category_filter: Option<&str>) -> Vec<SymbolEntry> {
    let q = query.trim().to_ascii_lowercase();
    SYMBOL_ENTRIES
        .iter()
        .copied()
        .filter(|s| {
            let cat_ok = category_filter
                .filter(|c| !c.trim().is_empty() && !c.eq_ignore_ascii_case("all"))
                .map(|c| s.category.eq_ignore_ascii_case(c))
                .unwrap_or(true);
            let q_ok = q.is_empty()
                || s.name.to_ascii_lowercase().contains(&q)
                || s.latex.to_ascii_lowercase().contains(&q)
                || s.unicode.contains(query.trim())
                || s.category.to_ascii_lowercase().contains(&q);
            cat_ok && q_ok
        })
        .collect()
}

/// Exports the full font catalog, font size scale, 40 code languages, and 535-symbol 15-category catalog as JSON.
#[must_use]
pub fn typography_catalog_to_json() -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert(
        "code_block_font_size_pt".into(),
        JsonValue::Number(f64::from(CODE_BLOCK_FONT_SIZE_PT)),
    );
    root.insert(
        "code_block_line_height".into(),
        JsonValue::Number(f64::from(CODE_BLOCK_LINE_HEIGHT)),
    );
    root.insert(
        "font_sizes_pt".into(),
        JsonValue::Array(
            FONT_SIZES_PT
                .iter()
                .map(|&s| JsonValue::Number(f64::from(s)))
                .collect(),
        ),
    );
    root.insert(
        "code_languages".into(),
        JsonValue::Array(
            CODE_LANGUAGES
                .iter()
                .map(|&l| JsonValue::String(l.into()))
                .collect(),
        ),
    );
    root.insert(
        "fonts".into(),
        JsonValue::Array(
            FONT_CATALOG
                .iter()
                .map(|f| {
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), JsonValue::String(f.name.into()));
                    m.insert("category".into(), JsonValue::String(f.category.into()));
                    m.insert("license".into(), JsonValue::String(f.license.into()));
                    m.insert("css_stack".into(), JsonValue::String(f.css_stack.into()));
                    m.insert("latex_font".into(), JsonValue::String(f.latex_font.into()));
                    m.insert("is_office_alias".into(), JsonValue::Bool(f.is_office_alias));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    root.insert(
        "hebrew_script_fonts".into(),
        JsonValue::Array(
            BUNDLED_HEBREW_SCRIPT_FONTS
                .iter()
                .map(|f| {
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), JsonValue::String(f.name.into()));
                    m.insert(
                        "style_label".into(),
                        JsonValue::String(f.style_label.into()),
                    );
                    m.insert("css_class".into(), JsonValue::String(f.css_class.into()));
                    m.insert("css_stack".into(), JsonValue::String(f.css_stack.into()));
                    m.insert("license".into(), JsonValue::String(f.license.into()));
                    m.insert("woff_file".into(), JsonValue::String(f.woff_file.into()));
                    m.insert("ttf_file".into(), JsonValue::String(f.ttf_file.into()));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    root.insert(
        "symbol_categories".into(),
        JsonValue::Array(
            SYMBOL_CATEGORIES
                .iter()
                .map(|&c| JsonValue::String(c.into()))
                .collect(),
        ),
    );
    root.insert(
        "symbol_count".into(),
        JsonValue::Number(SYMBOL_ENTRIES.len() as f64),
    );
    root.insert(
        "symbols".into(),
        JsonValue::Array(
            SYMBOL_ENTRIES
                .iter()
                .map(|s| {
                    let mut m = BTreeMap::new();
                    m.insert("u".into(), JsonValue::String(s.unicode.into()));
                    m.insert("l".into(), JsonValue::String(s.latex.into()));
                    m.insert("n".into(), JsonValue::String(s.name.into()));
                    m.insert("c".into(), JsonValue::String(s.category.into()));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    JsonValue::Object(root)
}

macro_rules! sym {
    ($u:expr, $l:expr, $n:expr, $c:expr) => {
        SymbolEntry {
            unicode: $u,
            latex: $l,
            name: $n,
            category: $c,
        }
    };
}

const SYMBOL_ENTRIES: &[SymbolEntry] = &[
    // 1. Greek Lower/Upper (56)
    sym!("α", "\\alpha", "alpha", "Greek Lower/Upper"),
    sym!("β", "\\beta", "beta", "Greek Lower/Upper"),
    sym!("γ", "\\gamma", "gamma", "Greek Lower/Upper"),
    sym!("δ", "\\delta", "delta", "Greek Lower/Upper"),
    sym!("ε", "\\varepsilon", "varepsilon", "Greek Lower/Upper"),
    sym!("ϵ", "\\epsilon", "epsilon", "Greek Lower/Upper"),
    sym!("ζ", "\\zeta", "zeta", "Greek Lower/Upper"),
    sym!("η", "\\eta", "eta", "Greek Lower/Upper"),
    sym!("θ", "\\theta", "theta", "Greek Lower/Upper"),
    sym!("ϑ", "\\vartheta", "vartheta", "Greek Lower/Upper"),
    sym!("ι", "\\iota", "iota", "Greek Lower/Upper"),
    sym!("κ", "\\kappa", "kappa", "Greek Lower/Upper"),
    sym!("ϰ", "\\varkappa", "varkappa", "Greek Lower/Upper"),
    sym!("λ", "\\lambda", "lambda", "Greek Lower/Upper"),
    sym!("μ", "\\mu", "mu", "Greek Lower/Upper"),
    sym!("ν", "\\nu", "nu", "Greek Lower/Upper"),
    sym!("ξ", "\\xi", "xi", "Greek Lower/Upper"),
    sym!("ο", "o", "omicron", "Greek Lower/Upper"),
    sym!("π", "\\pi", "pi", "Greek Lower/Upper"),
    sym!("ϖ", "\\varpi", "varpi", "Greek Lower/Upper"),
    sym!("ρ", "\\rho", "rho", "Greek Lower/Upper"),
    sym!("ϱ", "\\varrho", "varrho", "Greek Lower/Upper"),
    sym!("σ", "\\sigma", "sigma", "Greek Lower/Upper"),
    sym!("ς", "\\varsigma", "varsigma", "Greek Lower/Upper"),
    sym!("τ", "\\tau", "tau", "Greek Lower/Upper"),
    sym!("υ", "\\upsilon", "upsilon", "Greek Lower/Upper"),
    sym!("φ", "\\varphi", "varphi", "Greek Lower/Upper"),
    sym!("ϕ", "\\phi", "phi", "Greek Lower/Upper"),
    sym!("χ", "\\chi", "chi", "Greek Lower/Upper"),
    sym!("ψ", "\\psi", "psi", "Greek Lower/Upper"),
    sym!("ω", "\\omega", "omega", "Greek Lower/Upper"),
    sym!("Α", "A", "Alpha", "Greek Lower/Upper"),
    sym!("Β", "B", "Beta", "Greek Lower/Upper"),
    sym!("Γ", "\\Gamma", "Gamma", "Greek Lower/Upper"),
    sym!("Δ", "\\Delta", "Delta", "Greek Lower/Upper"),
    sym!("Ε", "E", "Epsilon", "Greek Lower/Upper"),
    sym!("Ζ", "Z", "Zeta", "Greek Lower/Upper"),
    sym!("Η", "H", "Eta", "Greek Lower/Upper"),
    sym!("Θ", "\\Theta", "Theta", "Greek Lower/Upper"),
    sym!("Ι", "I", "Iota", "Greek Lower/Upper"),
    sym!("Κ", "K", "Kappa", "Greek Lower/Upper"),
    sym!("Λ", "\\Lambda", "Lambda", "Greek Lower/Upper"),
    sym!("Μ", "M", "Mu", "Greek Lower/Upper"),
    sym!("Ν", "N", "Nu", "Greek Lower/Upper"),
    sym!("Ξ", "\\Xi", "Xi", "Greek Lower/Upper"),
    sym!("Ο", "O", "Omicron", "Greek Lower/Upper"),
    sym!("Π", "\\Pi", "Pi", "Greek Lower/Upper"),
    sym!("Ρ", "P", "Rho", "Greek Lower/Upper"),
    sym!("Σ", "\\Sigma", "Sigma", "Greek Lower/Upper"),
    sym!("Τ", "T", "Tau", "Greek Lower/Upper"),
    sym!("Υ", "\\Upsilon", "Upsilon", "Greek Lower/Upper"),
    sym!("Φ", "\\Phi", "Phi", "Greek Lower/Upper"),
    sym!("Χ", "X", "Chi", "Greek Lower/Upper"),
    sym!("Ψ", "\\Psi", "Psi", "Greek Lower/Upper"),
    sym!("Ω", "\\Omega", "Omega", "Greek Lower/Upper"),
    sym!("Ϝ", "\\Digamma", "Digamma", "Greek Lower/Upper"),
    // 2. Operators (34)
    sym!("±", "\\pm", "plus-minus", "Operators"),
    sym!("∓", "\\mp", "minus-plus", "Operators"),
    sym!("×", "\\times", "times", "Operators"),
    sym!("÷", "\\div", "divide", "Operators"),
    sym!("·", "\\cdot", "center dot", "Operators"),
    sym!("∗", "\\ast", "asterisk operator", "Operators"),
    sym!("⋆", "\\star", "star operator", "Operators"),
    sym!("∘", "\\circ", "composition ring", "Operators"),
    sym!("•", "\\bullet", "bullet operator", "Operators"),
    sym!("⊕", "\\oplus", "direct sum", "Operators"),
    sym!("⊖", "\\ominus", "circled minus", "Operators"),
    sym!("⊗", "\\otimes", "tensor product", "Operators"),
    sym!("⊘", "\\oslash", "circled slash", "Operators"),
    sym!("⊙", "\\odot", "Hadamard dot", "Operators"),
    sym!("†", "\\dagger", "dagger", "Operators"),
    sym!("‡", "\\ddagger", "double dagger", "Operators"),
    sym!("∧", "\\wedge", "wedge", "Operators"),
    sym!("∨", "\\vee", "vee", "Operators"),
    sym!("∩", "\\cap", "intersection", "Operators"),
    sym!("∪", "\\cup", "union", "Operators"),
    sym!("⊎", "\\uplus", "multiset union", "Operators"),
    sym!("⊓", "\\sqcap", "square cap", "Operators"),
    sym!("⊔", "\\sqcup", "square cup", "Operators"),
    sym!("∖", "\\setminus", "set minus", "Operators"),
    sym!("≀", "\\wr", "wreath product", "Operators"),
    sym!("◇", "\\diamond", "diamond operator", "Operators"),
    sym!("△", "\\bigtriangleup", "big triangle up", "Operators"),
    sym!("▽", "\\bigtriangledown", "big triangle down", "Operators"),
    sym!("⊲", "\\triangleleft", "triangle left", "Operators"),
    sym!("⊳", "\\triangleright", "triangle right", "Operators"),
    sym!("⨿", "\\amalg", "amalgamation", "Operators"),
    sym!("√", "\\sqrt{}", "square root", "Operators"),
    sym!("∛", "\\sqrt[3]{}", "cube root", "Operators"),
    sym!("∜", "\\sqrt[4]{}", "fourth root", "Operators"),
    // 3. Relations (36)
    sym!("≠", "\\neq", "not equal", "Relations"),
    sym!("≤", "\\leq", "less or equal", "Relations"),
    sym!("≥", "\\geq", "greater or equal", "Relations"),
    sym!("≪", "\\ll", "much less than", "Relations"),
    sym!("≫", "\\gg", "much greater than", "Relations"),
    sym!("≈", "\\approx", "approximately equal", "Relations"),
    sym!("≡", "\\equiv", "identically equal", "Relations"),
    sym!("≢", "\\not\\equiv", "not identical", "Relations"),
    sym!("∼", "\\sim", "distributed as / tilde", "Relations"),
    sym!("≃", "\\simeq", "asymptotically equal", "Relations"),
    sym!("≅", "\\cong", "congruent", "Relations"),
    sym!("≆", "\\ncong", "not congruent", "Relations"),
    sym!("∝", "\\propto", "proportional to", "Relations"),
    sym!("≜", "\\triangleq", "defined equal", "Relations"),
    sym!("≔", "\\coloneqq", "colon equals", "Relations"),
    sym!("≕", "\\eqqcolon", "equals colon", "Relations"),
    sym!("≐", "\\doteq", "approaches limit", "Relations"),
    sym!("≺", "\\prec", "precedes", "Relations"),
    sym!("≻", "\\succ", "succeeds", "Relations"),
    sym!("⪯", "\\preceq", "precedes or equal", "Relations"),
    sym!("⪰", "\\succeq", "succeeds or equal", "Relations"),
    sym!("⊥", "\\perp", "perpendicular / independent", "Relations"),
    sym!("∥", "\\parallel", "parallel", "Relations"),
    sym!("∦", "\\nparallel", "not parallel", "Relations"),
    sym!("∣", "\\mid", "divides / conditional", "Relations"),
    sym!("∤", "\\nmid", "does not divide", "Relations"),
    sym!("⋈", "\\bowtie", "natural join", "Relations"),
    sym!("⋉", "\\ltimes", "left semidirect", "Relations"),
    sym!("⋊", "\\rtimes", "right semidirect", "Relations"),
    sym!("⌢", "\\frown", "frown", "Relations"),
    sym!("⌣", "\\smile", "smile", "Relations"),
    sym!("≍", "\\asymp", "asymptotic", "Relations"),
    sym!("≲", "\\lesssim", "less than or similar", "Relations"),
    sym!("≳", "\\gtrsim", "greater than or similar", "Relations"),
    sym!("≦", "\\leqq", "less over equal", "Relations"),
    sym!("≧", "\\geqq", "greater over equal", "Relations"),
    // 4. Sets & Logic (34)
    sym!("∈", "\\in", "element of", "Sets & Logic"),
    sym!("∉", "\\notin", "not element of", "Sets & Logic"),
    sym!("∋", "\\ni", "contains as member", "Sets & Logic"),
    sym!("∌", "\\not\\ni", "does not contain", "Sets & Logic"),
    sym!("⊂", "\\subset", "proper subset", "Sets & Logic"),
    sym!("⊃", "\\supset", "proper superset", "Sets & Logic"),
    sym!("⊆", "\\subseteq", "subset or equal", "Sets & Logic"),
    sym!("⊇", "\\supseteq", "superset or equal", "Sets & Logic"),
    sym!("⊄", "\\not\\subset", "not subset", "Sets & Logic"),
    sym!("⊈", "\\nsubseteq", "not subset or equal", "Sets & Logic"),
    sym!("⊉", "\\nsupseteq", "not superset or equal", "Sets & Logic"),
    sym!("⊊", "\\subsetneq", "strict subset", "Sets & Logic"),
    sym!("⊋", "\\supsetneq", "strict superset", "Sets & Logic"),
    sym!("∅", "\\emptyset", "empty set", "Sets & Logic"),
    sym!("∀", "\\forall", "for all", "Sets & Logic"),
    sym!("∃", "\\exists", "there exists", "Sets & Logic"),
    sym!("∄", "\\nexists", "there does not exist", "Sets & Logic"),
    sym!("¬", "\\neg", "logical not", "Sets & Logic"),
    sym!("⊤", "\\top", "tautology top", "Sets & Logic"),
    sym!("⊢", "\\vdash", "proves turnstile", "Sets & Logic"),
    sym!("⊣", "\\dashv", "left tack", "Sets & Logic"),
    sym!("⊨", "\\models", "entails / models", "Sets & Logic"),
    sym!("⊭", "\\nvDash", "does not model", "Sets & Logic"),
    sym!("∴", "\\therefore", "therefore", "Sets & Logic"),
    sym!("∵", "\\because", "because", "Sets & Logic"),
    sym!("ℕ", "\\mathbb{N}", "natural numbers", "Sets & Logic"),
    sym!("ℤ", "\\mathbb{Z}", "integers", "Sets & Logic"),
    sym!("ℚ", "\\mathbb{Q}", "rationals", "Sets & Logic"),
    sym!("ℝ", "\\mathbb{R}", "real numbers", "Sets & Logic"),
    sym!("ℂ", "\\mathbb{C}", "complex numbers", "Sets & Logic"),
    sym!("ℙ", "\\mathbb{P}", "probability measure", "Sets & Logic"),
    sym!("𝔼", "\\mathbb{E}", "expectation", "Sets & Logic"),
    sym!("ℵ", "\\aleph", "aleph cardinal", "Sets & Logic"),
    sym!("℘", "\\wp", "Weierstrass power set", "Sets & Logic"),
    // 5. Calculus & Linear Algebra (28)
    sym!("∑", "\\sum", "summation", "Calculus & Linear Algebra"),
    sym!("∏", "\\prod", "product", "Calculus & Linear Algebra"),
    sym!("∐", "\\coprod", "coproduct", "Calculus & Linear Algebra"),
    sym!("∫", "\\int", "integral", "Calculus & Linear Algebra"),
    sym!(
        "∬",
        "\\iint",
        "double integral",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "∭",
        "\\iiint",
        "triple integral",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "∮",
        "\\oint",
        "contour integral",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "∯",
        "\\oiint",
        "surface integral",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "∂",
        "\\partial",
        "partial derivative",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "∇",
        "\\nabla",
        "nabla / gradient",
        "Calculus & Linear Algebra"
    ),
    sym!("∞", "\\infty", "infinity", "Calculus & Linear Algebra"),
    sym!("ℓ", "\\ell", "script l", "Calculus & Linear Algebra"),
    sym!("′", "'", "prime", "Calculus & Linear Algebra"),
    sym!("″", "''", "double prime", "Calculus & Linear Algebra"),
    sym!("‴", "'''", "triple prime", "Calculus & Linear Algebra"),
    sym!(
        "∆",
        "\\Delta",
        "Laplacian / increment",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "□",
        "\\Box",
        "d'Alembertian / QED",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "■",
        "\\blacksquare",
        "filled QED",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "⊤",
        "^\\top",
        "matrix transpose",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "†",
        "^\\dagger",
        "Hermitian adjoint",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "⊗",
        "\\otimes",
        "Kronecker product",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "⊕",
        "\\oplus",
        "block direct sum",
        "Calculus & Linear Algebra"
    ),
    sym!(
        "‖",
        "\\|",
        "matrix/vector norm",
        "Calculus & Linear Algebra"
    ),
    sym!("⟨", "\\langle", "bra angle", "Calculus & Linear Algebra"),
    sym!("⟩", "\\rangle", "ket angle", "Calculus & Linear Algebra"),
    sym!("ℜ", "\\Re", "real part", "Calculus & Linear Algebra"),
    sym!("ℑ", "\\Im", "imaginary part", "Calculus & Linear Algebra"),
    sym!(
        "ℏ",
        "\\hbar",
        "reduced Planck constant",
        "Calculus & Linear Algebra"
    ),
    // 6. Arrows (36)
    sym!("→", "\\rightarrow", "right arrow", "Arrows"),
    sym!("←", "\\leftarrow", "left arrow", "Arrows"),
    sym!("↑", "\\uparrow", "up arrow", "Arrows"),
    sym!("↓", "\\downarrow", "down arrow", "Arrows"),
    sym!("↔", "\\leftrightarrow", "left-right arrow", "Arrows"),
    sym!("↕", "\\updownarrow", "up-down arrow", "Arrows"),
    sym!("⇒", "\\Rightarrow", "implies right double", "Arrows"),
    sym!("⇐", "\\Leftarrow", "implied by left double", "Arrows"),
    sym!("⇑", "\\Uparrow", "up double arrow", "Arrows"),
    sym!("⇓", "\\Downarrow", "down double arrow", "Arrows"),
    sym!("⇔", "\\Leftrightarrow", "if and only if", "Arrows"),
    sym!("⇕", "\\Updownarrow", "up-down double arrow", "Arrows"),
    sym!("↦", "\\mapsto", "maps to", "Arrows"),
    sym!("⟼", "\\longmapsto", "long maps to", "Arrows"),
    sym!("⟶", "\\longrightarrow", "long right arrow", "Arrows"),
    sym!("⟵", "\\longleftarrow", "long left arrow", "Arrows"),
    sym!(
        "⟷",
        "\\longleftrightarrow",
        "long left-right arrow",
        "Arrows"
    ),
    sym!("⟹", "\\Longrightarrow", "long implies", "Arrows"),
    sym!("⟸", "\\Longleftarrow", "long implied by", "Arrows"),
    sym!("⟺", "\\Longleftrightarrow", "long iff", "Arrows"),
    sym!("↪", "\\hookrightarrow", "hook right arrow", "Arrows"),
    sym!("↩", "\\hookleftarrow", "hook left arrow", "Arrows"),
    sym!("↗", "\\nearrow", "northeast arrow", "Arrows"),
    sym!("↘", "\\searrow", "southeast arrow", "Arrows"),
    sym!("↙", "\\swarrow", "southwest arrow", "Arrows"),
    sym!("↖", "\\nwarrow", "northwest arrow", "Arrows"),
    sym!("⇀", "\\rightharpoonup", "right harpoon up", "Arrows"),
    sym!("⇁", "\\rightharpoondown", "right harpoon down", "Arrows"),
    sym!("↼", "\\leftharpoonup", "left harpoon up", "Arrows"),
    sym!("↽", "\\leftharpoondown", "left harpoon down", "Arrows"),
    sym!("⇌", "\\rightleftharpoons", "equilibrium harpoons", "Arrows"),
    sym!("⇄", "\\rightleftarrows", "right over left arrows", "Arrows"),
    sym!("⇆", "\\leftrightarrows", "left over right arrows", "Arrows"),
    sym!("⇝", "\\leadsto", "squiggly arrow", "Arrows"),
    sym!("↠", "\\twoheadrightarrow", "surjection arrow", "Arrows"),
    sym!("↣", "\\rightarrowtail", "injection arrow", "Arrows"),
    // 7. Accents (24)
    sym!("x̂", "\\hat{x}", "hat accent", "Accents"),
    sym!("x̄", "\\bar{x}", "bar / sample mean", "Accents"),
    sym!("x̅", "\\overline{x}", "overline", "Accents"),
    sym!("x̃", "\\tilde{x}", "tilde accent", "Accents"),
    sym!("x⃗", "\\vec{x}", "vector arrow", "Accents"),
    sym!("ẋ", "\\dot{x}", "first time derivative dot", "Accents"),
    sym!("ẍ", "\\ddot{x}", "second derivative ddot", "Accents"),
    sym!("x̌", "\\check{x}", "check / caron", "Accents"),
    sym!("x̆", "\\breve{x}", "breve accent", "Accents"),
    sym!("x́", "\\acute{x}", "acute accent", "Accents"),
    sym!("x̀", "\\grave{x}", "grave accent", "Accents"),
    sym!("x̊", "\\mathring{x}", "ring accent", "Accents"),
    sym!("ŷ", "\\hat{y}", "predicted y-hat", "Accents"),
    sym!("p̂", "\\hat{p}", "estimated proportion p-hat", "Accents"),
    sym!("θ̂", "\\hat{\\theta}", "MLE theta-hat", "Accents"),
    sym!("μ̂", "\\hat{\\mu}", "estimated mean mu-hat", "Accents"),
    sym!("σ̂", "\\hat{\\sigma}", "estimated sd sigma-hat", "Accents"),
    sym!("β̂", "\\hat{\\beta}", "regression beta-hat", "Accents"),
    sym!("π̂", "\\hat{\\pi}", "estimated prior pi-hat", "Accents"),
    sym!("é", "\\'{e}", "e acute", "Accents"),
    sym!("è", "\\`{e}", "e grave", "Accents"),
    sym!("ë", "\\\"{e}", "e diaeresis", "Accents"),
    sym!("ñ", "\\~{n}", "n tilde", "Accents"),
    sym!("ü", "\\\"{u}", "u umlaut", "Accents"),
    // 8. Delimiters (24)
    sym!("(", "(", "left parenthesis", "Delimiters"),
    sym!(")", ")", "right parenthesis", "Delimiters"),
    sym!("[", "[", "left bracket", "Delimiters"),
    sym!("]", "]", "right bracket", "Delimiters"),
    sym!("{", "\\{", "left brace", "Delimiters"),
    sym!("}", "\\}", "right brace", "Delimiters"),
    sym!("⌊", "\\lfloor", "left floor", "Delimiters"),
    sym!("⌋", "\\rfloor", "right floor", "Delimiters"),
    sym!("⌈", "\\lceil", "left ceiling", "Delimiters"),
    sym!("⌉", "\\rceil", "right ceiling", "Delimiters"),
    sym!("⟨", "\\langle", "left angle", "Delimiters"),
    sym!("⟩", "\\rangle", "right angle", "Delimiters"),
    sym!("|", "|", "vertical bar", "Delimiters"),
    sym!("‖", "\\|", "double vertical bar", "Delimiters"),
    sym!("⟦", "\\llbracket", "left white bracket", "Delimiters"),
    sym!("⟧", "\\rrbracket", "right white bracket", "Delimiters"),
    sym!("⟪", "\\llangle", "left double angle", "Delimiters"),
    sym!("⟫", "\\rrangle", "right double angle", "Delimiters"),
    sym!("«", "\\guillemotleft", "left guillemet", "Delimiters"),
    sym!("»", "\\guillemotright", "right guillemet", "Delimiters"),
    sym!(
        "‹",
        "\\guilsinglleft",
        "single left angle quote",
        "Delimiters"
    ),
    sym!(
        "›",
        "\\guilsinglright",
        "single right angle quote",
        "Delimiters"
    ),
    sym!("⌜", "\\ulcorner", "upper left corner", "Delimiters"),
    sym!("⌝", "\\urcorner", "upper right corner", "Delimiters"),
    // 9. Science & Units (30)
    sym!("°", "^\\circ", "degree", "Science & Units"),
    sym!(
        "℃",
        "^\\circ\\text{C}",
        "degrees Celsius",
        "Science & Units"
    ),
    sym!(
        "℉",
        "^\\circ\\text{F}",
        "degrees Fahrenheit",
        "Science & Units"
    ),
    sym!("µ", "\\mu", "micro prefix", "Science & Units"),
    sym!("µL", "\\mu\\text{L}", "microlitre", "Science & Units"),
    sym!("µM", "\\mu\\text{M}", "micromolar", "Science & Units"),
    sym!("µm", "\\mu\\text{m}", "micrometre", "Science & Units"),
    sym!("µg", "\\mu\\text{g}", "microgram", "Science & Units"),
    sym!("Å", "\\text{\\AA}", "Angstrom", "Science & Units"),
    sym!("Ω", "\\Omega", "Ohm", "Science & Units"),
    sym!("‰", "\\textperthousand", "per mille", "Science & Units"),
    sym!(
        "‱",
        "\\textpertenthousand",
        "basis point",
        "Science & Units"
    ),
    sym!("♀", "\\female", "female", "Science & Units"),
    sym!("♂", "\\male", "male", "Science & Units"),
    sym!(
        "⚥",
        "\\hermaphrodite",
        "intersex / combined",
        "Science & Units"
    ),
    sym!(
        "⇌",
        "\\rightleftharpoons",
        "reversible reaction",
        "Science & Units"
    ),
    sym!(
        "↑",
        "\\uparrow",
        "upregulated / gas evolved",
        "Science & Units"
    ),
    sym!(
        "↓",
        "\\downarrow",
        "downregulated / precipitate",
        "Science & Units"
    ),
    sym!("∆", "\\Delta", "change in", "Science & Units"),
    sym!("λ", "\\lambda", "wavelength", "Science & Units"),
    sym!("ν", "\\nu", "frequency", "Science & Units"),
    sym!("χ²", "\\chi^2", "chi-squared statistic", "Science & Units"),
    sym!(
        "R²",
        "R^2",
        "coefficient of determination",
        "Science & Units"
    ),
    sym!(
        "p < 0.05",
        "p < 0.05",
        "significance p<0.05",
        "Science & Units"
    ),
    sym!(
        "p < 0.001",
        "p < 0.001",
        "significance p<0.001",
        "Science & Units"
    ),
    sym!("log₂", "\\log_2", "log base 2", "Science & Units"),
    sym!("log₁₀", "\\log_{10}", "log base 10", "Science & Units"),
    sym!("H₀", "H_0", "null hypothesis", "Science & Units"),
    sym!("H₁", "H_1", "alternative hypothesis", "Science & Units"),
    sym!(
        "α = 0.05",
        "\\alpha = 0.05",
        "significance level alpha",
        "Science & Units"
    ),
    // 10. Typographic & Legal (30)
    sym!("—", "---", "em dash", "Typographic & Legal"),
    sym!("–", "--", "en dash", "Typographic & Legal"),
    sym!("−", "-", "minus sign", "Typographic & Legal"),
    sym!("…", "\\ldots", "ellipsis", "Typographic & Legal"),
    sym!("§", "\\S", "section sign", "Typographic & Legal"),
    sym!("¶", "\\P", "pilcrow paragraph", "Typographic & Legal"),
    sym!("©", "\\copyright", "copyright", "Typographic & Legal"),
    sym!(
        "®",
        "\\textregistered",
        "registered trademark",
        "Typographic & Legal"
    ),
    sym!("™", "\\texttrademark", "trademark", "Typographic & Legal"),
    sym!(
        "℠",
        "\\textservicemark",
        "service mark",
        "Typographic & Legal"
    ),
    sym!(
        "℗",
        "\\textcircled{P}",
        "sound recording copyright",
        "Typographic & Legal"
    ),
    sym!("№", "\\textnumero", "numero sign", "Typographic & Legal"),
    sym!(
        "ª",
        "\\textordfeminine",
        "feminine ordinal",
        "Typographic & Legal"
    ),
    sym!(
        "º",
        "\\textordmasculine",
        "masculine ordinal",
        "Typographic & Legal"
    ),
    sym!("†", "\\dag", "footnote dagger", "Typographic & Legal"),
    sym!(
        "‡",
        "\\ddag",
        "footnote double dagger",
        "Typographic & Legal"
    ),
    sym!("•", "\\textbullet", "bullet", "Typographic & Legal"),
    sym!("◦", "\\circ", "hollow bullet", "Typographic & Legal"),
    sym!(
        "‣",
        "\\triangleright",
        "triangular bullet",
        "Typographic & Legal"
    ),
    sym!(
        "※",
        "\\textreferencemark",
        "reference mark",
        "Typographic & Legal"
    ),
    sym!("✓", "\\checkmark", "check mark", "Typographic & Legal"),
    sym!("✗", "\\times", "ballot cross", "Typographic & Legal"),
    sym!("★", "\\bigstar", "filled star", "Typographic & Legal"),
    sym!("☆", "\\star", "outline star", "Typographic & Legal"),
    sym!("“", "``", "left double quote", "Typographic & Legal"),
    sym!("”", "''", "right double quote", "Typographic & Legal"),
    sym!("‘", "`", "left single quote", "Typographic & Legal"),
    sym!("’", "'", "right single quote", "Typographic & Legal"),
    sym!("¡", "!`", "inverted exclamation", "Typographic & Legal"),
    sym!("¿", "?`", "inverted question", "Typographic & Legal"),
    // 11. Currency (24)
    sym!("$", "\\$", "US Dollar", "Currency"),
    sym!("€", "\\euro", "Euro", "Currency"),
    sym!("£", "\\pounds", "British Pound", "Currency"),
    sym!("¥", "\\yen", "Japanese Yen / Yuan", "Currency"),
    sym!("R", "\\text{R}", "South African Rand", "Currency"),
    sym!("₪", "\\text{ILS}", "Israeli New Shekel", "Currency"),
    sym!("₹", "\\text{INR}", "Indian Rupee", "Currency"),
    sym!("₩", "\\text{KRW}", "South Korean Won", "Currency"),
    sym!("₽", "\\text{RUB}", "Russian Ruble", "Currency"),
    sym!("₺", "\\text{TRY}", "Turkish Lira", "Currency"),
    sym!("₦", "\\text{NGN}", "Nigerian Naira", "Currency"),
    sym!("₵", "\\text{GHS}", "Ghanaian Cedi", "Currency"),
    sym!("₱", "\\text{PHP}", "Philippine Peso", "Currency"),
    sym!("฿", "\\text{THB}", "Thai Baht", "Currency"),
    sym!("₫", "\\text{VND}", "Vietnamese Dong", "Currency"),
    sym!("₴", "\\text{UAH}", "Ukrainian Hryvnia", "Currency"),
    sym!("₸", "\\text{KZT}", "Kazakhstani Tenge", "Currency"),
    sym!("₡", "\\text{CRC}", "Costa Rican Colon", "Currency"),
    sym!("₲", "\\text{PYG}", "Paraguayan Guarani", "Currency"),
    sym!("₿", "\\text{BTC}", "Bitcoin", "Currency"),
    sym!("¢", "\\textcent", "cent", "Currency"),
    sym!("¤", "\\textcurrency", "generic currency", "Currency"),
    sym!("ƒ", "\\textflorin", "florin / guilder", "Currency"),
    sym!("CHF", "\\text{CHF}", "Swiss Franc", "Currency"),
    // 12. Super/Subscripts & Fractions (44)
    sym!("⁰", "^0", "superscript 0", "Super/Subscripts & Fractions"),
    sym!("¹", "^1", "superscript 1", "Super/Subscripts & Fractions"),
    sym!("²", "^2", "superscript 2", "Super/Subscripts & Fractions"),
    sym!("³", "^3", "superscript 3", "Super/Subscripts & Fractions"),
    sym!("⁴", "^4", "superscript 4", "Super/Subscripts & Fractions"),
    sym!("⁵", "^5", "superscript 5", "Super/Subscripts & Fractions"),
    sym!("⁶", "^6", "superscript 6", "Super/Subscripts & Fractions"),
    sym!("⁷", "^7", "superscript 7", "Super/Subscripts & Fractions"),
    sym!("⁸", "^8", "superscript 8", "Super/Subscripts & Fractions"),
    sym!("⁹", "^9", "superscript 9", "Super/Subscripts & Fractions"),
    sym!(
        "⁺",
        "^+",
        "superscript plus",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⁻",
        "^-",
        "superscript minus",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⁼",
        "^=",
        "superscript equals",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⁽",
        "^(",
        "superscript left paren",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⁾",
        "^)",
        "superscript right paren",
        "Super/Subscripts & Fractions"
    ),
    sym!("ⁿ", "^n", "superscript n", "Super/Subscripts & Fractions"),
    sym!("ⁱ", "^i", "superscript i", "Super/Subscripts & Fractions"),
    sym!("₀", "_0", "subscript 0", "Super/Subscripts & Fractions"),
    sym!("₁", "_1", "subscript 1", "Super/Subscripts & Fractions"),
    sym!("₂", "_2", "subscript 2", "Super/Subscripts & Fractions"),
    sym!("₃", "_3", "subscript 3", "Super/Subscripts & Fractions"),
    sym!("₄", "_4", "subscript 4", "Super/Subscripts & Fractions"),
    sym!("₅", "_5", "subscript 5", "Super/Subscripts & Fractions"),
    sym!("₆", "_6", "subscript 6", "Super/Subscripts & Fractions"),
    sym!("₇", "_7", "subscript 7", "Super/Subscripts & Fractions"),
    sym!("₈", "_8", "subscript 8", "Super/Subscripts & Fractions"),
    sym!("₉", "_9", "subscript 9", "Super/Subscripts & Fractions"),
    sym!("₊", "_+", "subscript plus", "Super/Subscripts & Fractions"),
    sym!("₋", "_-", "subscript minus", "Super/Subscripts & Fractions"),
    sym!(
        "₌",
        "_=",
        "subscript equals",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "₍",
        "_(",
        "subscript left paren",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "₎",
        "_)",
        "subscript right paren",
        "Super/Subscripts & Fractions"
    ),
    sym!("ᵢ", "_i", "subscript i", "Super/Subscripts & Fractions"),
    sym!("ⱼ", "_j", "subscript j", "Super/Subscripts & Fractions"),
    sym!("ₖ", "_k", "subscript k", "Super/Subscripts & Fractions"),
    sym!("ₙ", "_n", "subscript n", "Super/Subscripts & Fractions"),
    sym!(
        "½",
        "\\frac{1}{2}",
        "one half",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⅓",
        "\\frac{1}{3}",
        "one third",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⅔",
        "\\frac{2}{3}",
        "two thirds",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "¼",
        "\\frac{1}{4}",
        "one quarter",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "¾",
        "\\frac{3}{4}",
        "three quarters",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⅕",
        "\\frac{1}{5}",
        "one fifth",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⅛",
        "\\frac{1}{8}",
        "one eighth",
        "Super/Subscripts & Fractions"
    ),
    sym!(
        "⅜",
        "\\frac{3}{8}",
        "three eighths",
        "Super/Subscripts & Fractions"
    ),
    // 13. Hebrew Letters & Punctuation (32: 22 letters + 5 Sofit finals + 5 punctuation/currency)
    sym!(
        "\u{05D0}",
        "\\texthebrew{\u{05D0}}",
        "Alef / Aleph (אלף, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D1}",
        "\\texthebrew{\u{05D1}}",
        "Bet / Vet (בית, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D2}",
        "\\texthebrew{\u{05D2}}",
        "Gimel (גימל, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D3}",
        "\\texthebrew{\u{05D3}}",
        "Dalet (דלת, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D4}",
        "\\texthebrew{\u{05D4}}",
        "He / Hey (הא, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D5}",
        "\\texthebrew{\u{05D5}}",
        "Vav / Waw (וו, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D6}",
        "\\texthebrew{\u{05D6}}",
        "Zayin (זין, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D7}",
        "\\texthebrew{\u{05D7}}",
        "Chet / Het (חית, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D8}",
        "\\texthebrew{\u{05D8}}",
        "Tet (טית, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05D9}",
        "\\texthebrew{\u{05D9}}",
        "Yod / Yud (יוד, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05DB}",
        "\\texthebrew{\u{05DB}}",
        "Kaf / Khaf (כף, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05DC}",
        "\\texthebrew{\u{05DC}}",
        "Lamed (למד, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05DE}",
        "\\texthebrew{\u{05DE}}",
        "Mem (מם, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E0}",
        "\\texthebrew{\u{05E0}}",
        "Nun (נון, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E1}",
        "\\texthebrew{\u{05E1}}",
        "Samekh / Samech (סמך, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E2}",
        "\\texthebrew{\u{05E2}}",
        "Ayin (עין, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E4}",
        "\\texthebrew{\u{05E4}}",
        "Pe / Fe (פא, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E6}",
        "\\texthebrew{\u{05E6}}",
        "Tsadi / Tzadi (צדי, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E7}",
        "\\texthebrew{\u{05E7}}",
        "Qof / Kuf (קוף, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E8}",
        "\\texthebrew{\u{05E8}}",
        "Resh (ריש, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E9}",
        "\\texthebrew{\u{05E9}}",
        "Shin / Sin (שין, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05EA}",
        "\\texthebrew{\u{05EA}}",
        "Tav / Taf (תו, Hebrew letter)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05DA}",
        "\\texthebrew{\u{05DA}}",
        "Kaf Sofit / Final Kaf (כף סופית, Hebrew final)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05DD}",
        "\\texthebrew{\u{05DD}}",
        "Mem Sofit / Final Mem (מם סופית, Hebrew final)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05DF}",
        "\\texthebrew{\u{05DF}}",
        "Nun Sofit / Final Nun (נון סופית, Hebrew final)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E3}",
        "\\texthebrew{\u{05E3}}",
        "Pe Sofit / Final Pe (פא סופית, Hebrew final)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05E5}",
        "\\texthebrew{\u{05E5}}",
        "Tsadi Sofit / Final Tzadi (צדי סופית, Hebrew final)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05F3}",
        "\\texthebrew{\u{05F3}}",
        "Geresh (גרש, Hebrew abbreviation punctuation)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05F4}",
        "\\texthebrew{\u{05F4}}",
        "Gershayim (גרשיים, Hebrew acronym punctuation)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05BE}",
        "\\texthebrew{\u{05BE}}",
        "Maqaf / Maqqef (מקף, Hebrew hyphen punctuation)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{05C3}",
        "\\texthebrew{\u{05C3}}",
        "Sof Pasuq (סוף פסוק, Hebrew verse end punctuation)",
        "Hebrew Letters & Punctuation"
    ),
    sym!(
        "\u{20AA}",
        "\\texthebrew{\u{20AA}}",
        "Shekel / NIS (שקל חדש, Israeli New Shekel)",
        "Hebrew Letters & Punctuation"
    ),
    // 14. Hebrew Vowelisation (Niqqud & Vocalised) (76: 16 standalone combining marks + 60 pre-vocalised letters)
    // 14a. All 16 standalone combining Niqqud / Dagesh / Shin-Sin / Rafe / Meteg marks (U+05B0..U+05C2)
    sym!(
        "\u{05B0}",
        "\\texthebrew{\u{05B0}}",
        "Shva / Sheva (שווא, niqqud nikud combining U+05B0)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B1}",
        "\\texthebrew{\u{05B1}}",
        "Chataf Segol / Hataf Segol (חטף סגול, niqqud combining U+05B1)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B2}",
        "\\texthebrew{\u{05B2}}",
        "Chataf Patach / Hataf Patah (חטף פתח, niqqud combining U+05B2)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B3}",
        "\\texthebrew{\u{05B3}}",
        "Chataf Kamatz / Hataf Qamats (חטף קמץ, niqqud combining U+05B3)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B4}",
        "\\texthebrew{\u{05B4}}",
        "Chirik / Hiriq (חיריק, niqqud vowel i, U+05B4)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B5}",
        "\\texthebrew{\u{05B5}}",
        "Tzere / Tsere (צירה, niqqud vowel e, U+05B5)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B6}",
        "\\texthebrew{\u{05B6}}",
        "Segol (סגול, niqqud vowel e, U+05B6)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B7}",
        "\\texthebrew{\u{05B7}}",
        "Patach / Patah (פתח, niqqud vowel a, U+05B7)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B8}",
        "\\texthebrew{\u{05B8}}",
        "Kamatz / Qamats (קמץ, niqqud vowel a/o, U+05B8)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05B9}",
        "\\texthebrew{\u{05B9}}",
        "Cholam / Holam (חולם, niqqud vowel o, U+05B9)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05BB}",
        "\\texthebrew{\u{05BB}}",
        "Kubutz / Qubuts (קובוץ, niqqud vowel u, U+05BB)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05BC}",
        "\\texthebrew{\u{05BC}}",
        "Dagesh / Mapiq / Shuruq (דגש ומפיק, niqqud dot, U+05BC)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05BD}",
        "\\texthebrew{\u{05BD}}",
        "Meteg / Siluq (מתג, Hebrew stress mark, U+05BD)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05BF}",
        "\\texthebrew{\u{05BF}}",
        "Rafe / Raphe (רפה, Hebrew fricative bar, U+05BF)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05C1}",
        "\\texthebrew{\u{05C1}}",
        "Shin Dot Right (נקודת שין ימנית, niqqud sh, U+05C1)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05C2}",
        "\\texthebrew{\u{05C2}}",
        "Sin Dot Left (נקודת שין שמאלית, niqqud s, U+05C2)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    // 14b. Pre-vocalised Alef with all 11 vowels (11)
    sym!(
        "\u{05D0}\u{05B8}",
        "\\texthebrew{\u{05D0}\u{05B8}}",
        "Alef Kamatz (אלף קמץ, a, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B7}",
        "\\texthebrew{\u{05D0}\u{05B7}}",
        "Alef Patach (אלף פתח, a, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B5}",
        "\\texthebrew{\u{05D0}\u{05B5}}",
        "Alef Tzere (אלף צירה, e, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B6}",
        "\\texthebrew{\u{05D0}\u{05B6}}",
        "Alef Segol (אלף סגול, e, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B4}",
        "\\texthebrew{\u{05D0}\u{05B4}}",
        "Alef Chirik (אלף חיריק, i, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B9}",
        "\\texthebrew{\u{05D0}\u{05B9}}",
        "Alef Cholam (אלף חולם, o, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05BB}",
        "\\texthebrew{\u{05D0}\u{05BB}}",
        "Alef Kubutz (אלף קובוץ, u, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B0}",
        "\\texthebrew{\u{05D0}\u{05B0}}",
        "Alef Shva (אלף שווא, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B1}",
        "\\texthebrew{\u{05D0}\u{05B1}}",
        "Alef Chataf Segol (אלף חטף סגול, e, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B2}",
        "\\texthebrew{\u{05D0}\u{05B2}}",
        "Alef Chataf Patach (אלף חטף פתח, a, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D0}\u{05B3}",
        "\\texthebrew{\u{05D0}\u{05B3}}",
        "Alef Chataf Kamatz (אלף חטף קמץ, o, vocalised)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    // 14c. Begadkefat with Dagesh & Rafe (12)
    sym!(
        "\u{05D1}\u{05BC}",
        "\\texthebrew{\u{05D1}\u{05BC}}",
        "Bet Dagesh (בית דגושה, b, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D1}\u{05BF}",
        "\\texthebrew{\u{05D1}\u{05BF}}",
        "Bet Rafe / Vet (בית רפה, v, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D2}\u{05BC}",
        "\\texthebrew{\u{05D2}\u{05BC}}",
        "Gimel Dagesh (גימל דגושה, g, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D3}\u{05BC}",
        "\\texthebrew{\u{05D3}\u{05BC}}",
        "Dalet Dagesh (דלת דגושה, d, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DB}\u{05BC}",
        "\\texthebrew{\u{05DB}\u{05BC}}",
        "Kaf Dagesh (כף דגושה, k, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DA}\u{05BC}",
        "\\texthebrew{\u{05DA}\u{05BC}}",
        "Kaf Sofit Dagesh (כף סופית דגושה, final k)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DB}\u{05BF}",
        "\\texthebrew{\u{05DB}\u{05BF}}",
        "Kaf Rafe / Khaf (כף רפה, kh, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E4}\u{05BC}",
        "\\texthebrew{\u{05E4}\u{05BC}}",
        "Pe Dagesh (פא דגושה, p, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E3}\u{05BC}",
        "\\texthebrew{\u{05E3}\u{05BC}}",
        "Pe Sofit Dagesh (פא סופית דגושה, final p)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E4}\u{05BF}",
        "\\texthebrew{\u{05E4}\u{05BF}}",
        "Pe Rafe / Fe (פא רפה, f, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05EA}\u{05BC}",
        "\\texthebrew{\u{05EA}\u{05BC}}",
        "Tav Dagesh (תו דגושה, t, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05EA}\u{05BF}",
        "\\texthebrew{\u{05EA}\u{05BF}}",
        "Tav Rafe (תו רפה, th/s, begadkefat)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    // 14d. Vav, Shin/Sin, He Mapiq, Yod (10)
    sym!(
        "\u{05D5}\u{05BC}",
        "\\texthebrew{\u{05D5}\u{05BC}}",
        "Vav Shuruq (שורוק, u, Vav Dagesh)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D5}\u{05B9}",
        "\\texthebrew{\u{05D5}\u{05B9}}",
        "Vav Cholam Male (חולם מלא, o, Vav Cholam)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E9}\u{05C1}",
        "\\texthebrew{\u{05E9}\u{05C1}}",
        "Shin with Right Dot (שין ימנית, sh)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E9}\u{05C2}",
        "\\texthebrew{\u{05E9}\u{05C2}}",
        "Sin with Left Dot (שין שמאלית, s)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E9}\u{05BC}\u{05C1}",
        "\\texthebrew{\u{05E9}\u{05BC}\u{05C1}}",
        "Shin with Dagesh (שין ימנית דגושה, sh)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E9}\u{05BC}\u{05C2}",
        "\\texthebrew{\u{05E9}\u{05BC}\u{05C2}}",
        "Sin with Dagesh (שין שמאלית דגושה, s)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D4}\u{05BC}",
        "\\texthebrew{\u{05D4}\u{05BC}}",
        "He Mapiq (הא במפיק, pronounced final h)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D9}\u{05B4}",
        "\\texthebrew{\u{05D9}\u{05B4}}",
        "Yod Chirik (יוד חיריק, yi)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D9}\u{05BC}",
        "\\texthebrew{\u{05D9}\u{05BC}}",
        "Yod Dagesh (יוד דגושה, yy)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D9}\u{05B0}",
        "\\texthebrew{\u{05D9}\u{05B0}}",
        "Yod Shva (יוד שווא, prefix ye-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    // 14e. Common vocalised letters, guttural Chatafim, and prefixes (27)
    sym!(
        "\u{05DC}\u{05B8}",
        "\\texthebrew{\u{05DC}\u{05B8}}",
        "Lamed Kamatz (למד קמץ, la)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DC}\u{05B0}",
        "\\texthebrew{\u{05DC}\u{05B0}}",
        "Lamed Shva (למד שווא, prefix le-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DC}\u{05B6}",
        "\\texthebrew{\u{05DC}\u{05B6}}",
        "Lamed Segol (למד סגול, le)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DC}\u{05B4}",
        "\\texthebrew{\u{05DC}\u{05B4}}",
        "Lamed Chirik (למד חיריק, li)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DE}\u{05B8}",
        "\\texthebrew{\u{05DE}\u{05B8}}",
        "Mem Kamatz (מם קמץ, ma)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DE}\u{05B0}",
        "\\texthebrew{\u{05DE}\u{05B0}}",
        "Mem Shva (מם שווא, me)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DE}\u{05B4}",
        "\\texthebrew{\u{05DE}\u{05B4}}",
        "Mem Chirik (מם חיריק, prefix mi-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DE}\u{05B5}",
        "\\texthebrew{\u{05DE}\u{05B5}}",
        "Mem Tzere (מם צירה, me)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E0}\u{05B8}",
        "\\texthebrew{\u{05E0}\u{05B8}}",
        "Nun Kamatz (נון קמץ, na)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E0}\u{05B0}",
        "\\texthebrew{\u{05E0}\u{05B0}}",
        "Nun Shva (נון שווא, ne)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E0}\u{05B4}",
        "\\texthebrew{\u{05E0}\u{05B4}}",
        "Nun Chirik (נון חיריק, ni)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E8}\u{05B8}",
        "\\texthebrew{\u{05E8}\u{05B8}}",
        "Resh Kamatz (ריש קמץ, ra)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E8}\u{05B0}",
        "\\texthebrew{\u{05E8}\u{05B0}}",
        "Resh Shva (ריש שווא, re)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E8}\u{05B4}",
        "\\texthebrew{\u{05E8}\u{05B4}}",
        "Resh Chirik (ריש חיריק, ri)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D7}\u{05B2}",
        "\\texthebrew{\u{05D7}\u{05B2}}",
        "Chet Chataf Patach (חית חטף פתח, cha)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D7}\u{05B1}",
        "\\texthebrew{\u{05D7}\u{05B1}}",
        "Chet Chataf Segol (חית חטף סגול, che)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D7}\u{05B3}",
        "\\texthebrew{\u{05D7}\u{05B3}}",
        "Chet Chataf Kamatz (חית חטף קמץ, cho)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E2}\u{05B2}",
        "\\texthebrew{\u{05E2}\u{05B2}}",
        "Ayin Chataf Patach (עין חטף פתח, a)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E2}\u{05B1}",
        "\\texthebrew{\u{05E2}\u{05B1}}",
        "Ayin Chataf Segol (עין חטף סגול, e)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E2}\u{05B3}",
        "\\texthebrew{\u{05E2}\u{05B3}}",
        "Ayin Chataf Kamatz (עין חטף קמץ, o)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D4}\u{05B7}",
        "\\texthebrew{\u{05D4}\u{05B7}}",
        "He Patach (הא פתח, definite article ha-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D4}\u{05B8}",
        "\\texthebrew{\u{05D4}\u{05B8}}",
        "He Kamatz (הא קמץ, definite article ha-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D4}\u{05B2}",
        "\\texthebrew{\u{05D4}\u{05B2}}",
        "He Chataf Patach (הא חטף פתח, interrogative ha-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D5}\u{05B0}",
        "\\texthebrew{\u{05D5}\u{05B0}}",
        "Vav Shva (וו שווא, conjunction ve-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05D1}\u{05B0}\u{05BC}",
        "\\texthebrew{\u{05D1}\u{05B0}\u{05BC}}",
        "Bet Dagesh Shva (בית דגושה שווא, prefix be-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05DB}\u{05B0}\u{05BC}",
        "\\texthebrew{\u{05DB}\u{05B0}\u{05BC}}",
        "Kaf Dagesh Shva (כף דגושה שווא, prefix ke-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
    sym!(
        "\u{05E9}\u{05B6}\u{05C1}",
        "\\texthebrew{\u{05E9}\u{05B6}\u{05C1}}",
        "Shin Segol (שין סגול, relative prefix she-)",
        "Hebrew Vowelisation (Niqqud & Vocalised)"
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn catalogs_meet_symbol_font_size_and_language_counts() {
        assert!(
            symbol_catalog().len() >= 500,
            "got {}",
            symbol_catalog().len()
        );
        assert_eq!(symbol_catalog().len(), 508);
        assert_eq!(SYMBOL_CATEGORIES.len(), 14);
        assert!(!SYMBOL_CATEGORIES.contains(&"Hebrew Rashi Script (27 Letters)"));
        for cat in SYMBOL_CATEGORIES {
            let count = search_symbols("", Some(cat)).len();
            assert!(count >= 20, "category '{cat}' had only {count} symbols");
        }
        assert_eq!(FONT_SIZES_PT.len(), 19);
        assert_eq!(CODE_LANGUAGES.len(), 40);
        assert_eq!(FONT_CATALOG.len(), 28);
        assert!(FONT_CATALOG.iter().any(|f| f.name == "Carlito"));
        assert!(FONT_CATALOG.iter().any(|f| f.name == "STIX Two Text"));
        assert!(FONT_CATALOG.iter().any(|f| f.name == "JetBrains Mono"));
        assert!(FONT_CATALOG
            .iter()
            .any(|f| f.name == "Calibri" && f.is_office_alias));
        assert!(validate_font_size_pt(10.5).is_ok());
        assert!(validate_font_size_pt(2.0).is_err());

        let hl = highlight_code_html("def f(x):\n    # comment\n    return \"ok\"\n", "python");
        assert!(hl.contains("tok-kw"));
        assert!(hl.contains("tok-cmt"));
        assert!(hl.contains("tok-str"));

        // Rust attributes (#[derive]) and lifetimes ('a) must not be mis-highlighted
        let rust_hl = highlight_code_html(
            "#[derive(Debug)]\nfn f<'a>(x: &'a str) -> char { 'z' }\n",
            "rust",
        );
        assert!(!rust_hl.contains("tok-cmt"));
        assert!(rust_hl.contains("tok-kw"));
        assert!(rust_hl.contains(r#"<span class="tok-str">&apos;z&apos;</span>"#));
    }

    #[test]
    fn hebrew_sil_ofl_fonts_and_original_12_categories_intact() {
        // Verify all 5 SIL OFL 1.1 Hebrew fonts including Noto Rashi Hebrew, Gveret Levin, and Solitreo
        for required_font in [
            "Noto Rashi Hebrew",
            "Gveret Levin",
            "Solitreo",
            "Noto Serif Hebrew",
            "Frank Ruhl Libre",
        ] {
            let entry = FONT_CATALOG
                .iter()
                .find(|f| f.name == required_font)
                .unwrap_or_else(|| panic!("missing SIL OFL font '{required_font}'"));
            assert_eq!(entry.license, "SIL OFL 1.1");
            assert!(!entry.is_office_alias);
            assert_eq!(entry.latex_font, required_font);
        }
        assert_eq!(BUNDLED_HEBREW_SCRIPT_FONTS.len(), 3);
        assert_eq!(BUNDLED_HEBREW_SCRIPT_FONTS[0].name, "Noto Rashi Hebrew");
        assert_eq!(
            BUNDLED_HEBREW_SCRIPT_FONTS[0].woff_file,
            "NotoRashiHebrew-Regular.woff"
        );
        assert_eq!(
            BUNDLED_HEBREW_SCRIPT_FONTS[0].ttf_file,
            "NotoRashiHebrew-Regular.ttf"
        );
        assert_eq!(BUNDLED_HEBREW_SCRIPT_FONTS[1].name, "Gveret Levin");
        assert_eq!(
            BUNDLED_HEBREW_SCRIPT_FONTS[1].woff_file,
            "GveretLevin-Regular.woff"
        );
        assert_eq!(
            BUNDLED_HEBREW_SCRIPT_FONTS[1].ttf_file,
            "GveretLevin-Regular.ttf"
        );
        assert_eq!(BUNDLED_HEBREW_SCRIPT_FONTS[2].name, "Solitreo");
        assert_eq!(
            BUNDLED_HEBREW_SCRIPT_FONTS[2].woff_file,
            "Solitreo-Regular.woff"
        );
        assert_eq!(
            BUNDLED_HEBREW_SCRIPT_FONTS[2].ttf_file,
            "Solitreo-Regular.ttf"
        );

        let rashi_font = FONT_CATALOG
            .iter()
            .find(|f| f.name == "Noto Rashi Hebrew")
            .unwrap();
        assert!(rashi_font.css_stack.contains("Noto Rashi Hebrew"));

        // Verify all 12 original categories and 400 original symbols remain 100% intact
        let original_counts: [(&str, usize); 12] = [
            ("Greek Lower/Upper", 56),
            ("Operators", 34),
            ("Relations", 36),
            ("Sets & Logic", 34),
            ("Calculus & Linear Algebra", 28),
            ("Arrows", 36),
            ("Accents", 24),
            ("Delimiters", 24),
            ("Science & Units", 30),
            ("Typographic & Legal", 30),
            ("Currency", 24),
            ("Super/Subscripts & Fractions", 44),
        ];
        let mut original_total = 0usize;
        for (cat, expected) in original_counts {
            let got = search_symbols("", Some(cat)).len();
            assert_eq!(got, expected, "original category '{cat}' count changed");
            original_total += got;
        }
        assert_eq!(original_total, 400);
    }

    #[test]
    fn hebrew_letters_and_punctuation_complete() {
        let hebrew = search_symbols("", Some("Hebrew Letters & Punctuation"));
        assert_eq!(hebrew.len(), 32);

        let unicodes: HashSet<&str> = hebrew.iter().map(|s| s.unicode).collect();
        assert_eq!(
            unicodes.len(),
            32,
            "duplicate unicode in Hebrew Letters & Punctuation"
        );

        // All 27 Hebrew letters (U+05D0..=U+05EA: 22 letters + 5 Sofit finals)
        for cp in 0x05D0u32..=0x05EAu32 {
            let ch = char::from_u32(cp).unwrap().to_string();
            let entry = hebrew
                .iter()
                .find(|s| s.unicode == ch)
                .unwrap_or_else(|| panic!("missing Hebrew letter U+{cp:04X}"));
            assert_eq!(entry.latex, format!("\\texthebrew{{{ch}}}"));
        }

        // All 5 required punctuation & currency symbols
        for (sym_u, tag) in [
            ("\u{05F3}", "Geresh"),
            ("\u{05F4}", "Gershayim"),
            ("\u{05BE}", "Maqaf"),
            ("\u{05C3}", "Sof Pasuq"),
            ("\u{20AA}", "Shekel"),
        ] {
            let entry = hebrew
                .iter()
                .find(|s| s.unicode == sym_u)
                .unwrap_or_else(|| panic!("missing Hebrew punctuation {tag}"));
            assert_eq!(entry.latex, format!("\\texthebrew{{{sym_u}}}"));
            assert!(
                entry.name.contains(tag),
                "missing tag '{tag}' in '{}'",
                entry.name
            );
        }
    }

    #[test]
    fn hebrew_vowelisation_niqqud_and_prevocalised_complete() {
        let niqqud = search_symbols("", Some("Hebrew Vowelisation (Niqqud & Vocalised)"));
        assert!(niqqud.len() >= 52, "got {}", niqqud.len());
        assert_eq!(niqqud.len(), 76);

        let unicodes: HashSet<&str> = niqqud.iter().map(|s| s.unicode).collect();
        assert_eq!(
            unicodes.len(),
            niqqud.len(),
            "duplicate unicode in Hebrew Vowelisation"
        );

        // All 16 standalone combining Niqqud / Dagesh / Shin-Sin / Rafe / Meteg marks
        let expected_marks: [char; 16] = [
            '\u{05B0}', '\u{05B1}', '\u{05B2}', '\u{05B3}', '\u{05B4}', '\u{05B5}', '\u{05B6}',
            '\u{05B7}', '\u{05B8}', '\u{05B9}', '\u{05BB}', '\u{05BC}', '\u{05BD}', '\u{05BF}',
            '\u{05C1}', '\u{05C2}',
        ];
        for mark in expected_marks {
            let s = mark.to_string();
            let entry = niqqud
                .iter()
                .find(|e| e.unicode == s)
                .unwrap_or_else(|| panic!("missing combining mark U+{:04X}", mark as u32));
            assert_eq!(entry.latex, format!("\\texthebrew{{{s}}}"));
        }

        // Count ready-to-insert pre-vocalised Hebrew letters (base Hebrew letter + >=1 combining mark)
        let prevocalised: Vec<&SymbolEntry> = niqqud
            .iter()
            .filter(|e| {
                let mut chars = e.unicode.chars();
                let first_is_letter = chars
                    .next()
                    .map(|c| ('\u{05D0}'..='\u{05EA}').contains(&c))
                    .unwrap_or(false);
                first_is_letter && chars.next().is_some()
            })
            .collect();
        assert!(
            prevocalised.len() >= 36,
            "expected >= 36 pre-vocalised letters, got {}",
            prevocalised.len()
        );
        assert_eq!(prevocalised.len(), 60);

        // Spot-check all explicitly required pre-vocalised clusters
        let required_clusters = [
            "\u{05D0}\u{05B8}",
            "\u{05D0}\u{05B7}",
            "\u{05D0}\u{05B5}",
            "\u{05D0}\u{05B6}",
            "\u{05D0}\u{05B4}",
            "\u{05D0}\u{05B9}",
            "\u{05D0}\u{05BB}",
            "\u{05D0}\u{05B0}",
            "\u{05D0}\u{05B1}",
            "\u{05D0}\u{05B2}",
            "\u{05D0}\u{05B3}",
            "\u{05D1}\u{05BC}",
            "\u{05D1}\u{05BF}",
            "\u{05D2}\u{05BC}",
            "\u{05D3}\u{05BC}",
            "\u{05DB}\u{05BC}",
            "\u{05DA}\u{05BC}",
            "\u{05DB}\u{05BF}",
            "\u{05E4}\u{05BC}",
            "\u{05E3}\u{05BC}",
            "\u{05E4}\u{05BF}",
            "\u{05EA}\u{05BC}",
            "\u{05EA}\u{05BF}",
            "\u{05D5}\u{05BC}",
            "\u{05D5}\u{05B9}",
            "\u{05E9}\u{05C1}",
            "\u{05E9}\u{05C2}",
            "\u{05E9}\u{05BC}\u{05C1}",
            "\u{05E9}\u{05BC}\u{05C2}",
            "\u{05D4}\u{05BC}",
            "\u{05D9}\u{05B4}",
            "\u{05D9}\u{05BC}",
            "\u{05DC}\u{05B8}",
            "\u{05DE}\u{05B8}",
            "\u{05E0}\u{05B8}",
            "\u{05E8}\u{05B8}",
            "\u{05D7}\u{05B2}",
            "\u{05E2}\u{05B2}",
        ];
        for cluster in required_clusters {
            assert!(
                unicodes.contains(cluster),
                "missing required pre-vocalised Hebrew cluster {cluster:?}"
            );
        }
    }

    #[test]
    fn hebrew_script_formatters_and_clean_14_category_catalog() {
        // Redundant duplicate "Hebrew Rashi Script (27 Letters)" category is removed cleanly.
        assert!(search_symbols("", Some("Hebrew Rashi Script (27 Letters)")).is_empty());

        // Preserved Rashi LaTeX formatter (normal + injection-safe escaping)
        assert_eq!(format_rashi_latex("בראשית"), "\\rashi{בראשית}");
        assert_eq!(
            format_rashi_latex("א}\\cmd{x}"),
            "\\rashi{א\\}\\textbackslash{}cmd\\{x\\}}"
        );

        // Preserved Rashi HTML & OOXML wrappers (identical contract)
        let html = format_rashi_html("רש״י <script>&");
        assert_eq!(
            html,
            "<span class=\"rashi-hebrew\" style=\"font-family:'Noto Rashi Hebrew','Rashi',serif\" dir=\"rtl\">רש״י &lt;script&gt;&amp;</span>"
        );
        let ooxml = format_rashi_ooxml_run("בראשית & <1>");
        assert!(ooxml.starts_with("<w:r><w:rPr>"));
        assert!(ooxml.contains("w:rFonts w:cs=\"Noto Rashi Hebrew\""));
        assert!(ooxml.contains("<w:rtl/>"));
        assert!(ooxml.contains("<w:lang w:bidi=\"he-IL\"/>"));
        assert!(ooxml.contains("<w:t xml:space=\"preserve\">בראשית &amp; &lt;1&gt;</w:t></w:r>"));

        // New Cursive Hebrew (Ktav Yad — Gveret Levin) & Sephardic Cursive (Solitreo) RTL helpers
        let ktav_html = format_hebrew_script_html_span("שלום <x>", "Gveret Levin");
        assert_eq!(
            ktav_html,
            "<span class=\"ktav-hebrew\" style=\"font-family:'Gveret Levin','Cursive Hebrew',cursive\" dir=\"rtl\">שלום &lt;x&gt;</span>"
        );
        let ktav_docx = format_hebrew_script_docx_run_xml("שלום & עולם", "ktav");
        assert!(ktav_docx.contains("w:rFonts w:cs=\"Gveret Levin\""));
        assert!(ktav_docx.contains("<w:rtl/>"));
        assert!(ktav_docx.contains("שלום &amp; עולם"));

        let sol_html = format_hebrew_script_html_span("ברכה", "Solitreo");
        assert_eq!(
            sol_html,
            "<span class=\"solitreo-hebrew\" style=\"font-family:'Solitreo','Sephardic Cursive Hebrew',cursive\" dir=\"rtl\">ברכה</span>"
        );
        let sol_docx = format_hebrew_script_docx_run_xml("ברכה", "solitreo");
        assert!(sol_docx.contains("w:rFonts w:cs=\"Solitreo\""));
        assert!(sol_docx.contains("<w:rtl/>"));

        // JSON catalog export reflects 14 categories, 508 symbols, 28 fonts, and all 3 bundled Hebrew script fonts
        let catalog = typography_catalog_to_json();
        assert_eq!(
            catalog.get("symbol_count").and_then(JsonValue::as_u64),
            Some(508)
        );
        assert_eq!(
            catalog
                .get("symbol_categories")
                .and_then(JsonValue::as_array)
                .map(|a| a.len()),
            Some(14)
        );
        assert_eq!(
            catalog
                .get("fonts")
                .and_then(JsonValue::as_array)
                .map(|a| a.len()),
            Some(28)
        );
        assert_eq!(
            catalog
                .get("hebrew_script_fonts")
                .and_then(JsonValue::as_array)
                .map(|a| a.len()),
            Some(3)
        );
        let json = catalog.to_pretty_string();
        assert!(json.contains("Noto Rashi Hebrew"));
        assert!(json.contains("Gveret Levin"));
        assert!(json.contains("Solitreo"));
        assert!(json.contains("GveretLevin-Regular.woff"));
        assert!(json.contains("Solitreo-Regular.woff"));
        assert!(json.contains("Noto Serif Hebrew"));
        assert!(json.contains("Frank Ruhl Libre"));
        assert!(json.contains("Hebrew Letters & Punctuation"));
        assert!(json.contains("Hebrew Vowelisation (Niqqud & Vocalised)"));
        assert!(!json.contains("Hebrew Rashi Script (27 Letters)"));

        // Search helper finds Hebrew and Niqqud symbols cleanly
        assert!(!search_symbols("kamatz", None).is_empty());
        assert!(!search_symbols("sofit", Some("Hebrew Letters & Punctuation")).is_empty());
    }
}
