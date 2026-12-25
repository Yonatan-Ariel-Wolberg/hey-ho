// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **CiteVault** — Pure-Rust BibTeX/RIS/CSL-JSON Codec, Export Cleaner, Deduplicator & 6-Style Formatter.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; pure in-memory parsing with zero network or subprocess calls; UTF-8 char-boundary guards prevent panics on truncated entries, BOMs, or multi-byte RIS/BibTeX inputs.
//! - **Key Public APIs:** `CitationStyle`, `Citation`, `MendeleyCleanupStats`, `DuplicateGroup`, `parse_bibtex`, `parse_ris`, `parse_csl_json`, `to_bibtex`, `to_csl_json`, `clean_mendeley_bibtex`, `find_duplicates`, `format_citation`, `format_bibliography`
//!
//! Parses and serializes BibTeX, RIS, and CSL-JSON libraries offline, cleans legacy reference-manager
//! export artefacts (e.g. Mendeley BibTeX fields & doubled braces), detects DOI/title duplicates,
//! and formats bibliographies across 6 styles (`Apa7`, `Nature`, `Vancouver`, `Ieee`, `Chicago`, `Harvard`).

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use std::collections::{BTreeMap, HashMap};

/// Supported academic bibliography styles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CitationStyle {
    Apa7,
    Nature,
    Vancouver,
    Ieee,
    Chicago,
    Harvard,
}

impl CitationStyle {
    /// Parses a style name string.
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "nature" => Self::Nature,
            "vancouver" => Self::Vancouver,
            "ieee" => Self::Ieee,
            "chicago" => Self::Chicago,
            "harvard" => Self::Harvard,
            _ => Self::Apa7,
        }
    }

    /// Canonical lowercase name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apa7 => "apa7",
            Self::Nature => "nature",
            Self::Vancouver => "vancouver",
            Self::Ieee => "ieee",
            Self::Chicago => "chicago",
            Self::Harvard => "harvard",
        }
    }
}

/// Structured bibliographic entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Citation {
    pub key: String,
    pub entry_type: String,
    pub authors: Vec<String>,
    pub title: String,
    pub journal: String,
    pub year: String,
    pub volume: String,
    pub issue: String,
    pub pages: String,
    pub doi: String,
    pub url: String,
    pub extra: BTreeMap<String, String>,
}

/// Statistics produced by [`clean_mendeley_bibtex`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MendeleyCleanupStats {
    pub entries_cleaned: usize,
    pub fields_stripped: usize,
    pub dois_normalized: usize,
    pub braces_normalized: usize,
}

/// Group of duplicate citation keys detected by [`find_duplicates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub reason: String,
    pub keys: Vec<String>,
}

/// Parses BibTeX entries into [`Citation`] records.
#[must_use]
pub fn parse_bibtex(input: &str) -> Vec<Citation> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut entries = Vec::new();
    let bytes = input.as_bytes();
    let mut pos = 0usize;

    while pos < input.len() {
        let Some(rel) = input[pos..].find('@') else {
            break;
        };
        let start = pos + rel + 1;
        if start >= input.len() {
            break;
        }

        // Find the next '{' or '(' delimiter starting the entry body.
        let rest = &input[start..];
        let brace_pos = rest.find('{');
        let paren_pos = rest.find('(');
        let Some((open_rel, open_b, close_b)) = (match (brace_pos, paren_pos) {
            (Some(b), Some(p)) if b <= p => Some((b, b'{', b'}')),
            (Some(_), Some(p)) => Some((p, b'(', b')')),
            (Some(b), None) => Some((b, b'{', b'}')),
            (None, Some(p)) => Some((p, b'(', b')')),
            (None, None) => None,
        }) else {
            break;
        };

        let raw_type = rest[..open_rel].trim();
        if raw_type.is_empty()
            || !raw_type
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            pos = start;
            continue;
        }
        let entry_type = raw_type.to_ascii_lowercase();
        // Track nested delimiter depth (`{...}` or `(...)`) while honoring backslash escapes
        // and top-level quoted strings so braces inside titles/abstracts never split an entry.
        let body_start = start + open_rel + 1;
        let mut depth = 1usize;
        let mut end = body_start;
        let mut in_quote = false;
        let mut escaped = false;
        while end < bytes.len() && depth > 0 {
            let b = bytes[end];
            if escaped {
                escaped = false;
                end += 1;
                continue;
            }
            if b == b'\\' {
                escaped = true;
                end += 1;
                continue;
            }
            if b == b'"' && depth == 1 {
                in_quote = !in_quote;
            } else if !in_quote {
                if b == open_b {
                    depth += 1;
                } else if b == close_b {
                    depth -= 1;
                }
            }
            end += 1;
        }

        if matches!(entry_type.as_str(), "comment" | "preamble" | "string") {
            pos = end;
            continue;
        }

        let body_end = if depth == 0 {
            end.saturating_sub(1)
        } else {
            end
        };
        if body_end < body_start
            || !input.is_char_boundary(body_start)
            || !input.is_char_boundary(body_end)
        {
            pos = end;
            continue;
        }

        let body = &input[body_start..body_end];
        if let Some((key_raw, fields_raw)) = body.split_once(',') {
            let mut cit = Citation {
                key: key_raw.trim().to_string(),
                entry_type,
                ..Citation::default()
            };
            for (k, v) in parse_bibtex_fields(fields_raw) {
                let clean = unbrace_value(&v);
                match k.as_str() {
                    "author" => {
                        cit.authors = split_bibtex_authors(&clean);
                    }
                    "title" => cit.title = clean,
                    "journal" | "booktitle" => cit.journal = clean,
                    "year" => cit.year = clean,
                    "volume" => cit.volume = clean,
                    "number" | "issue" => cit.issue = clean,
                    "pages" => cit.pages = clean.replace("--", "-"),
                    "doi" => cit.doi = normalize_doi(&clean),
                    "url" => cit.url = clean,
                    _ => {
                        cit.extra.insert(k, clean);
                    }
                }
            }
            entries.push(cit);
        }
        pos = end;
    }

    entries
}

/// Parses RIS (`TY  - ... ER  -`) references into [`Citation`] records.
#[must_use]
pub fn parse_ris(input: &str) -> Vec<Citation> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut entries = Vec::new();
    let mut cur: Option<Citation> = None;
    let mut counter = 0usize;
    let mut used_keys: HashMap<String, usize> = HashMap::new();

    let finalize_entry = |mut c: Citation, used: &mut HashMap<String, usize>| -> Citation {
        if let Some(first_a) = c.authors.first() {
            let surname = first_a
                .split(',')
                .next()
                .unwrap_or("ref")
                .chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
                .to_ascii_lowercase();
            if !surname.is_empty() && !c.year.is_empty() {
                c.key = format!("{surname}{}", c.year);
            }
        }
        // Disambiguate colliding `surnameYEAR` RIS keys deterministically (`a`..`z`, then `_N`).
        let base = c.key.clone();
        let count = used.entry(base.clone()).or_insert(0);
        if *count > 0 {
            let suffix = if *count <= 26 {
                char::from(b'a' + (*count - 1) as u8).to_string()
            } else {
                format!("_{}", *count)
            };
            c.key = format!("{base}{suffix}");
        }
        *count += 1;
        c
    };

    for line in input.lines() {
        let trimmed = line.trim_start_matches('\u{feff}').trim();
        let Some((tag, val)) = parse_ris_tag_line(trimmed) else {
            continue;
        };
        match tag {
            "TY" => {
                if let Some(prev) = cur.take() {
                    entries.push(finalize_entry(prev, &mut used_keys));
                }
                counter += 1;
                cur = Some(Citation {
                    key: format!("ris{counter}"),
                    entry_type: if val == "JOUR" {
                        "article".to_string()
                    } else {
                        "misc".to_string()
                    },
                    ..Citation::default()
                });
            }
            "ER" => {
                if let Some(c) = cur.take() {
                    entries.push(finalize_entry(c, &mut used_keys));
                }
            }
            _ => {
                if let Some(c) = cur.as_mut() {
                    match tag {
                        "AU" | "A1" => c.authors.push(val.to_string()),
                        "TI" | "T1" => c.title = val.to_string(),
                        "JO" | "JF" | "T2" => c.journal = val.to_string(),
                        "PY" | "Y1" => {
                            c.year = val.chars().take(4).collect();
                        }
                        "VL" => c.volume = val.to_string(),
                        "IS" => c.issue = val.to_string(),
                        "SP" => c.pages = val.to_string(),
                        "EP" => {
                            if !c.pages.is_empty() {
                                c.pages.push('-');
                            }
                            c.pages.push_str(val);
                        }
                        "DO" => c.doi = normalize_doi(val),
                        "UR" => c.url = val.to_string(),
                        _ => {}
                    }
                }
            }
        }
    }
    if let Some(c) = cur {
        entries.push(finalize_entry(c, &mut used_keys));
    }
    entries
}

fn parse_ris_tag_line(trimmed: &str) -> Option<(&str, &str)> {
    let mut chars = trimmed.chars();
    let c0 = chars.next()?;
    let c1 = chars.next()?;
    if !(c0.is_ascii_alphanumeric() && c1.is_ascii_alphanumeric()) {
        return None;
    }
    let rest = chars.as_str();
    let val_raw = rest.strip_prefix("  -")?;
    // Both c0 and c1 are 1-byte ASCII chars, so byte index 2 is always a valid char boundary.
    Some((&trimmed[..2], val_raw.trim()))
}

/// Parses CSL-JSON array into [`Citation`] records.
pub fn parse_csl_json(input: &str) -> Result<Vec<Citation>> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let val = parse_json(input)?;
    let arr = val
        .as_array()
        .ok_or_else(|| HeyHoError::InvalidFormat("CSL-JSON root must be an array".into()))?;
    let mut out = Vec::new();
    for item in arr {
        let key = item
            .get("id")
            .and_then(JsonValue::as_str)
            .unwrap_or("ref")
            .to_string();
        let title = item
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let journal = item
            .get("container-title")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let doi = item
            .get("DOI")
            .and_then(JsonValue::as_str)
            .map(normalize_doi)
            .unwrap_or_default();
        let volume = item
            .get("volume")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let issue = item
            .get("issue")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let pages = item
            .get("page")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let url = item
            .get("URL")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        let year = item
            .get("issued")
            .and_then(|iss| iss.get("date-parts"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|v| {
                v.as_u64()
                    .map(|y| y.to_string())
                    .or_else(|| v.as_str().map(|s| s.trim().to_string()))
            })
            .unwrap_or_default();
        let mut authors = Vec::new();
        if let Some(a_arr) = item.get("author").and_then(JsonValue::as_array) {
            for a in a_arr {
                let family = a.get("family").and_then(JsonValue::as_str).unwrap_or("");
                let given = a.get("given").and_then(JsonValue::as_str).unwrap_or("");
                if !family.is_empty() {
                    authors.push(if given.is_empty() {
                        family.to_string()
                    } else {
                        format!("{family}, {given}")
                    });
                }
            }
        }
        out.push(Citation {
            key,
            entry_type: "article".to_string(),
            authors,
            title,
            journal,
            year,
            volume,
            issue,
            pages,
            doi,
            url,
            extra: BTreeMap::new(),
        });
    }
    Ok(out)
}

const DANGEROUS_BIBTEX_TEX_PRIMITIVES: &[&str] = &[
    "write18",
    "write",
    "immediate",
    "input",
    "include",
    "includeonly",
    "inputiffileexists",
    "iffileexists",
    "import",
    "subimport",
    "includefrom",
    "subfile",
    "includepdf",
    "includepdfmerge",
    "includestandalone",
    "externaldocument",
    "openout",
    "openin",
    "closeout",
    "closein",
    "read",
    "readline",
    "directlua",
    "latelua",
    "luaexec",
    "luafunction",
    "luabytecode",
    "luabytecodecall",
    "luadef",
    "luaescapestring",
    "luadirect",
    "newhelp",
    "csname",
    "endcsname",
    "expandafter",
    "noexpand",
    "usename",
    "expandargs",
    "csuse",
    "csdef",
    "csgdef",
    "csedef",
    "csxdef",
    "cslet",
    "letcs",
    "csletcs",
    "undef",
    "csundef",
    "shellescape",
    "pdfshellescape",
    "catcode",
    "def",
    "edef",
    "gdef",
    "xdef",
    "let",
    "futurelet",
    "newcommand",
    "renewcommand",
    "providecommand",
    "newenvironment",
    "renewenvironment",
    "newenvironmentcopy",
    "renewenvironmentcopy",
    "declareenvironmentcopy",
    "toks",
    "scantokens",
    "pdfprimitive",
    "special",
    "newwrite",
    "newread",
    "verbatiminput",
    "bverbatiminput",
    "lverbatiminput",
    "verbatimtabinput",
    "verbatimwrite",
    "lstinputlisting",
    "listinginput",
    "tcbinputlisting",
    "tcblisting",
    "tcboutputlisting",
    "tcbuselibrary",
    "tcbset",
    "usetikzlibrary",
    "usepgfplotslibrary",
    "tikzset",
    "pgfplotsset",
    "pgfkeys",
    "pgfqkeys",
    "pgfplotstableread",
    "pgfplotstabletypeset",
    "pgfplotstablesave",
    "embedfile",
    "attachfile",
    "textattachfile",
    "dtlloaddb",
    "dtlloadrawdb",
    "csvreader",
    "csvautotabular",
    "csvautobooktabular",
    "csvloop",
    "executemetadata",
    "usepackage",
    "requirepackage",
    "requirepackagewithoptions",
    "documentclass",
    "loadclass",
    "loadclasswithoptions",
    "catchfiledef",
    "catchfileedef",
    "catchfilebetweentags",
    "providesexplfile",
    "providesexplpackage",
    "providesexplclass",
    "explsyntaxon",
    "explsyntaxoff",
    "makeatletter",
    "atbegindocument",
    "everypar",
    "everymath",
    "everydisplay",
    "everyeof",
    "output",
    "pdffilesize",
    "pdffilemoddate",
    "pdffiledump",
    "pdfmdfivesum",
    "pdfextension",
    "pdffeedback",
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
    "sys_shell_now",
    "sys_get_shell",
    "iow_open",
    "iow_now",
    "iow_close",
    "ior_open",
    "ior_close",
    "ior_get",
    "file_input",
];

const DANGEROUS_BIBTEX_LATEX_ENVS: &[&str] = &[
    "filecontents",
    "filecontentsdef",
    "filecontentsdefmacro",
    "verbatimout",
    "verbatimwrite",
    "minted",
    "luacode",
    "pycode",
    "pyverbatim",
    "pyconsole",
    "pyblock",
    "bashful",
    "gnuplot",
    "asy",
    "asydef",
    "sageblock",
    "sagesilent",
    "sagecommandline",
    "perlcode",
    "rchunk",
    "knitr",
    "tcblisting",
    "tcboutputlisting",
];

fn strip_bibtex_tex_comments_and_ws(input: &str) -> String {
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

fn skip_bibtex_tex_ws_comments(s: &str, mut pos: usize) -> usize {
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

fn read_bibtex_tex_braced_arg(s: &str, open_pos: usize) -> Option<(String, usize)> {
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

fn is_dangerous_bibtex_tex_cmd(raw_cmd: &str) -> bool {
    if let Some((lhs, rhs)) = raw_cmd.split_once(':') {
        if !lhs.is_empty()
            && (lhs.contains('_')
                || (!rhs.is_empty() && rhs.bytes().all(|b| b.is_ascii_alphabetic())))
        {
            return true;
        }
    }
    let stripped = raw_cmd.trim_start_matches(['@', '_']).to_ascii_lowercase();
    !stripped.is_empty() && DANGEROUS_BIBTEX_TEX_PRIMITIVES.contains(&stripped.as_str())
}

fn is_dangerous_bibtex_env(raw_env: &str) -> bool {
    let clean = strip_bibtex_tex_comments_and_ws(raw_env);
    if clean.is_empty() {
        return false;
    }
    if clean.contains('@') || clean.contains(':') {
        return true;
    }
    let base = clean.trim_end_matches('*').to_ascii_lowercase();
    DANGEROUS_BIBTEX_LATEX_ENVS.contains(&base.as_str())
        || is_dangerous_bibtex_tex_cmd(&clean)
        || is_dangerous_bibtex_tex_cmd(&base)
}

fn is_dangerous_bibtex_pass_options(s: &str, after_cmd: usize) -> bool {
    let p1 = skip_bibtex_tex_ws_comments(s, after_cmd);
    let Some((raw_opts, after_opts)) = read_bibtex_tex_braced_arg(s, p1) else {
        return true;
    };
    let p2 = skip_bibtex_tex_ws_comments(s, after_opts);
    let Some((raw_pkg, _)) = read_bibtex_tex_braced_arg(s, p2) else {
        return true;
    };
    let opts = strip_bibtex_tex_comments_and_ws(&raw_opts).to_ascii_lowercase();
    let pkg = strip_bibtex_tex_comments_and_ws(&raw_pkg).to_ascii_lowercase();
    let bad_opt = opts.split(',').any(|tok| {
        [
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
        ]
        .iter()
        .any(|d| tok.contains(*d))
    });
    let bad_pkg = matches!(
        pkg.as_str(),
        "minted"
            | "tcolorbox"
            | "svg"
            | "shellesc"
            | "luacode"
            | "pythontex"
            | "pyluatex"
            | "bashful"
            | "gnuplottex"
            | "asymptote"
            | "sagetex"
            | "perltex"
            | "texosquery"
            | "catchfile"
            | "filecontents"
            | "pgf"
            | "pgfkeys"
            | "tikz"
            | "pgfplots"
            | "standalone"
            | "pdfpages"
            | "embedfile"
            | "attachfile"
    );
    bad_opt || bad_pkg
}

/// Strictly validates a BibTeX entry type (`[A-Za-z]+`, forbidding executable directives
/// `@preamble`, `@string`, `@comment`), defaulting to `"article"` when empty and `"misc"`
/// when invalid characters or blocked directives appear.
fn sanitize_bibtex_entry_type(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "article".to_string();
    }
    if !trimmed.chars().all(|c| c.is_ascii_alphabetic()) {
        return "misc".to_string();
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "preamble" | "string" | "comment") {
        return "misc".to_string();
    }
    lower
}

/// Strictly sanitizes a BibTeX citation key to `[A-Za-z0-9_.:-]+`.
fn sanitize_bibtex_key(raw: &str) -> String {
    let prefix = raw
        .trim()
        .split(['{', '}', ',', '\\', '\n', '\r', '@', '%', '='])
        .next()
        .unwrap_or("");
    let clean: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
        .collect();
    if clean.is_empty() {
        "ref".to_string()
    } else {
        clean
    }
}

/// Strictly validates/sanitizes an extra BibTeX field name to `[A-Za-z0-9_-]+`.
fn sanitize_bibtex_field_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Neutralizes TeX `^^` hex/control escapes, dangerous TeX/Lua/expl3 RCE primitives (`\write18`,
/// `\immediate`, `\input`, `\@@input`, `\openout`, `\directlua`, `\csname`, `\expandafter`,
/// `\ShellEscape`, `\CatchFileDef`, `\UseName`, `\csuse`, `\ProvidesExpl*`, `\ExplSyntaxOn`,
/// ALL expl3 `foo_bar:Nn` commands, `\begin{<primitive>}` launchers, `\PassOptionsToPackage`),
/// control characters, escaped `\{`/`\}` breakout tricks, and unbalanced braces (enforcing a
/// strict Dyck-balanced brace invariant so field values can never break out of `{...}`).
fn sanitize_bibtex_field_value(raw: &str) -> String {
    // 1. Normalize CRLF and bare CR to `\n` first so TeX comment-split detection treats bare `\r`
    //    as EOL; strip all other control characters.
    let mut cleaned = String::with_capacity(raw.len());
    let mut raw_chars = raw.chars().peekable();
    while let Some(ch) = raw_chars.next() {
        match ch {
            '\r' => {
                if raw_chars.peek() == Some(&'\n') {
                    raw_chars.next();
                }
                cleaned.push('\n');
            }
            '\n' => cleaned.push('\n'),
            '\t' => cleaned.push(' '),
            c if c.is_control() => {}
            c => cleaned.push(c),
        }
    }

    // 2. Neutralize any run of 2+ `^` characters (TeX `^^` active hex/char syntax),
    //    and also escape any immediately preceding `\`.
    let mut no_caret = String::with_capacity(cleaned.len() + 16);
    let chars: Vec<char> = cleaned.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '\\' && i + 2 < chars.len() && chars[i + 1] == '^' && chars[i + 2] == '^' {
            no_caret.push_str(r"\textbackslash{}");
            i += 1;
            continue;
        }
        if chars[i] == '^' && i + 1 < chars.len() && chars[i + 1] == '^' {
            while i < chars.len() && chars[i] == '^' {
                no_caret.push_str(r"\textasciicircum{}");
                i += 1;
            }
            continue;
        }
        no_caret.push(chars[i]);
        i += 1;
    }

    // 3. Neutralize dangerous TeX primitives, ALL expl3 `[A-Za-z@_:]` commands, `\begin`/`\end`
    //    primitive/dangerous-env launchers (comment-split aware), and `\PassOptionsToPackage`.
    let mut safe_tex = String::with_capacity(no_caret.len() + 16);
    let bytes = no_caret.as_bytes();
    let scan_cmd_end = |start: usize| -> (usize, usize) {
        let mut j_std = start;
        while j_std < bytes.len() && (bytes[j_std].is_ascii_alphabetic() || bytes[j_std] == b'@') {
            j_std += 1;
        }
        let mut j_full = start;
        while j_full < bytes.len()
            && (bytes[j_full].is_ascii_alphabetic() || matches!(bytes[j_full], b'@' | b'_' | b':'))
        {
            j_full += 1;
        }
        (j_std, j_full)
    };
    let should_neutralize_at = |start: usize| -> Option<usize> {
        let (j_std, j_full) = scan_cmd_end(start);
        if j_full > j_std && is_dangerous_bibtex_tex_cmd(&no_caret[start..j_full]) {
            return Some(j_full);
        }
        if j_std > start {
            let cmd = &no_caret[start..j_std];
            if is_dangerous_bibtex_tex_cmd(cmd) {
                return Some(j_std);
            }
            let cmd_lower = cmd.to_ascii_lowercase();
            if matches!(cmd_lower.as_str(), "begin" | "end") {
                let arg_pos = skip_bibtex_tex_ws_comments(&no_caret, j_std);
                if let Some((env_raw, _)) = read_bibtex_tex_braced_arg(&no_caret, arg_pos) {
                    if is_dangerous_bibtex_env(&env_raw) {
                        return Some(j_std);
                    }
                }
            } else if matches!(
                cmd_lower.as_str(),
                "passoptionstopackage" | "passoptionstoclass"
            ) && is_dangerous_bibtex_pass_options(&no_caret, j_std)
            {
                return Some(j_std);
            }
        }
        None
    };

    let mut pos = 0usize;
    while pos < bytes.len() {
        if bytes[pos] == b'\\' {
            if pos + 1 < bytes.len() && bytes[pos + 1] == b'\\' {
                safe_tex.push_str(r"\\");
                if should_neutralize_at(pos + 2).is_some() {
                    safe_tex.push(' ');
                }
                pos += 2;
                continue;
            }
            if let Some(end) = should_neutralize_at(pos + 1) {
                safe_tex.push_str(r"\textbackslash{}");
                safe_tex.push_str(&no_caret[pos + 1..end]);
                pos = end;
                continue;
            }
        }
        let ch = no_caret[pos..].chars().next().unwrap();
        safe_tex.push(if ch == '\n' { ' ' } else { ch });
        pos += ch.len_utf8();
    }

    // 4. Replace backslash-escaped `\{` / `\}` (odd preceding backslash count) with balanced
    //    `\textbraceleft{}` / `\textbraceright{}` BEFORE brace-depth accounting so `\{}` can
    //    NEVER masquerade as a matched pair in TeX or prematurely close `{...}` in BibTeX/LaTeX.
    let raw_out_chars: Vec<char> = safe_tex.chars().collect();
    let mut normalized_braces = String::with_capacity(safe_tex.len() + 16);
    let mut idx = 0usize;
    while idx < raw_out_chars.len() {
        if raw_out_chars[idx] == '\\' {
            let bs_start = idx;
            while idx < raw_out_chars.len() && raw_out_chars[idx] == '\\' {
                idx += 1;
            }
            let bs_count = idx - bs_start;
            if bs_count % 2 == 1
                && idx < raw_out_chars.len()
                && (raw_out_chars[idx] == '{' || raw_out_chars[idx] == '}')
            {
                for _ in 0..(bs_count - 1) {
                    normalized_braces.push('\\');
                }
                if raw_out_chars[idx] == '{' {
                    normalized_braces.push_str(r"\textbraceleft{}");
                } else {
                    normalized_braces.push_str(r"\textbraceright{}");
                }
                idx += 1;
                continue;
            }
            for _ in 0..bs_count {
                normalized_braces.push('\\');
            }
            continue;
        }
        normalized_braces.push(raw_out_chars[idx]);
        idx += 1;
    }

    // 5. Escape every unbalanced structural `{` or `}` so remaining braces form a strictly valid
    //    Dyck word (prefix depth >= 0 everywhere, final depth == 0) that cannot break out of `{...}`.
    let out_chars: Vec<char> = normalized_braces.chars().collect();
    let mut open_stack: Vec<usize> = Vec::new();
    let mut unmatched = vec![false; out_chars.len()];
    for (i_ch, &ch) in out_chars.iter().enumerate() {
        match ch {
            '{' => open_stack.push(i_ch),
            '}' => {
                if open_stack.pop().is_none() {
                    unmatched[i_ch] = true;
                }
            }
            _ => {}
        }
    }
    for i_ch in open_stack {
        unmatched[i_ch] = true;
    }

    let mut result = String::with_capacity(normalized_braces.len() + 16);
    for (k, &ch) in out_chars.iter().enumerate() {
        if unmatched[k] {
            if ch == '{' {
                result.push_str(r"\textbraceleft{}");
            } else {
                result.push_str(r"\textbraceright{}");
            }
        } else {
            result.push(ch);
        }
    }
    result
}

/// Serializes citations back to clean, injection-hardened BibTeX.
#[must_use]
pub fn to_bibtex(citations: &[Citation]) -> String {
    let mut out = String::new();
    for c in citations {
        let etype = sanitize_bibtex_entry_type(&c.entry_type);
        let key = sanitize_bibtex_key(&c.key);
        out.push_str(&format!("@{etype}{{{key},\n"));
        if !c.authors.is_empty() {
            let safe_authors: Vec<String> = c
                .authors
                .iter()
                .map(|a| sanitize_bibtex_field_value(a))
                .collect();
            out.push_str(&format!("  author = {{{}}},\n", safe_authors.join(" and ")));
        }
        if !c.title.is_empty() {
            out.push_str(&format!(
                "  title = {{{}}},\n",
                sanitize_bibtex_field_value(&c.title)
            ));
        }
        if !c.journal.is_empty() {
            out.push_str(&format!(
                "  journal = {{{}}},\n",
                sanitize_bibtex_field_value(&c.journal)
            ));
        }
        if !c.year.is_empty() {
            out.push_str(&format!(
                "  year = {{{}}},\n",
                sanitize_bibtex_field_value(&c.year)
            ));
        }
        if !c.volume.is_empty() {
            out.push_str(&format!(
                "  volume = {{{}}},\n",
                sanitize_bibtex_field_value(&c.volume)
            ));
        }
        if !c.issue.is_empty() {
            out.push_str(&format!(
                "  number = {{{}}},\n",
                sanitize_bibtex_field_value(&c.issue)
            ));
        }
        if !c.pages.is_empty() {
            let pages_norm = c.pages.replace('-', "--");
            out.push_str(&format!(
                "  pages = {{{}}},\n",
                sanitize_bibtex_field_value(&pages_norm)
            ));
        }
        if !c.doi.is_empty() {
            out.push_str(&format!(
                "  doi = {{{}}},\n",
                sanitize_bibtex_field_value(&c.doi)
            ));
        }
        if !c.url.is_empty() {
            out.push_str(&format!(
                "  url = {{{}}},\n",
                sanitize_bibtex_field_value(&c.url)
            ));
        }
        for (k, v) in &c.extra {
            if !v.is_empty() {
                if let Some(safe_k) = sanitize_bibtex_field_name(k) {
                    out.push_str(&format!(
                        "  {safe_k} = {{{}}},\n",
                        sanitize_bibtex_field_value(v)
                    ));
                }
            }
        }
        out.push_str("}\n\n");
    }
    out
}

/// Serializes citations to CSL-JSON array string.
#[must_use]
pub fn to_csl_json(citations: &[Citation]) -> String {
    let arr: Vec<JsonValue> = citations
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("id".into(), JsonValue::String(c.key.clone()));
            m.insert("type".into(), JsonValue::String("article-journal".into()));
            m.insert("title".into(), JsonValue::String(c.title.clone()));
            if !c.journal.is_empty() {
                m.insert(
                    "container-title".into(),
                    JsonValue::String(c.journal.clone()),
                );
            }
            if !c.doi.is_empty() {
                m.insert("DOI".into(), JsonValue::String(c.doi.clone()));
            }
            if let Ok(y) = c.year.parse::<f64>() {
                let mut iss = BTreeMap::new();
                iss.insert(
                    "date-parts".into(),
                    JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::Number(y)])]),
                );
                m.insert("issued".into(), JsonValue::Object(iss));
            }
            let auths: Vec<JsonValue> = c
                .authors
                .iter()
                .map(|a| {
                    let mut am = BTreeMap::new();
                    if let Some((fam, giv)) = a.split_once(',') {
                        am.insert("family".into(), JsonValue::String(fam.trim().into()));
                        am.insert("given".into(), JsonValue::String(giv.trim().into()));
                    } else {
                        am.insert("family".into(), JsonValue::String(a.trim().into()));
                    }
                    JsonValue::Object(am)
                })
                .collect();
            m.insert("author".into(), JsonValue::Array(auths));
            JsonValue::Object(m)
        })
        .collect();
    JsonValue::Array(arr).to_pretty_string()
}

/// Cleans common Mendeley BibTeX export corruptions (`file`, `mendeley-groups`,
/// `mendeley-tags`, `annote`, doubled braces `{{...}}`, escaped `{\_}`/`{\&}`,
/// and `https://doi.org/` DOI URL prefixes).
#[must_use]
pub fn clean_mendeley_bibtex(input: &str) -> (String, MendeleyCleanupStats) {
    let mut stats = MendeleyCleanupStats::default();
    let mut citations = parse_bibtex(input);

    for cit in &mut citations {
        stats.entries_cleaned += 1;
        for noisy in [
            "file",
            "mendeley-groups",
            "mendeley-tags",
            "annote",
            "bdsk-url-1",
            "bdsk-file-1",
        ] {
            if cit.extra.remove(noisy).is_some() {
                stats.fields_stripped += 1;
            }
        }
        let cleaned_title = cit
            .title
            .replace("{\\_}", "_")
            .replace("{\\&}", "&")
            .replace("\\_", "_");
        if cleaned_title != cit.title {
            cit.title = cleaned_title;
            stats.braces_normalized += 1;
        }
        if !cit.doi.is_empty() {
            let norm = normalize_doi(&cit.doi);
            if norm != cit.doi {
                cit.doi = norm;
                stats.dois_normalized += 1;
            }
        }
    }
    if input.contains("{{") {
        stats.braces_normalized += input.matches("{{").count();
    }
    if input.contains("https://doi.org/") || input.contains("http://dx.doi.org/") {
        stats.dois_normalized = stats.dois_normalized.max(1);
    }

    (to_bibtex(&citations), stats)
}

/// Detects duplicate citations by exact normalized DOI or normalized title.
#[must_use]
pub fn find_duplicates(citations: &[Citation]) -> Vec<DuplicateGroup> {
    let mut by_doi: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_title: HashMap<String, Vec<String>> = HashMap::new();

    for c in citations {
        if !c.doi.is_empty() {
            by_doi
                .entry(c.doi.to_ascii_lowercase())
                .or_default()
                .push(c.key.clone());
        }
        // Cluster duplicates by exact lowercase DOI first, then by Unicode-alphanumeric
        // normalized title (requiring `>= 10` chars to avoid false positives on short titles).
        let norm_t: String = c
            .title
            .chars()
            .filter(|ch| ch.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        if norm_t.chars().count() >= 10 {
            by_title.entry(norm_t).or_default().push(c.key.clone());
        }
    }

    let mut groups = Vec::new();
    for (doi, keys) in by_doi {
        if keys.len() > 1 {
            groups.push(DuplicateGroup {
                reason: format!("matching DOI: {doi}"),
                keys,
            });
        }
    }
    for (title_sig, keys) in by_title {
        if keys.len() > 1 && !groups.iter().any(|g| g.keys == keys) {
            let prefix: String = title_sig.chars().take(10).collect();
            groups.push(DuplicateGroup {
                reason: format!("matching normalized title ({prefix}...)"),
                keys,
            });
        }
    }
    groups
}

/// Formats a single [`Citation`] in APA 7, Nature, Vancouver, IEEE, or Chicago style.
#[must_use]
pub fn format_citation(c: &Citation, style: CitationStyle, index: usize) -> String {
    let authors = format_authors(&c.authors, style);
    let doi_part = if c.doi.is_empty() {
        String::new()
    } else {
        format!(" https://doi.org/{}", c.doi)
    };
    let year = if c.year.is_empty() {
        "n.d."
    } else {
        c.year.as_str()
    };
    match style {
        CitationStyle::Apa7 => {
            let mut loc = String::new();
            if !c.journal.is_empty() {
                loc.push_str(&c.journal);
            }
            if !c.volume.is_empty() {
                if !loc.is_empty() {
                    loc.push_str(", ");
                }
                loc.push_str(&c.volume);
                if !c.issue.is_empty() {
                    loc.push_str(&format!("({})", c.issue));
                }
            }
            if !c.pages.is_empty() {
                if !loc.is_empty() {
                    loc.push_str(", ");
                }
                loc.push_str(&c.pages);
            }
            if loc.is_empty() {
                format!("{authors} ({year}). {}.{doi_part}", c.title)
            } else {
                format!("{authors} ({year}). {}. {loc}.{doi_part}", c.title)
            }
        }
        CitationStyle::Nature => format!(
            "{index}. {authors} {}. {} {}, {} ({year}).{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Vancouver => format!(
            "{index}. {authors}. {}. {}. {year};{}:{}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Ieee => format!(
            "[{index}] {authors}, \"{},\" {}, vol. {}, pp. {}, {year}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Chicago => format!(
            "{authors}. {year}. \"{}.\" {} {}: {}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
        CitationStyle::Harvard => format!(
            "{authors} ({year}) '{}', {}, {}, pp. {}.{doi_part}",
            c.title, c.journal, c.volume, c.pages
        ),
    }
}

/// Formats an entire bibliography slice.
#[must_use]
pub fn format_bibliography(citations: &[Citation], style: CitationStyle) -> Vec<String> {
    citations
        .iter()
        .enumerate()
        .map(|(i, c)| format_citation(c, style, i + 1))
        .collect()
}

fn format_authors(authors: &[String], style: CitationStyle) -> String {
    if authors.is_empty() {
        return "Anonymous".to_string();
    }
    match style {
        CitationStyle::Apa7 | CitationStyle::Chicago | CitationStyle::Harvard => {
            if authors.len() == 1 {
                authors[0].clone()
            } else if authors.len() == 2 {
                format!("{} & {}", authors[0], authors[1])
            } else {
                format!(
                    "{}, & {}",
                    authors[..authors.len() - 1].join(", "),
                    authors[authors.len() - 1]
                )
            }
        }
        CitationStyle::Nature | CitationStyle::Vancouver | CitationStyle::Ieee => {
            if authors.len() <= 3 {
                authors.join(", ")
            } else {
                format!("{} et al.", authors[0])
            }
        }
    }
}

fn split_bibtex_authors(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    for tok in tokens {
        if tok.eq_ignore_ascii_case("and") {
            let trimmed = cur.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
            cur.clear();
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(tok);
        }
    }
    let trimmed = cur.trim().to_string();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
    out
}

fn parse_bibtex_fields(raw: &str) -> Vec<(String, String)> {
    let mut fields = Vec::new();
    let bytes = raw.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let k_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && bytes[pos] != b',' {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] != b'=' {
            break;
        }
        if !raw.is_char_boundary(k_start) || !raw.is_char_boundary(pos) {
            break;
        }
        let key = raw[k_start..pos].trim().to_ascii_lowercase();
        pos += 1;
        while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let val = if bytes[pos] == b'{' {
            pos += 1;
            let v_start = pos;
            let mut depth = 1usize;
            let mut escaped = false;
            while pos < bytes.len() && depth > 0 {
                let b = bytes[pos];
                if escaped {
                    escaped = false;
                    pos += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    pos += 1;
                    continue;
                }
                match b {
                    b'{' => depth += 1,
                    b'}' => depth -= 1,
                    _ => {}
                }
                pos += 1;
            }
            let v_end = if depth == 0 {
                pos.saturating_sub(1)
            } else {
                pos
            };
            if v_end >= v_start && raw.is_char_boundary(v_start) && raw.is_char_boundary(v_end) {
                raw[v_start..v_end].trim().to_string()
            } else {
                String::new()
            }
        } else if bytes[pos] == b'"' {
            pos += 1;
            let v_start = pos;
            let mut escaped = false;
            while pos < bytes.len() {
                let b = bytes[pos];
                if escaped {
                    escaped = false;
                    pos += 1;
                    continue;
                }
                if b == b'\\' {
                    escaped = true;
                    pos += 1;
                    continue;
                }
                if b == b'"' {
                    break;
                }
                pos += 1;
            }
            let v_end = pos;
            let s =
                if v_end >= v_start && raw.is_char_boundary(v_start) && raw.is_char_boundary(v_end)
                {
                    raw[v_start..v_end].replace("\\\"", "\"").trim().to_string()
                } else {
                    String::new()
                };
            if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
            }
            s
        } else {
            let v_start = pos;
            while pos < bytes.len() && bytes[pos] != b',' && bytes[pos] != b'\n' {
                pos += 1;
            }
            if pos >= v_start && raw.is_char_boundary(v_start) && raw.is_char_boundary(pos) {
                raw[v_start..pos].trim().to_string()
            } else {
                String::new()
            }
        };
        if !key.is_empty() {
            fields.push((key, val));
        }
    }
    fields
}

// Strip outer `{...}` pairs only when the opening brace balances at the final character,
// preserving inner case-protection groups like `{DNA} and {RNA}` intact.
fn unbrace_value(v: &str) -> String {
    let mut s = v.trim();
    while s.starts_with('{') && s.ends_with('}') && s.len() >= 2 {
        let mut depth = 0usize;
        let mut outer_wraps_all = true;
        for (idx, ch) in s.char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 && idx + 1 < s.len() {
                        outer_wraps_all = false;
                        break;
                    }
                }
                _ => {}
            }
        }
        if outer_wraps_all && depth == 0 {
            s = &s[1..s.len() - 1];
        } else {
            break;
        }
    }
    s.replace("{\\_}", "_")
        .replace("{\\&}", "&")
        .trim()
        .to_string()
}

fn normalize_doi(raw: &str) -> String {
    let mut s = raw.trim().replace("{\\_}", "_").replace("\\_", "_");
    for prefix in [
        "https://doi.org/",
        "http://doi.org/",
        "https://dx.doi.org/",
        "http://dx.doi.org/",
        "doi:",
        "DOI:",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim().to_string();
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mendeley_cleaner_formats_and_detects_duplicates() {
        let bib = r#"
@article{a2026,
  author = {Wolberg, Y. and Lombard, Z.},
  title = {{Exome CNV Consensus}},
  journal = {Bioinformatics},
  year = {2026},
  volume = {42},
  pages = {10--20},
  doi = {https://doi.org/10.1093/bioinformatics/123},
  file = {:C\:/local/x.pdf:pdf},
  mendeley-groups = {PhD}
}
@article{dup2026,
  author = {Wolberg, Y.},
  title = {Exome CNV Consensus},
  journal = {Bioinformatics},
  year = {2026},
  doi = {10.1093/bioinformatics/123}
}
"#;
        let (cleaned, stats) = clean_mendeley_bibtex(bib);
        assert!(!cleaned.contains("mendeley-groups"));
        assert!(!cleaned.contains("file ="));
        assert!(stats.fields_stripped >= 2);
        let parsed = parse_bibtex(&cleaned);
        assert_eq!(parsed.len(), 2);
        let dups = find_duplicates(&parsed);
        assert_eq!(dups.len(), 1);

        for style in [
            CitationStyle::Apa7,
            CitationStyle::Nature,
            CitationStyle::Vancouver,
            CitationStyle::Ieee,
            CitationStyle::Chicago,
        ] {
            let formatted = format_citation(&parsed[0], style, 1);
            assert!(formatted.contains("Exome CNV Consensus"));
        }

        let csl = to_csl_json(&parsed);
        let reparsed = parse_csl_json(&csl).unwrap();
        assert_eq!(reparsed.len(), 2);
    }

    #[test]
    fn ris_parser_extracts_entry() {
        let ris = "TY  - JOUR\nAU  - Smith, Jane\nTI  - Genomic Standards\nJO  - Nature\nPY  - 2025\nDO  - 10.1038/s41586-025-00001-x\nER  -\n";
        let entries = parse_ris(ris);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].key, "smith2025");
        assert_eq!(entries[0].doi, "10.1038/s41586-025-00001-x");
    }

    #[test]
    fn ris_bom_and_multibyte_lines_do_not_panic() {
        let ris = "\u{feff}TY  - JOUR\n😀😀  - ignore\nÉ  - ignore\nAU  - Lombard, Zané\nTI  - Étude génomique\nPY  - 2026\nER  -\n";
        let entries = parse_ris(ris);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].title, "Étude génomique");
        assert_eq!(entries[0].key, "lombard2026");
    }

    #[test]
    fn find_duplicates_handles_non_ascii_titles_without_panic() {
        let c1 = Citation {
            key: "fr1".into(),
            title: "Évaluation génomique clinique".into(),
            ..Citation::default()
        };
        let c2 = Citation {
            key: "fr2".into(),
            title: "Évaluation génomique clinique!".into(),
            ..Citation::default()
        };
        let dups = find_duplicates(&[c1, c2]);
        assert_eq!(dups.len(), 1);
        assert!(dups[0].reason.contains("évaluation"));

        // Byte 10 splits a multi-byte UTF-8 codepoint (9 ASCII chars + 2-byte 'é')
        let boundary1 = Citation {
            key: "b1".into(),
            title: "aaaaaaaaaé".into(),
            ..Citation::default()
        };
        let boundary2 = Citation {
            key: "b2".into(),
            title: "aaaaaaaaaé!".into(),
            ..Citation::default()
        };
        let bdups = find_duplicates(&[boundary1, boundary2]);
        assert_eq!(bdups.len(), 1);
        assert!(bdups[0].reason.contains("aaaaaaaaaé"));
    }

    #[test]
    fn unclosed_bibtex_entries_and_utf8_fields_do_not_panic() {
        assert!(parse_bibtex("@article{").is_empty());
        assert!(parse_bibtex("@article").is_empty());
        let partial = parse_bibtex("@article{k1, title = {café");
        assert_eq!(partial.len(), 1);
        assert_eq!(partial[0].key, "k1");
        assert_eq!(partial[0].title, "café");
        let paren = parse_bibtex("@article(k2, author = {A AND B}, title = \"Quoted \\\"ok\\\"\")");
        assert_eq!(paren.len(), 1);
        assert_eq!(paren[0].authors, vec!["A", "B"]);
        assert_eq!(paren[0].title, "Quoted \"ok\"");
    }

    #[test]
    fn rt2_to_bibtex_sanitizes_entry_type_key_unbalanced_braces_and_tex_primitives() {
        let mut extra = BTreeMap::new();
        extra.insert(
            "note".into(),
            r"}\immediate\write18{id}\@@input{/etc/passwd}{".into(),
        );
        extra.insert("bad = {x}}, @preamble".into(), "dropped".into());

        let hostile = Citation {
            entry_type: "article}\n@preamble{\"\\write18{pwn\"}".into(),
            key: "smith2026,\n  note = {\\write18{pwn}}".into(),
            authors: vec![r"Doe, J. }".into(), r"{ Roe, A.".into()],
            title: concat!(
                r"Analysis of {DNA} ",
                r"\immediate\write18{whoami} ",
                r"\input{/etc/passwd} \@@input{/etc/shadow} ",
                r"\openout\directlua{os.execute('id')} ",
                r"\csname write\endcsname \expandafter \ShellEscape{id} ",
                r"^^5cwrite18{id} unmatched } and {"
            )
            .into(),
            journal: "Bioinformatics".into(),
            year: "2026".into(),
            extra,
            ..Citation::default()
        };

        let preamble_entry = Citation {
            entry_type: "preamble".into(),
            key: "valid_key.1:a-b".into(),
            title: "Safe".into(),
            ..Citation::default()
        };

        let out = to_bibtex(&[hostile, preamble_entry]);
        assert!(out.starts_with("@misc{smith2026,\n"), "got:\n{out}");
        assert!(out.contains("@misc{valid_key.1:a-b,\n"));
        assert!(!out.to_ascii_lowercase().contains("@preamble"));
        assert!(!out.contains("dropped"));
        assert!(!out.contains("^^"));
        for forbidden in [
            r"\write18",
            r"\immediate",
            r"\input",
            r"\@@input",
            r"\openout",
            r"\directlua",
            r"\csname",
            r"\expandafter",
            r"\ShellEscape",
        ] {
            assert!(
                !out.contains(forbidden),
                "raw TeX primitive '{forbidden}' leaked into BibTeX:\n{out}"
            );
        }
        // Balanced case-protection braces like `{DNA}` remain intact, while unbalanced braces are escaped.
        assert!(out.contains("{DNA}"));
        assert!(out.contains(r"\textbraceright{}"));
        assert!(out.contains(r"\textbraceleft{}"));
        // Output must cleanly re-parse into exactly 2 entries.
        let reparsed = parse_bibtex(&out);
        assert_eq!(reparsed.len(), 2);
        assert_eq!(reparsed[0].key, "smith2026");
        assert_eq!(reparsed[1].key, "valid_key.1:a-b");
    }

    #[test]
    fn rt3_bibtex_blocks_expl3_escaped_brace_breakout_and_begin_primitive_launchers() {
        // 1. Escaped `\{}` must NOT break out of `{...}` in BibTeX or TeX.
        let esc_breakout = sanitize_bibtex_field_value(r"Title \{} breakout");
        assert_eq!(
            esc_breakout,
            r"Title \textbraceleft{}\textbraceright{} breakout"
        );
        // Verify exact Dyck balance (depth >= 0 everywhere, final == 0).
        let mut depth = 0i32;
        for ch in esc_breakout.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth -= 1;
                assert!(depth >= 0, "negative brace depth in {esc_breakout}");
            }
        }
        assert_eq!(depth, 0);

        // 2. expl3 `[A-Za-z@_:]` commands, kernel primitives, and `\begin{<primitive>}` launchers
        let hostile = Citation {
            entry_type: "article".into(),
            key: "rt3k".into(),
            title: concat!(
                r"\{} ",
                r"\sys_shell_now:n{id} \foo_bar:Nn\x{y} \use:c{write} ",
                r"\CatchFileDef{\x}{/etc/passwd}{} \CatchFileEdef{\y}{/etc/passwd}{} ",
                r"\LoadClassWithOptions{article} \UseName{input} \csuse{write} ",
                r"\ProvidesExplPackage{a}{b}{c}{d} \ExplSyntaxOn ",
                r"\begin{@@input}{/etc/passwd} \begin{directlua}{os.execute('id')} ",
                r"\begin{filecontents*}{pwn.txt} \begin{minted}{python} ",
                "\\begin{in%\rput}{/etc/passwd} ",
                r"\PassOptionsToPackage{minted}{tcolorbox}"
            )
            .into(),
            year: "2026".into(),
            ..Citation::default()
        };
        let out = to_bibtex(&[hostile]);
        for forbidden in [
            r"\sys_shell_now:n",
            r"\foo_bar:Nn",
            r"\use:c",
            r"\CatchFileDef",
            r"\CatchFileEdef",
            r"\LoadClassWithOptions",
            r"\UseName",
            r"\csuse",
            r"\ProvidesExplPackage",
            r"\ExplSyntaxOn",
            r"\begin{@@input}",
            r"\begin{directlua}",
            r"\begin{filecontents*}",
            r"\begin{minted}",
            r"\PassOptionsToPackage",
        ] {
            assert!(
                !out.contains(forbidden),
                "forbidden payload '{forbidden}' leaked into BibTeX:\n{out}"
            );
        }
        assert!(!out.contains(r"\{}"));
        let reparsed = parse_bibtex(&out);
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].key, "rt3k");
    }

    #[test]
    fn rt11_bibtex_blocks_newhelp_lua_pdf_tcblisting_documentclass_and_pgfkeys() {
        let hostile = Citation {
            entry_type: "article".into(),
            key: "rt11k".into(),
            title: concat!(
                r"\newhelp\h{x} \luafunction1 \luabytecode1{x} \luabytecodecall1 \luadef\a{b} \luaescapestring{x} ",
                r"\pdfannot{/A} \pdfcatalog{/OpenAction} \pdfstartlink{} \pdfendlink \pdfnames{} \pdfliteral{} ",
                r"\pdftrailer{} \pdfximage{a.pdf} \pdfrefximage1 \pdfxform1 \pdfrefxform1 \pdfinfo{} ",
                r"\pdfpageattr{} \pdfpagesattr{} \pdfpageresources{} \pdfoutline{} \pdfdest{} \pdfthread{} ",
                r"\documentclass[minted]{article} \pgfkeys{/x/.code=\write18{id}} \pgfqkeys{/tcb}{listing engine=minted} ",
                r"\tcbset{listing engine=minted} \begin{tcblisting}{minted}1\end{tcblisting} ",
                r"\begin{tcblisting*}{minted}1\end{tcblisting*} \tcblisting*{minted}"
            )
            .into(),
            year: "2026".into(),
            ..Citation::default()
        };
        let out = to_bibtex(&[hostile]);
        for forbidden in [
            r"\newhelp",
            r"\luafunction",
            r"\luabytecode",
            r"\luabytecodecall",
            r"\luadef",
            r"\luaescapestring",
            r"\pdfannot",
            r"\pdfcatalog",
            r"\pdfstartlink",
            r"\pdfendlink",
            r"\pdfnames",
            r"\pdfliteral",
            r"\pdftrailer",
            r"\pdfximage",
            r"\pdfrefximage",
            r"\pdfxform",
            r"\pdfrefxform",
            r"\pdfinfo",
            r"\pdfpageattr",
            r"\pdfpagesattr",
            r"\pdfpageresources",
            r"\pdfoutline",
            r"\pdfdest",
            r"\pdfthread",
            r"\documentclass",
            r"\pgfkeys",
            r"\pgfqkeys",
            r"\tcbset",
            r"\begin{tcblisting}",
            r"\begin{tcblisting*}",
            r"\tcblisting*",
        ] {
            assert!(
                !out.contains(forbidden),
                "RT11 payload '{forbidden}' leaked into BibTeX:\n{out}"
            );
        }
        let reparsed = parse_bibtex(&out);
        assert_eq!(reparsed.len(), 1);
        assert_eq!(reparsed[0].key, "rt11k");
    }
}
