//! **FormCast** — 50 built-in commercially-safe templates across 6 categories and context-aware batch Mail Merge engine.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; bounded `{{#if}}` recursion (`MAX_IF_NESTING = 32`); context-aware HTML/XML/LaTeX/Markdown substitution escaping; sanitized batch filename stems blocking path traversal; zero private cohort identifiers
//! - **Key Public APIs:** `TemplateCategory`, `DocumentTemplate`, `list_templates`, `get_template`, `list_templates_by_category`, `templates_catalog_json`, `MailMergeFormat`, `MailMergeEscapeContext`, `MailMergeDataFormat`, `MailMergeOptions`, `MailMergeRecordOutput`, `MailMergeReport`, `escape_merge_value`, `parse_merge_records`, `render_merge_template`, `run_mail_merge`
//!
//! Provides 50 templates spanning Academic & Thesis (18), Fiction & Narrative (9), Business & Finance (10), Career & Personal (5), Technical & Software (4), and Publishing (4), plus RFC 4180 CSV/TSV and JSON batch Mail Merge to `.md`, `.html`, `.tex`, `.xml`, and `.docx`.

use crate::docx::{export_docx_bytes, DocxOptions};
use crate::html::markdown_to_html;
use crate::latex::{latex_escape, markdown_to_latex};
use crate::markdown::parse_markdown;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::xml::xml_escape;
use std::collections::{BTreeMap, BTreeSet};

const MAX_IF_NESTING: usize = 32;

/// Six commercial-grade template categories provided by `FormCast`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TemplateCategory {
    AcademicAndThesis,
    FictionAndNarrative,
    BusinessAndFinance,
    CareerAndPersonal,
    TechnicalAndSoftware,
    Publishing,
}

impl TemplateCategory {
    /// Human-readable category label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AcademicAndThesis => "Academic & Thesis",
            Self::FictionAndNarrative => "Fiction & Narrative",
            Self::BusinessAndFinance => "Business & Finance",
            Self::CareerAndPersonal => "Career & Personal",
            Self::TechnicalAndSoftware => "Technical & Software",
            Self::Publishing => "Publishing",
        }
    }

    /// All six categories in canonical presentation order.
    #[must_use]
    pub const fn all() -> [Self; 6] {
        [
            Self::AcademicAndThesis,
            Self::FictionAndNarrative,
            Self::BusinessAndFinance,
            Self::CareerAndPersonal,
            Self::TechnicalAndSoftware,
            Self::Publishing,
        ]
    }
}

/// Built-in commercially-safe document template descriptor (`FormCast`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocumentTemplate {
    pub id: &'static str,
    pub name: &'static str,
    pub category: TemplateCategory,
    pub description: &'static str,
    pub format: &'static str,
    pub fields: &'static [&'static str],
    pub content: &'static str,
}

impl DocumentTemplate {
    /// Serializes template metadata (excluding full body when `include_content` is false) to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self, include_content: bool) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("FormCast".into()));
        m.insert("id".into(), JsonValue::String(self.id.into()));
        m.insert("name".into(), JsonValue::String(self.name.into()));
        m.insert(
            "category".into(),
            JsonValue::String(self.category.label().into()),
        );
        m.insert(
            "description".into(),
            JsonValue::String(self.description.into()),
        );
        m.insert("format".into(), JsonValue::String(self.format.into()));
        m.insert(
            "fields".into(),
            JsonValue::Array(
                self.fields
                    .iter()
                    .map(|f| JsonValue::String((*f).to_string()))
                    .collect(),
            ),
        );
        if include_content {
            m.insert("content".into(), JsonValue::String(self.content.into()));
        }
        JsonValue::Object(m)
    }
}

/// Returns all 50 built-in commercially-safe `FormCast` templates across 6 categories.
#[must_use]
pub fn list_templates() -> &'static [DocumentTemplate] {
    &BUILTIN_TEMPLATES
}

/// Looks up a built-in template by its canonical slug `id` (case-insensitive, with `-`/`_` fallback).
#[must_use]
pub fn get_template(id: &str) -> Option<&'static DocumentTemplate> {
    let needle = id.trim();
    if let Some(exact) = BUILTIN_TEMPLATES
        .iter()
        .find(|t| t.id.eq_ignore_ascii_case(needle))
    {
        return Some(exact);
    }
    let normalized = needle.to_ascii_lowercase().replace('-', "_");
    BUILTIN_TEMPLATES
        .iter()
        .find(|t| t.id.to_ascii_lowercase().replace('-', "_") == normalized)
}

/// Filters built-in templates by [`TemplateCategory`].
#[must_use]
pub fn list_templates_by_category(category: TemplateCategory) -> Vec<&'static DocumentTemplate> {
    BUILTIN_TEMPLATES
        .iter()
        .filter(|t| t.category == category)
        .collect()
}

/// Returns a JSON catalog summary of all 50 templates grouped by category.
#[must_use]
pub fn templates_catalog_json() -> JsonValue {
    let mut m = BTreeMap::new();
    m.insert("module".into(), JsonValue::String("FormCast".into()));
    m.insert(
        "total_templates".into(),
        JsonValue::Number(BUILTIN_TEMPLATES.len() as f64),
    );
    m.insert(
        "templates".into(),
        JsonValue::Array(BUILTIN_TEMPLATES.iter().map(|t| t.to_json(false)).collect()),
    );
    JsonValue::Object(m)
}

// ============================================================================
// FormCast — Context-Aware Mail Merge Engine
// ============================================================================

/// Target output format for [`run_mail_merge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailMergeFormat {
    Markdown,
    Html,
    Latex,
    Xml,
    Docx,
}

/// Escaping context used during template variable substitution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailMergeEscapeContext {
    Markdown,
    Html,
    Latex,
    Xml,
}

/// Input tabular/structured data format for [`run_mail_merge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailMergeDataFormat {
    Auto,
    Csv,
    Tsv,
    Json,
}

/// Configuration options for [`run_mail_merge`].
#[derive(Clone, Debug)]
pub struct MailMergeOptions {
    pub output_format: MailMergeFormat,
    pub data_format: MailMergeDataFormat,
    /// Optional filename stem pattern (e.g. `"invoice_{{invoice_id}}"`). Defaults to `record_001`.
    pub filename_pattern: Option<String>,
    /// When `true`, any unresolved `{{field}}` causes [`run_mail_merge`] to return an error.
    pub strict_missing_fields: bool,
    /// Options passed to `export_docx_bytes` when `output_format == MailMergeFormat::Docx`.
    pub docx_options: DocxOptions,
}

impl Default for MailMergeOptions {
    fn default() -> Self {
        Self {
            output_format: MailMergeFormat::Markdown,
            data_format: MailMergeDataFormat::Auto,
            filename_pattern: None,
            strict_missing_fields: false,
            docx_options: DocxOptions::default(),
        }
    }
}

/// Single personalized output document produced by [`run_mail_merge`].
#[derive(Clone, Debug)]
pub struct MailMergeRecordOutput {
    pub record_index: usize,
    pub suggested_filename: String,
    pub rendered_text: Option<String>,
    pub rendered_bytes: Vec<u8>,
    pub missing_fields: Vec<String>,
}

/// Batch report returned by [`run_mail_merge`].
#[derive(Clone, Debug)]
pub struct MailMergeReport {
    pub records_processed: usize,
    pub total_substitutions: usize,
    pub missing_field_diagnostics: Vec<String>,
    pub outputs: Vec<MailMergeRecordOutput>,
}

impl MailMergeReport {
    /// Serializes batch merge telemetry (without raw binary `.docx` payloads) to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("FormCast".into()));
        m.insert(
            "records_processed".into(),
            JsonValue::Number(self.records_processed as f64),
        );
        m.insert(
            "total_substitutions".into(),
            JsonValue::Number(self.total_substitutions as f64),
        );
        m.insert(
            "missing_field_diagnostics".into(),
            JsonValue::Array(
                self.missing_field_diagnostics
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        let files = self
            .outputs
            .iter()
            .map(|o| {
                let mut om = BTreeMap::new();
                om.insert(
                    "record_index".into(),
                    JsonValue::Number(o.record_index as f64),
                );
                om.insert(
                    "suggested_filename".into(),
                    JsonValue::String(o.suggested_filename.clone()),
                );
                om.insert(
                    "bytes_len".into(),
                    JsonValue::Number(o.rendered_bytes.len() as f64),
                );
                om.insert(
                    "missing_fields".into(),
                    JsonValue::Array(
                        o.missing_fields
                            .iter()
                            .cloned()
                            .map(JsonValue::String)
                            .collect(),
                    ),
                );
                JsonValue::Object(om)
            })
            .collect();
        m.insert("outputs".into(), JsonValue::Array(files));
        JsonValue::Object(m)
    }
}

/// Escapes a mail-merge field value safely for the target serialization context.
#[must_use]
pub fn escape_merge_value(val: &str, ctx: MailMergeEscapeContext) -> String {
    match ctx {
        MailMergeEscapeContext::Html | MailMergeEscapeContext::Xml => xml_escape(val),
        MailMergeEscapeContext::Latex => latex_escape(val),
        MailMergeEscapeContext::Markdown => {
            // Strip illegal control characters and neutralize raw HTML tags while preserving prose
            let mut out = String::with_capacity(val.len());
            for ch in val.chars() {
                match ch {
                    '<' => out.push_str("&lt;"),
                    '>' => out.push_str("&gt;"),
                    c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
                    c => out.push(c),
                }
            }
            out
        }
    }
}

/// Parses CSV, TSV, or JSON record rows for `FormCast` Mail Merge.
pub fn parse_merge_records(
    data: &str,
    format: MailMergeDataFormat,
) -> Result<Vec<BTreeMap<String, String>>> {
    let clean = data.strip_prefix('\u{FEFF}').unwrap_or(data).trim();
    if clean.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "mail merge data source is empty".into(),
        ));
    }

    let resolved = match format {
        MailMergeDataFormat::Auto => {
            if clean.starts_with('[') || clean.starts_with('{') {
                MailMergeDataFormat::Json
            } else {
                let first_line = clean.lines().next().unwrap_or("");
                if first_line.contains('\t') && !first_line.contains(',') {
                    MailMergeDataFormat::Tsv
                } else {
                    MailMergeDataFormat::Csv
                }
            }
        }
        other => other,
    };

    match resolved {
        MailMergeDataFormat::Json => parse_json_records(clean),
        MailMergeDataFormat::Csv => parse_delimited_records(clean, ','),
        MailMergeDataFormat::Tsv => parse_delimited_records(clean, '\t'),
        MailMergeDataFormat::Auto => unreachable!(),
    }
}

fn parse_json_records(text: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let val = parse_json(text)?;
    let arr: Vec<&JsonValue> = match &val {
        JsonValue::Array(items) => items.iter().collect(),
        JsonValue::Object(map) => {
            if let Some(JsonValue::Array(items)) = map.get("records").or_else(|| map.get("rows")) {
                items.iter().collect()
            } else {
                vec![&val]
            }
        }
        _ => {
            return Err(HeyHoError::InvalidFormat(
                "JSON mail merge data must be an array of objects or a record object".into(),
            ));
        }
    };

    let mut records = Vec::with_capacity(arr.len());
    for (idx, item) in arr.into_iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(HeyHoError::InvalidFormat(format!(
                "JSON mail merge record #{idx} is not an object"
            )));
        };
        let mut row = BTreeMap::new();
        for (k, v) in obj {
            let s = match v {
                JsonValue::Null => String::new(),
                JsonValue::Bool(b) => b.to_string(),
                JsonValue::Number(n) => {
                    if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                        format!("{}", *n as i64)
                    } else {
                        format!("{n}")
                    }
                }
                JsonValue::String(s) => s.clone(),
                other => other.to_compact_string(),
            };
            row.insert(k.trim().to_string(), s);
        }
        records.push(row);
    }
    if records.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "JSON mail merge data yielded 0 records".into(),
        ));
    }
    Ok(records)
}

fn parse_delimited_records(text: &str, delim: char) -> Result<Vec<BTreeMap<String, String>>> {
    let rows = parse_rfc4180_rows(text, delim);
    if rows.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "CSV/TSV mail merge data must include a header row and at least one data row".into(),
        ));
    }
    let headers: Vec<String> = rows[0].iter().map(|h| h.trim().to_string()).collect();
    if headers.iter().all(|h| h.is_empty()) {
        return Err(HeyHoError::InvalidFormat(
            "CSV/TSV mail merge header row is empty".into(),
        ));
    }

    let mut records = Vec::new();
    for raw_row in rows.into_iter().skip(1) {
        if raw_row.iter().all(|c| c.trim().is_empty()) {
            continue;
        }
        let mut map = BTreeMap::new();
        for (idx, key) in headers.iter().enumerate() {
            if key.is_empty() {
                continue;
            }
            let val = raw_row
                .get(idx)
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            map.insert(key.clone(), val);
        }
        records.push(map);
    }
    if records.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "CSV/TSV mail merge data yielded 0 non-empty data rows".into(),
        ));
    }
    Ok(records)
}

fn parse_rfc4180_rows(input: &str, delim: char) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut cur_row = Vec::new();
    let mut cur_field = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur_field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur_field.push(ch);
            }
        } else if ch == '"' && cur_field.is_empty() {
            in_quotes = true;
        } else if ch == delim {
            cur_row.push(std::mem::take(&mut cur_field));
        } else if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            cur_row.push(std::mem::take(&mut cur_field));
            rows.push(std::mem::take(&mut cur_row));
        } else if ch == '\n' {
            cur_row.push(std::mem::take(&mut cur_field));
            rows.push(std::mem::take(&mut cur_row));
        } else {
            cur_field.push(ch);
        }
    }
    if !cur_field.is_empty() || !cur_row.is_empty() {
        cur_row.push(cur_field);
        rows.push(cur_row);
    }
    rows
}

/// Escapes an untrusted record field value for substitution into a Markdown template that will
/// subsequently be compiled to LaTeX, escaping all TeX/Markdown active characters
/// (`$`, `\`, `{`, `}`, `%`, `#`, `&`, `_`, `~`, `^`, `` ` ``, `*`, `[`, `]`, `|`, `<`, `>`)
/// so CSV/JSON values cannot inject inline/display math mode or raw TeX primitives.
fn escape_markdown_for_latex_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 8);
    for ch in val.chars() {
        match ch {
            '\\' | '$' | '{' | '}' | '%' | '#' | '&' | '_' | '~' | '^' | '`' | '*' | '[' | ']'
            | '|' => {
                out.push('\\');
                out.push(ch);
            }
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}

/// Renders a single template string against one record using `{{field}}` and
/// `{{#if field}}...{{else}}...{{/if}}` with context-aware escaping.
/// Returns `(rendered_output, substitutions_made, missing_fields)`.
#[must_use]
pub fn render_merge_template(
    template: &str,
    record: &BTreeMap<String, String>,
    ctx: MailMergeEscapeContext,
) -> (String, usize, Vec<String>) {
    let mut subs = 0usize;
    let mut missing = BTreeSet::new();
    let rendered = eval_template_slice(
        template,
        record,
        &|v| escape_merge_value(v, ctx),
        0,
        &mut subs,
        &mut missing,
    );
    (rendered, subs, missing.into_iter().collect())
}

fn render_merge_template_markdown_for_latex(
    template: &str,
    record: &BTreeMap<String, String>,
) -> (String, usize, Vec<String>) {
    let mut subs = 0usize;
    let mut missing = BTreeSet::new();
    let rendered = eval_template_slice(
        template,
        record,
        &escape_markdown_for_latex_value,
        0,
        &mut subs,
        &mut missing,
    );
    (rendered, subs, missing.into_iter().collect())
}

fn eval_template_slice<F: Fn(&str) -> String>(
    tpl: &str,
    record: &BTreeMap<String, String>,
    escape_fn: &F,
    depth: usize,
    subs: &mut usize,
    missing: &mut BTreeSet<String>,
) -> String {
    // Hard `{{#if}}` recursion ceiling (`MAX_IF_NESTING = 32`) prevents stack overflow on deeply nested templates.
    if depth > MAX_IF_NESTING {
        return tpl.to_string();
    }
    let mut out = String::with_capacity(tpl.len());
    let mut pos = 0usize;

    while let Some(rel) = tpl[pos..].find("{{") {
        let mut start = pos + rel;
        // Handle LaTeX brace adjacency like `\section{{{name}}}` cleanly by keeping leading `{` literal
        while tpl[start..].starts_with("{{{") {
            start += 1;
        }
        out.push_str(&tpl[pos..start]);
        let Some(end_rel) = tpl[start + 2..].find("}}") else {
            out.push_str(&tpl[start..]);
            return out;
        };
        let tag_end = start + 2 + end_rel + 2;
        let tag = tpl[start + 2..start + 2 + end_rel].trim();

        if let Some(cond_field) = tag
            .strip_prefix("#if ")
            .or_else(|| tag.strip_prefix("#if\t"))
        {
            let field_name = cond_field.trim();
            if let Some((then_body, else_body, after_endif)) = find_matching_if_block(tpl, tag_end)
            {
                let truthy = is_merge_field_truthy(record, field_name);
                let chosen = if truthy {
                    then_body
                } else {
                    else_body.unwrap_or("")
                };
                out.push_str(&eval_template_slice(
                    chosen,
                    record,
                    escape_fn,
                    depth + 1,
                    subs,
                    missing,
                ));
                pos = after_endif;
                continue;
            }
        }

        // Ignore stray closing/else markers cleanly
        if tag == "/if" || tag == "else" {
            pos = tag_end;
            continue;
        }

        if !tag.is_empty() {
            if let Some(val) = lookup_record_field(record, tag) {
                out.push_str(&escape_fn(val));
                *subs += 1;
            } else {
                missing.insert(tag.to_string());
            }
        }
        pos = tag_end;
    }

    out.push_str(&tpl[pos..]);
    out
}

fn find_matching_if_block(tpl: &str, after_open: usize) -> Option<(&str, Option<&str>, usize)> {
    // Track nested `{{#if}}` / `{{/if}}` depth and record only the first top-level `{{else}}`
    // branch while respecting LaTeX triple-brace `{{{` adjacency.
    let mut depth = 1usize;
    let mut pos = after_open;
    let mut top_else: Option<(usize, usize)> = None;

    while let Some(rel) = tpl[pos..].find("{{") {
        let mut start = pos + rel;
        while tpl[start..].starts_with("{{{") {
            start += 1;
        }
        let end_rel = tpl[start + 2..].find("}}")?;
        let tag_end = start + 2 + end_rel + 2;
        let tag = tpl[start + 2..start + 2 + end_rel].trim();

        if tag.starts_with("#if ") || tag.starts_with("#if\t") {
            depth += 1;
        } else if tag == "else" && depth == 1 && top_else.is_none() {
            top_else = Some((start, tag_end));
        } else if tag == "/if" {
            depth -= 1;
            if depth == 0 {
                return match top_else {
                    Some((else_start, else_end)) => Some((
                        &tpl[after_open..else_start],
                        Some(&tpl[else_end..start]),
                        tag_end,
                    )),
                    None => Some((&tpl[after_open..start], None, tag_end)),
                };
            }
        }
        pos = tag_end;
    }
    None
}

fn lookup_record_field<'a>(record: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(v) = record.get(key) {
        return Some(v.as_str());
    }
    record
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn is_merge_field_truthy(record: &BTreeMap<String, String>, key: &str) -> bool {
    let Some(val) = lookup_record_field(record, key) else {
        return false;
    };
    let t = val.trim();
    !t.is_empty() && !t.eq_ignore_ascii_case("false") && t != "0" && !t.eq_ignore_ascii_case("no")
}

/// Runs batch `FormCast` Mail Merge over CSV, TSV, or JSON records, substituting `{{field}}` and
/// `{{#if field}}...{{/if}}` with context-aware escaping and producing personalized Markdown,
/// HTML, LaTeX, XML, or verified native OOXML `.docx` documents.
pub fn run_mail_merge(
    template: &str,
    data: &str,
    opts: &MailMergeOptions,
) -> Result<MailMergeReport> {
    let records = parse_merge_records(data, opts.data_format)?;
    let is_raw_html_tpl = template.contains("<html")
        || template.contains("<body")
        || template.contains("<p>")
        || template.contains("<div");
    let is_raw_latex_tpl = template.contains("\\documentclass")
        || template.contains("\\begin{")
        || template.contains("\\section{");

    let ext = match opts.output_format {
        MailMergeFormat::Markdown => "md",
        MailMergeFormat::Html => "html",
        MailMergeFormat::Latex => "tex",
        MailMergeFormat::Xml => "xml",
        MailMergeFormat::Docx => "docx",
    };

    let mut outputs = Vec::with_capacity(records.len());
    let mut diagnostics = Vec::new();
    let mut total_substitutions = 0usize;

    for (idx, record) in records.iter().enumerate() {
        let (rendered_text, rendered_bytes, subs, missing) = match opts.output_format {
            MailMergeFormat::Markdown => {
                let (md, s, miss) =
                    render_merge_template(template, record, MailMergeEscapeContext::Markdown);
                let bytes = md.as_bytes().to_vec();
                (Some(md), bytes, s, miss)
            }
            MailMergeFormat::Html => {
                if is_raw_html_tpl {
                    let (html, s, miss) =
                        render_merge_template(template, record, MailMergeEscapeContext::Html);
                    let bytes = html.as_bytes().to_vec();
                    (Some(html), bytes, s, miss)
                } else {
                    let (md, s, miss) =
                        render_merge_template(template, record, MailMergeEscapeContext::Markdown);
                    let html = markdown_to_html(&md, true);
                    let bytes = html.as_bytes().to_vec();
                    (Some(html), bytes, s, miss)
                }
            }
            MailMergeFormat::Xml => {
                let (xml, s, miss) =
                    render_merge_template(template, record, MailMergeEscapeContext::Xml);
                let bytes = xml.as_bytes().to_vec();
                (Some(xml), bytes, s, miss)
            }
            MailMergeFormat::Latex => {
                if is_raw_latex_tpl {
                    let (tex, s, miss) =
                        render_merge_template(template, record, MailMergeEscapeContext::Latex);
                    let bytes = tex.as_bytes().to_vec();
                    (Some(tex), bytes, s, miss)
                } else {
                    // Escape all TeX/Markdown active metacharacters in substituted CSV/JSON fields
                    // so untrusted records cannot open `$...$`/`$$...$$` math mode or inject `\write18`.
                    let (md, s, miss) = render_merge_template_markdown_for_latex(template, record);
                    let tex = markdown_to_latex(&md, true);
                    let bytes = tex.as_bytes().to_vec();
                    (Some(tex), bytes, s, miss)
                }
            }
            MailMergeFormat::Docx => {
                let (md, s, miss) =
                    render_merge_template(template, record, MailMergeEscapeContext::Markdown);
                let doc = parse_markdown(&md);
                let bytes = export_docx_bytes(&doc, &opts.docx_options)?;
                (None, bytes, s, miss)
            }
        };

        total_substitutions += subs;
        for f in &missing {
            diagnostics.push(format!("Record #{}: missing field '{{{{{f}}}}}'", idx + 1));
        }
        if opts.strict_missing_fields && !missing.is_empty() {
            return Err(HeyHoError::InvalidFormat(format!(
                "strict mail merge failed on record #{}: missing field(s) {}",
                idx + 1,
                missing.join(", ")
            )));
        }

        let stem = if let Some(pat) = &opts.filename_pattern {
            let (raw_stem, _, _) =
                render_merge_template(pat, record, MailMergeEscapeContext::Markdown);
            sanitize_filename_stem(&raw_stem, idx + 1)
        } else {
            format!("record_{:03}", idx + 1)
        };

        outputs.push(MailMergeRecordOutput {
            record_index: idx,
            suggested_filename: format!("{stem}.{ext}"),
            rendered_text,
            rendered_bytes,
            missing_fields: missing,
        });
    }

    Ok(MailMergeReport {
        records_processed: records.len(),
        total_substitutions,
        missing_field_diagnostics: diagnostics,
        outputs,
    })
}

fn sanitize_filename_stem(raw: &str, fallback_num: usize) -> String {
    // Restrict merged output filenames to ASCII `[A-Za-z0-9_-]` (max 64 chars) so untrusted
    // CSV/JSON record fields cannot inject path separators (`/`/`\`) or `..` traversal segments.
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        format!("record_{fallback_num:03}")
    } else {
        trimmed.chars().take(64).collect()
    }
}

// ============================================================================
// 50 Commercially-Safe Built-in Templates (FormCast Unified Superset)
// ============================================================================

const BUILTIN_TEMPLATES: [DocumentTemplate; 50] = [
    // --- Category 1: Academic & Thesis (18: 8 core + 10 journal superset) ---
    DocumentTemplate {
        id: "phd-dissertation",
        name: "PhD Dissertation",
        category: TemplateCategory::AcademicAndThesis,
        description: "Multi-chapter doctoral dissertation scaffold with Roman frontmatter, Arabic main chapters, Booktabs summary tables, and references.",
        format: "markdown",
        fields: &["title", "author", "institution", "department", "supervisor", "year"],
        content: "<!-- section:page-number none -->\n\n# {{title}}\n\n**Candidate:** {{author}}  \n**Institution:** {{institution}} — {{department}}  \n**Supervisor:** {{supervisor}}  \n**Year:** {{year}}\n\n<!-- section:page-number roman start=1 -->\n\n## Abstract\n\nSummarize research motivation, core methodology, quantitative findings, and scholarly contribution.\n\n<!-- toc -->\n\n<!-- lof -->\n\n<!-- lot -->\n\n<!-- section:page-number arabic start=1 -->\n\n# Chapter 1: Introduction\n\nState the research gap, hypotheses, and thesis objectives.\n\n# Chapter 2: Literature Review\n\nSynthesize state-of-the-art theory and methodological baselines.\n\n# Chapter 3: Methodology\n\nDetail experimental design, reproducible pipelines, and statistical evaluation.\n\n# Chapter 4: Results and Discussion\n\n| Objective | Metric | Baseline | Proposed |\n| --- | --- | --- | --- |\n| Objective 1 | F1 Score | 0.84 | 0.94 |\n\n# Chapter 5: Conclusion\n\nSummarize contributions, limitations, and future directions.\n",
    },
    DocumentTemplate {
        id: "journal-article-imrad",
        name: "Journal Article (IMRaD)",
        category: TemplateCategory::AcademicAndThesis,
        description: "Peer-reviewed manuscript template structured into Abstract, Introduction, Methods, Results, and Discussion.",
        format: "markdown",
        fields: &["title", "authors", "affiliation", "correspondence", "keywords"],
        content: "# {{title}}\n\n**Authors:** {{authors}}  \n**Affiliation:** {{affiliation}}  \n**Correspondence:** {{correspondence}}  \n**Keywords:** {{keywords}}\n\n## Abstract\n\n**Background:** State context. **Methods:** Describe study design. **Results:** Report primary outcomes with 95% CIs. **Conclusions:** Highlight significance.\n\n## Introduction\n\nFrame the scientific problem and explicit study aims.\n\n## Methods\n\nDescribe study population, instrumentation, analytical models, and reproducibility safeguards.\n\n## Results\n\n| Group | Sample Size (n) | Primary Outcome | p-value |\n| --- | --- | --- | --- |\n| Control | 120 | 0.72 | — |\n| Intervention | 120 | 0.89 | < 0.001 |\n\n## Discussion\n\nInterpret mechanisms, compare with prior literature, and address limitations.\n",
    },
    DocumentTemplate {
        id: "literature-review",
        name: "Literature Review",
        category: TemplateCategory::AcademicAndThesis,
        description: "Systematic or scoping literature review matrix with PRISMA-style screening summary and thematic synthesis.",
        format: "markdown",
        fields: &["title", "author", "search_window", "databases"],
        content: "# {{title}}\n\n**Reviewer:** {{author}}  \n**Search Window:** {{search_window}}  \n**Databases Queried:** {{databases}}\n\n## 1. Search Strategy & Inclusion Criteria\n\nSpecify Boolean queries, eligibility rules, and quality appraisal rubrics.\n\n## 2. Evidence Synthesis Matrix\n\n| Study | Design | Sample Size | Key Finding | Risk of Bias |\n| --- | --- | --- | --- | --- |\n| Author et al. (2024) | Cohort | 450 | Significant gain | Low |\n\n## 3. Thematic Gaps & Research Agenda\n\nOutline unresolved contradictions and priority investigations.\n",
    },
    DocumentTemplate {
        id: "grant-proposal",
        name: "Grant Proposal",
        category: TemplateCategory::AcademicAndThesis,
        description: "Competitive research grant application covering Specific Aims, Innovation, Approach, Milestones, and Impact.",
        format: "markdown",
        fields: &["project_title", "pi_name", "institution", "funder", "requested_amount", "duration"],
        content: "# {{project_title}}\n\n**Principal Investigator:** {{pi_name}} ({{institution}})  \n**Funding Body:** {{funder}}  \n**Requested Budget:** {{requested_amount}} over {{duration}}\n\n## 1. Specific Aims\n\n1. **Aim 1:** Define measurable objective and hypothesis.\n2. **Aim 2:** Validate scalability across independent cohorts.\n\n## 2. Significance & Innovation\n\nArticulate why existing paradigms fall short and what transformative advance this project delivers.\n\n## 3. Research Approach & Milestones\n\n| Quarter | Milestone | Deliverable | Verification Metric |\n| --- | --- | --- | --- |\n| Q1–Q2 | Prototype | Open-source release | Unit + benchmark pass |\n| Q3–Q4 | Validation | Peer-reviewed preprint | Reproducible ledger |\n",
    },
    DocumentTemplate {
        id: "peer-review-rebuttal",
        name: "Peer-Review Rebuttal",
        category: TemplateCategory::AcademicAndThesis,
        description: "Point-by-point response letter to journal editors and reviewers with structured change tracking.",
        format: "markdown",
        fields: &["manuscript_id", "manuscript_title", "journal", "corresponding_author", "date"],
        content: "# Response to Reviewers\n\n**Manuscript ID:** {{manuscript_id}}  \n**Title:** {{manuscript_title}}  \n**Journal:** {{journal}}  \n**Corresponding Author:** {{corresponding_author}}  \n**Date:** {{date}}\n\nDear Editor and Reviewers,\n\nThank you for the constructive evaluation of our manuscript. Below we provide a point-by-point response and list exact revisions.\n\n## Reviewer 1\n\n> **Comment 1.1:** Paste reviewer critique verbatim here.\n\n**Response:** Explain conceptual resolution and quantitative evidence added.\n\n**Manuscript Change:** Updated Methods Section 2.3 and Table 2.\n",
    },
    DocumentTemplate {
        id: "conference-poster",
        name: "Conference Poster",
        category: TemplateCategory::AcademicAndThesis,
        description: "High-impact A0/48x36 conference poster copy outline optimized for 1.5 m scan legibility.",
        format: "markdown",
        fields: &["title", "authors", "affiliation", "conference", "contact_email"],
        content: "# {{title}}\n\n**{{authors}}** — {{affiliation}}  \n*Presented at {{conference}}* · Contact: {{contact_email}}\n\n## Key Takeaway\n\nSingle-sentence headline result readable from two metres away.\n\n## Background & Objective\n\n- Concise problem statement (<= 3 bullets).\n- Explicit hypothesis tested.\n\n## Methods\n\n- Pipeline architecture and cohort overview.\n\n## Main Results\n\n| Method | Sensitivity | Specificity |\n| --- | --- | --- |\n| Baseline | 86.2% | 91.0% |\n| New Model | 95.4% | 97.1% |\n\n## Conclusions\n\nSummarize clinical or scientific impact and repository link.\n",
    },
    DocumentTemplate {
        id: "lab-report",
        name: "Lab Report",
        category: TemplateCategory::AcademicAndThesis,
        description: "Structured scientific laboratory report with apparatus log, observations, error propagation, and conclusion.",
        format: "markdown",
        fields: &["experiment_title", "researcher", "course_or_lab", "date"],
        content: "# {{experiment_title}}\n\n**Researcher:** {{researcher}}  \n**Laboratory:** {{course_or_lab}}  \n**Date:** {{date}}\n\n## 1. Objective & Hypothesis\n\nState the physical or biological quantity measured and expected theoretical relation.\n\n## 2. Materials & Procedure\n\n1. Calibrate instruments and record ambient baselines.\n2. Acquire triplicate measurements across experimental conditions.\n\n## 3. Observations & Measurements\n\n| Trial | Input | Observed Value | Uncertainty (±) |\n| --- | --- | --- | --- |\n| 1 | 10.0 | 9.94 | 0.05 |\n\n## 4. Error Analysis & Conclusion\n\nCompare empirical measurements against theory and quantify systematic error.\n",
    },
    DocumentTemplate {
        id: "ethics-protocol",
        name: "Ethics Protocol",
        category: TemplateCategory::AcademicAndThesis,
        description: "Institutional ethics clearance protocol template covering informed consent, data governance, risk mitigation, and privacy.",
        format: "markdown",
        fields: &["protocol_title", "pi_name", "institution", "protocol_version", "date"],
        content: "# Research Ethics Protocol: {{protocol_title}}\n\n**Principal Investigator:** {{pi_name}}  \n**Institution:** {{institution}}  \n**Version:** {{protocol_version}} ({{date}})\n\n## 1. Study Rationale & Design\n\nOutline scientific justification, recruitment boundaries, and sample size determination.\n\n## 2. Informed Consent & Participant Autonomy\n\nDetail plain-language consent procedures, withdrawal rights, and vulnerable-group safeguards.\n\n## 3. Privacy, De-Identification & Data Sovereignty\n\n- Replace direct identifiers with study-specific pseudonymous codes.\n- Store linkage keys separately under encrypted institutional access controls.\n- Restrict cross-border data transfers to approved governance agreements.\n\n## 4. Risk–Benefit Assessment\n\nDocument foreseeable risks and concrete mitigation protocols.\n",
    },
    // --- Category 2: Fiction & Narrative (6) ---
    DocumentTemplate {
        id: "novel-manuscript",
        name: "Novel Manuscript",
        category: TemplateCategory::FictionAndNarrative,
        description: "Standard book-length novel manuscript with frontmatter, act breaks, and chapter formatting.",
        format: "markdown",
        fields: &["title", "author", "genre", "target_words"],
        content: "# {{title}}\n\n*by {{author}}*  \nGenre: {{genre}} · Target Length: {{target_words}} words\n\n---\n\n## Chapter 1\n\nOpen in motion with a concrete sensory anchor, character desire, and immediate tension.\n\n## Chapter 2\n\nEscalate the central conflict and introduce the key complication.\n",
    },
    DocumentTemplate {
        id: "short-story",
        name: "Short Story",
        category: TemplateCategory::FictionAndNarrative,
        description: "Publication-ready short fiction manuscript formatted for literary magazine submissions.",
        format: "markdown",
        fields: &["title", "author", "word_count", "contact_email"],
        content: "**{{author}}** · {{contact_email}} · Approx. {{word_count}} words\n\n# {{title}}\n\nBegin close to the turning point. Establish voice, setting, and stakes within the opening paragraph.\n\n***\n\nDeliver the emotional turn and resonant final image.\n",
    },
    DocumentTemplate {
        id: "screenplay",
        name: "Screenplay",
        category: TemplateCategory::FictionAndNarrative,
        description: "Industry-standard Fountain screenplay template ready for SceneScript parsing and HTML/LaTeX/DOCX export.",
        format: "fountain",
        fields: &["title", "author", "draft_date"],
        content: "Title: {{title}}\nCredit: Written by\nAuthor: {{author}}\nDraft date: {{draft_date}}\n\nINT. STUDIO OFFICE - DAY #1#\n\nSunlight cuts across a cluttered drafting table. A blinking cursor awaits.\n\nPROTAGONIST\n(quietly)\nEvery great story starts with a single scene.\n\nCUT TO:\n\nEXT. CITY STREET - DUSK #2#\n\nFootsteps echo as neon reflections shimmer across wet pavement.\n",
    },
    DocumentTemplate {
        id: "story-bible",
        name: "Story Bible",
        category: TemplateCategory::FictionAndNarrative,
        description: "Series and worldbuilding reference canon covering lore, factions, magic/tech rules, and continuity timeline.",
        format: "markdown",
        fields: &["series_title", "creator", "setting_era"],
        content: "# Story Bible: {{series_title}}\n\n**Creator:** {{creator}}  \n**Primary Setting & Era:** {{setting_era}}\n\n## 1. Premise & Core Themes\n\nDefine the central dramatic question and thematic polarity.\n\n## 2. World Rules & Constraints\n\n| Domain | Hard Rule | Cost / Limitation |\n| --- | --- | --- |\n| Technology / Magic | Conservation law | Exhausts user stamina |\n\n## 3. Factions & Geography\n\nDocument political alliances, trade routes, and historical flashpoints.\n\n## 4. Master Continuity Timeline\n\nRecord canonical dates to prevent plot contradictions.\n",
    },
    DocumentTemplate {
        id: "character-dossier",
        name: "Character Dossier",
        category: TemplateCategory::FictionAndNarrative,
        description: "Deep character sheet detailing motivation, flaw, internal arc, voice markers, and relationship web.",
        format: "markdown",
        fields: &["character_name", "role", "story_title", "archetype"],
        content: "# Character Dossier: {{character_name}}\n\n**Story:** {{story_title}}  \n**Role:** {{role}}  \n**Archetype:** {{archetype}}\n\n## Core Psychology\n\n- **External Goal:** What they visibly pursue.\n- **Internal Need:** What they must learn to grow.\n- **Fatal Flaw / Lie Believed:** Self-defeating belief at story start.\n\n## Voice & Mannerisms\n\nDocument cadence, vocabulary, physical tells, and recurring motifs.\n\n## Key Relationships\n\n| Character | Relationship | Source of Friction |\n| --- | --- | --- |\n| Ally / Foil | Mentor | Divergent ethics |\n",
    },
    DocumentTemplate {
        id: "chapter-outline",
        name: "Chapter Outline",
        category: TemplateCategory::FictionAndNarrative,
        description: "Scene-by-scene beat sheet with POV tracking, goal-conflict-disaster structure, and pacing targets.",
        format: "markdown",
        fields: &["book_title", "chapter_number", "chapter_title", "pov_character"],
        content: "# {{book_title}} — Chapter {{chapter_number}}: {{chapter_title}}\n\n**POV Character:** {{pov_character}}\n\n## Scene Breakdown\n\n| Scene | Location | Goal | Conflict | Outcome |\n| --- | --- | --- | --- | --- |\n| 1 | Opening set | Obtain clue | Interrupted | Yes, but... |\n| 2 | Turning point | Confront rival | Betrayal | No, and furthermore... |\n\n## Continuity & Foreshadowing Notes\n\nTrack planted clues and emotional state exiting the chapter.\n",
    },
    // --- Category 3: Business & Finance (8) ---
    DocumentTemplate {
        id: "executive-report",
        name: "Executive Report",
        category: TemplateCategory::BusinessAndFinance,
        description: "Board-ready executive report with KPI scorecard, strategic recommendations, and risk register.",
        format: "markdown",
        fields: &["report_title", "organization", "prepared_by", "period"],
        content: "# {{report_title}}\n\n**Organization:** {{organization}}  \n**Prepared by:** {{prepared_by}}  \n**Reporting Period:** {{period}}\n\n## Executive Summary\n\nHighlight top-line performance, key decisions required, and immediate operational priorities.\n\n## KPI Scorecard\n\n| Metric | Target | Actual | Variance |\n| --- | --- | --- | --- |\n| Revenue Growth | 12.0% | 14.2% | +2.2% |\n| Operating Margin | 18.0% | 19.1% | +1.1% |\n\n## Strategic Recommendations\n\n1. Allocate Q+1 budget to highest-ROI initiatives.\n2. Mitigate top supply and delivery bottlenecks.\n",
    },
    DocumentTemplate {
        id: "project-proposal",
        name: "Project Proposal",
        category: TemplateCategory::BusinessAndFinance,
        description: "Commercial or internal project charter defining scope, deliverables, schedule, and governance.",
        format: "markdown",
        fields: &["project_name", "client_name", "sponsor", "budget", "timeline"],
        content: "# Project Proposal: {{project_name}}\n\n**Client / Stakeholder:** {{client_name}}  \n**Sponsor:** {{sponsor}}  \n**Estimated Budget:** {{budget}}  \n**Timeline:** {{timeline}}\n\n## 1. Problem Statement & Objectives\n\nDefine measurable business outcomes and explicit out-of-scope boundaries.\n\n## 2. Deliverables & Milestones\n\n| Phase | Deliverable | Target Date | Acceptance Criteria |\n| --- | --- | --- | --- |\n| Discovery | Architecture Spec | Week 2 | Stakeholder sign-off |\n| Execution | Production Rollout | Week 8 | Zero critical defects |\n",
    },
    DocumentTemplate {
        id: "invoice",
        name: "Invoice",
        category: TemplateCategory::BusinessAndFinance,
        description: "Clean itemized commercial invoice template ready for batch FormCast Mail Merge billing.",
        format: "markdown",
        fields: &["invoice_number", "issue_date", "due_date", "vendor_name", "client_name", "item_description", "amount", "currency"],
        content: "# INVOICE {{invoice_number}}\n\n**From:** {{vendor_name}}  \n**Bill To:** {{client_name}}  \n**Issue Date:** {{issue_date}} · **Due Date:** {{due_date}}\n\n| Description | Quantity | Amount ({{currency}}) |\n| --- | --- | --- |\n| {{item_description}} | 1 | {{amount}} |\n\n**Total Due:** {{currency}} {{amount}}\n\n{{#if notes}}**Payment Notes:** {{notes}}{{/if}}\n",
    },
    DocumentTemplate {
        id: "grant-budget",
        name: "Grant Budget",
        category: TemplateCategory::BusinessAndFinance,
        description: "Multi-year research or nonprofit grant budget justification table across personnel, compute, and consumables.",
        format: "markdown",
        fields: &["grant_title", "institution", "currency", "fiscal_years"],
        content: "# Budget & Justification: {{grant_title}}\n\n**Institution:** {{institution}}  \n**Currency:** {{currency}}  \n**Period:** {{fiscal_years}}\n\n## Line-Item Summary\n\n| Category | Year 1 | Year 2 | Year 3 | Total ({{currency}}) |\n| --- | --- | --- | --- | --- |\n| Personnel | 45,000 | 47,250 | 49,610 | 141,860 |\n| Compute & Storage | 12,000 | 10,000 | 10,000 | 32,000 |\n| Consumables & Travel | 8,000 | 8,000 | 8,000 | 24,000 |\n\n## Budget Justification\n\nJustify each cost category directly against project milestones.\n",
    },
    DocumentTemplate {
        id: "tco-analysis",
        name: "TCO Analysis",
        category: TemplateCategory::BusinessAndFinance,
        description: "Total Cost of Ownership financial comparison comparing build-vs-buy or on-prem-vs-cloud options over 3–5 years.",
        format: "markdown",
        fields: &["initiative", "analyst", "horizon_years", "currency"],
        content: "# Total Cost of Ownership (TCO) Analysis: {{initiative}}\n\n**Prepared by:** {{analyst}}  \n**Evaluation Horizon:** {{horizon_years}} Years ({{currency}})\n\n## 3-Year Cost Comparison\n\n| Cost Driver | Option A (On-Prem / Open) | Option B (Managed Cloud) |\n| --- | --- | --- |\n| Licensing / Subscriptions | 0 | 72,000 |\n| Infrastructure & Hardware | 28,000 | 44,000 |\n| Operations & Maintenance | 18,000 | 15,000 |\n| **Total TCO** | **46,000** | **131,000** |\n\n## Sensitivity & Break-Even Findings\n\nSummarize break-even month, lock-in risks, and data sovereignty trade-offs.\n",
    },
    DocumentTemplate {
        id: "meeting-minutes",
        name: "Meeting Minutes",
        category: TemplateCategory::BusinessAndFinance,
        description: "Structured meeting record capturing attendees, agenda resolutions, and dated action owners.",
        format: "markdown",
        fields: &["meeting_title", "date", "chair", "attendees"],
        content: "# Meeting Minutes: {{meeting_title}}\n\n**Date:** {{date}}  \n**Chair:** {{chair}}  \n**Attendees:** {{attendees}}\n\n## Decisions Recorded\n\n1. Approved milestone schedule and resource allocation.\n\n## Action Items\n\n| Action Item | Owner | Due Date | Status |\n| --- | --- | --- | --- |\n| Finalize review checklist | Team Lead | Next Friday | Open |\n",
    },
    DocumentTemplate {
        id: "sop-manual",
        name: "SOP Manual",
        category: TemplateCategory::BusinessAndFinance,
        description: "ISO-aligned Standard Operating Procedure with document control block, step-by-step protocol, and QC sign-off.",
        format: "markdown",
        fields: &["sop_id", "sop_title", "version", "owner", "effective_date"],
        content: "# Standard Operating Procedure: {{sop_title}}\n\n| Document ID | Version | Process Owner | Effective Date |\n| --- | --- | --- | --- |\n| {{sop_id}} | {{version}} | {{owner}} | {{effective_date}} |\n\n## 1. Purpose & Scope\n\nSpecify exact operational boundaries and compliance standards.\n\n## 2. Step-by-Step Procedure\n\n1. Verify prerequisites and input checksums.\n2. Execute standardized workflow under version-controlled configuration.\n3. Record QC outputs and archive audit log.\n\n## 3. Deviation Handling\n\nEscalate failed QC checks before releasing downstream artifacts.\n",
    },
    DocumentTemplate {
        id: "press-release",
        name: "Press Release",
        category: TemplateCategory::BusinessAndFinance,
        description: "Media-ready press release with dateline, inverted-pyramid lead, executive quote, and boilerplate.",
        format: "markdown",
        fields: &["headline", "city_date", "organization", "spokesperson", "media_contact"],
        content: "**FOR IMMEDIATE RELEASE**\n\n# {{headline}}\n\n**{{city_date}}** — {{organization}} today announced a major milestone addressing industry needs.\n\n> \"Insert concise executive quote articulating real-world impact,\" said {{spokesperson}}.\n\n## Key Highlights\n\n- Quantifiable customer or community benefit.\n- Availability date and access details.\n\n## About {{organization}}\n\nProvide concise organizational boilerplate.\n\n**Media Contact:** {{media_contact}}\n",
    },
    // --- Category 4: Career & Personal (4) ---
    DocumentTemplate {
        id: "academic-cv",
        name: "Academic CV",
        category: TemplateCategory::CareerAndPersonal,
        description: "Comprehensive curriculum vitae for faculty, postdoctoral, and fellowship applications.",
        format: "markdown",
        fields: &["full_name", "credentials", "email", "orcid", "institution"],
        content: "# {{full_name}}, {{credentials}}\n\n{{institution}} · {{email}} · ORCID: {{orcid}}\n\n## Education\n\n- **PhD in Computational Sciences**, University Name (Year)\n- **MSc / BSc Honours**, University Name (Year)\n\n## Peer-Reviewed Publications\n\n1. Author A, Author B. *Article Title*. Journal Name, Year.\n\n## Grants, Awards & Teaching\n\n- Competitive Fellowship Award (Year)\n- Graduate Teaching Assistant — Quantitative Methods\n",
    },
    DocumentTemplate {
        id: "industry-resume",
        name: "Industry Resume",
        category: TemplateCategory::CareerAndPersonal,
        description: "ATS-friendly single-column industry resume emphasizing quantified engineering and product outcomes.",
        format: "markdown",
        fields: &["full_name", "role_title", "email", "location", "portfolio_url"],
        content: "# {{full_name}}\n\n**{{role_title}}** · {{location}} · {{email}} · {{portfolio_url}}\n\n## Professional Summary\n\nResults-driven specialist delivering reliable systems, measurable latency reductions, and cross-functional impact.\n\n## Experience\n\n### Senior Engineer — Company Name (2023–Present)\n\n- Reduced processing time by 42% through zero-copy Rust pipeline refactoring.\n- Led quality governance across 12 production releases with zero Sev-1 incidents.\n\n## Core Skills\n\nRust, Python, SQL, Distributed Systems, Technical Writing, Automated Verification\n",
    },
    DocumentTemplate {
        id: "cover-letter",
        name: "Cover Letter",
        category: TemplateCategory::CareerAndPersonal,
        description: "Targeted application cover letter supporting batch FormCast Mail Merge across organizations.",
        format: "markdown",
        fields: &["applicant_name", "recipient_name", "company", "role_title", "date"],
        content: "{{date}}\n\nDear {{recipient_name}},\n\nI am writing to express my strong interest in the **{{role_title}}** position at **{{company}}**.\n\n{{#if referral}}I was encouraged to apply by {{referral}}, who highlighted your team's commitment to engineering rigour.{{/if}}\n\nMy background combines rigorous analytical design with production software delivery. I welcome the opportunity to discuss how my skills align with {{company}}'s goals.\n\nSincerely,  \n**{{applicant_name}}**\n",
    },
    DocumentTemplate {
        id: "reference-letter",
        name: "Reference Letter",
        category: TemplateCategory::CareerAndPersonal,
        description: "Formal academic or professional letter of recommendation with structured competency assessment.",
        format: "markdown",
        fields: &["referee_name", "referee_title", "candidate_name", "program_or_role", "date"],
        content: "{{date}}\n\n**Re: Letter of Recommendation for {{candidate_name}} ({{program_or_role}})**\n\nTo the Selection Committee,\n\nIt is my pleasure to strongly recommend **{{candidate_name}}** for **{{program_or_role}}**. Over our collaboration, {{candidate_name}} consistently demonstrated analytical independence, integrity, and exceptional communication skills.\n\nPlease contact me if further details would assist your evaluation.\n\nYours sincerely,  \n**{{referee_name}}**  \n{{referee_title}}\n",
    },
    // --- Category 5: Technical & Software (4) ---
    DocumentTemplate {
        id: "software-rfc",
        name: "Software RFC",
        category: TemplateCategory::TechnicalAndSoftware,
        description: "Engineering Request for Comments specifying architecture, trade-offs, security invariants, and rollout plan.",
        format: "markdown",
        fields: &["rfc_id", "title", "author", "status", "date"],
        content: "# RFC-{{rfc_id}}: {{title}}\n\n**Author:** {{author}} · **Status:** {{status}} · **Date:** {{date}}\n\n## 1. Motivation\n\nState concrete operational or architectural limitations motivating this design.\n\n## 2. Proposed Architecture\n\nDetail interfaces, data contracts, failure modes, and invariants.\n\n## 3. Alternatives Considered\n\n| Option | Complexity | Latency | Risk |\n| --- | --- | --- | --- |\n| Proposed | Medium | Low | Low |\n| Status Quo | Low | High | High |\n\n## 4. Security, Privacy & Rollout\n\nSpecify threat model, backward compatibility, and phased rollout checklist.\n",
    },
    DocumentTemplate {
        id: "api-spec",
        name: "API Spec",
        category: TemplateCategory::TechnicalAndSoftware,
        description: "REST / RPC API contract documentation covering authentication, endpoints, schemas, and error codes.",
        format: "markdown",
        fields: &["service_name", "api_version", "base_url", "maintainer"],
        content: "# {{service_name}} API Specification ({{api_version}})\n\n**Base URL:** `{{base_url}}` · **Maintainer:** {{maintainer}}\n\n## Authentication\n\nAll protected endpoints require a bearer token or mTLS client certificate.\n\n## Endpoints\n\n| Method | Path | Description | Auth |\n| --- | --- | --- | --- |\n| GET | `/v1/health` | Service readiness probe | Public |\n| POST | `/v1/jobs` | Submit idempotent processing job | Required |\n\n## Error Contract\n\nReturn structured JSON error bodies with deterministic machine-readable codes.\n",
    },
    DocumentTemplate {
        id: "security-audit",
        name: "Security Audit",
        category: TemplateCategory::TechnicalAndSoftware,
        description: "Application and infrastructure security assessment report with severity matrix and remediation plan.",
        format: "markdown",
        fields: &["target_system", "auditor", "audit_date", "scope"],
        content: "# Security Audit Report: {{target_system}}\n\n**Auditor:** {{auditor}}  \n**Date:** {{audit_date}}  \n**Scope:** {{scope}}\n\n## Findings Summary\n\n| ID | Severity | Component | Summary | Status |\n| --- | --- | --- | --- | --- |\n| SEC-01 | High | Parser | Enforce strict depth & allocation caps | Remediated |\n| SEC-02 | Medium | Archive IO | Block path traversal via canonical jail | Remediated |\n\n## Hardening Recommendations\n\nEnforce `#![forbid(unsafe_code)]`, verify-before-overwrite atomic writes, and offline deterministic builds.\n",
    },
    DocumentTemplate {
        id: "release-notes",
        name: "Release Notes",
        category: TemplateCategory::TechnicalAndSoftware,
        description: "Keep-a-Changelog compliant software release notes with highlights, breaking changes, and checksums.",
        format: "markdown",
        fields: &["product_name", "version", "release_date"],
        content: "# {{product_name}} v{{version}} Release Notes\n\n**Release Date:** {{release_date}}\n\n## Highlights\n\n- Added pure-Rust offline compilers and zero-dependency export engines.\n\n## Added\n\n- New features and CLI flags introduced in this release.\n\n## Fixed\n\n- Hardened edge-case parsers and memory bounds.\n\n## Checksums\n\nVerify release artifacts using published `SHA256SUMS.txt`.\n",
    },
    // --- Category 6: Publishing (2) ---
    DocumentTemplate {
        id: "ebook-frontmatter",
        name: "E-Book Frontmatter",
        category: TemplateCategory::Publishing,
        description: "EPUB 3 & print-on-demand book frontmatter including half-title, copyright colophon, ISBN, and dedication.",
        format: "markdown",
        fields: &["book_title", "subtitle", "author", "publisher", "isbn", "year"],
        content: "# {{book_title}}\n\n*{{subtitle}}*\n\n**{{author}}**\n\n---\n\n## Copyright\n\nCopyright © {{year}} {{author}}. All rights reserved.  \nPublished by {{publisher}}.  \nISBN: {{isbn}}\n\nNo part of this publication may be reproduced without written permission, except brief quotations for review.\n\n## Dedication\n\n{{#if dedication}}{{dedication}}{{else}}For curious readers everywhere.{{/if}}\n\n<!-- toc -->\n",
    },
    DocumentTemplate {
        id: "slide-deck",
        name: "Slide Deck",
        category: TemplateCategory::Publishing,
        description: "SlideCraft / Quarto-compatible presentation deck with YAML frontmatter, speaker notes, math, and 10 pt code.",
        format: "qmd",
        fields: &["title", "subtitle", "author", "institute", "date"],
        content: "---\ntitle: \"{{title}}\"\nsubtitle: \"{{subtitle}}\"\nauthor: \"{{author}}\"\ninstitute: \"{{institute}}\"\ndate: \"{{date}}\"\naspectratio: \"16:9\"\n---\n\n## Problem & Motivation\n\n- Frame the core challenge clearly.\n- Keep on-slide text crisp and visual.\n\n::: {.notes}\nIntroduce the research question and orient the audience to the talk structure.\n:::\n\n---\n\n## Key Results\n\n| Condition | Baseline | Improved |\n| --- | --- | --- |\n| Benchmark A | 0.85 | 0.95 |\n\nNote: Walk the audience through the quantitative jump shown in the table.\n",
    },
    // ========================================================================
    // Unified Superset Extensions (+18 Templates -> 50 Total)
    // ========================================================================
    // --- Journals & Academic (+10) ---
    DocumentTemplate {
        id: "ieee_transactions",
        name: "IEEE Transactions / Conference",
        category: TemplateCategory::AcademicAndThesis,
        description: "Two-column IEEEtran conference or transactions paper with IEEEkeywords, system model equation, and scaling table.",
        format: "latex",
        fields: &["title", "authors", "affiliation", "email", "keywords"],
        content: "\\documentclass[conference]{IEEEtran}\n\\usepackage[utf8]{inputenc}\n\\usepackage{amsmath,amsfonts,amssymb}\n\\usepackage{booktabs}\n\\usepackage{cite}\n\n\\title{{{title}}}\n\\author{\\IEEEauthorblockN{{{authors}}}\n\\IEEEauthorblockA{{{affiliation}}\\\\\nEmail: {{email}}{{#if funding}}\\\\Funding: {{funding}}{{/if}}}}\n\n\\begin{document}\n\\maketitle\n\n\\begin{abstract}\nSummarize the systems challenge, proposed architecture, and primary quantitative speedup achieved across evaluation workloads.\n\\end{abstract}\n\n\\begin{IEEEkeywords}\n{{keywords}}\n\\end{IEEEkeywords}\n\n\\section{Introduction}\nFrame the architectural bottleneck and enumerate concrete technical contributions.\n\n\\section{System Model}\n\\begin{equation}\nT = \\sum_{i=1}^{N} \\frac{C_i}{\\tau_i}\n\\end{equation}\n\n\\section{Experimental Evaluation}\n\\begin{table}[htbp]\n  \\centering\n  \\caption{Strong-Scaling Cluster Performance}\n  \\begin{tabular}{c c c c}\n    \\toprule\n    Nodes & Speedup & Efficiency (\\%) & Energy/Job (kJ) \\\\\n    \\midrule\n    8 & 7.6 & 95.0 & 1.82 \\\\\n    16 & 14.8 & 92.5 & 1.91 \\\\\n    32 & 28.6 & 89.4 & 2.04 \\\\\n    \\bottomrule\n  \\end{tabular}\n\\end{table}\n\n\\section{Conclusion}\nSummarize scaling guarantees and directions for future hardware integration.\n\n\\bibliographystyle{IEEEtran}\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "acm_sigconf",
        name: "ACM Conference Proceedings (SIGCONF)",
        category: TemplateCategory::AcademicAndThesis,
        description: "Two-column ACM acmart SIGCONF proceedings paper with structured affiliation, CCS concepts, and artifact evaluation notes.",
        format: "latex",
        fields: &["title", "author", "institution", "city", "country", "email", "keywords"],
        content: "\\documentclass[sigconf]{acmart}\n\\usepackage{booktabs}\n\\usepackage{amsmath,amssymb}\n\n\\title{{{title}}}\n\\author{{{author}}}\n\\affiliation{%\n  \\institution{{{institution}}}\n  \\city{{{city}}}\n  \\country{{{country}}}\n}\n\\email{{{email}}}\n\n\\begin{document}\n\n\\begin{abstract}\nState the problem context, core operator design, and bounded latency gains demonstrated in reproducible experiments.\n\\end{abstract}\n\n{{#if ccs_concept}}\\ccsdesc[500]{{{ccs_concept}}}\n{{/if}}\\keywords{{{keywords}}}\n\\maketitle\n\n\\section{Introduction}\nMotivate resource-bounded computation and summarize empirical contributions.\n\n\\section{Architecture}\nDetail invariants, memory bounds, and formal complexity guarantees.\n\n\\section{Evaluation}\n\\begin{table}[htbp]\n  \\centering\n  \\caption{Latency and Peak Memory Across Workloads}\n  \\begin{tabular}{l c c c}\n    \\toprule\n    Target & Peak RAM (MB) & P50 (ms) & P99 (ms) \\\\\n    \\midrule\n    Baseline & 42.1 & 4.8 & 12.4 \\\\\n    Proposed & 28.6 & 3.1 & 8.9 \\\\\n    \\bottomrule\n  \\end{tabular}\n\\end{table}\n\n\\section{Conclusion}\nSummarize artifact availability and practical impact.\n\n\\bibliographystyle{ACM-Reference-Format}\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "nature_springer",
        name: "Nature / Springer Scientific Article",
        category: TemplateCategory::AcademicAndThesis,
        description: "Springer Nature sn-jnl scientific manuscript with Results-before-Methods layout, keywords, and open data availability.",
        format: "latex",
        fields: &["short_title", "title", "first_author_given", "first_author_family", "email", "institution", "keywords"],
        content: "\\documentclass[sn-standardnature]{sn-jnl}\n\\usepackage{graphicx}\n\\usepackage{amsmath,amssymb,amsfonts}\n\\usepackage{booktabs}\n\n\\begin{document}\n\n\\title[{{short_title}}]{{{title}}}\n\\author*[1]{\\fnm{{{first_author_given}}} \\sur{{{first_author_family}}}}\\email{{{email}}}\n\\affil[1]{\\orgname{{{institution}}}}\n\n\\abstract{Provide a concise unreferenced summary of the scientific obstacle, experimental advance, primary quantitative effect size, and broader significance.}\n\n\\keywords{{{keywords}}}\n\n\\maketitle\n\n\\section{Introduction}\nPresent the broad interdisciplinary motivation and central discovery.\n\n\\section{Results}\nReport primary quantitative observations, statistical intervals, and mechanistic comparisons.\n\n\\section{Discussion}\nInterpret underlying mechanisms, compare with prior evidence, and clarify experimental limitations.\n\n\\section{Methods}\nDetail fabrication, cohort/assay protocols, analytical models, and statistical tests.\n\n\\section{Data Availability}\n{{#if data_repository}}Datasets and reproducible code are deposited at {{data_repository}}.{{else}}All processed data and analysis scripts are available in an open institutional repository upon publication.{{/if}}\n\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "springer_lncs",
        name: "Springer LNCS (Lecture Notes in Computer Science)",
        category: TemplateCategory::AcademicAndThesis,
        description: "Springer llncs proceedings format with running headers, abstract keywords, booktabs results, and splncs04 bibliography.",
        format: "latex",
        fields: &["title", "running_title", "authors", "running_authors", "institute", "keywords"],
        content: "\\documentclass[runningheads]{llncs}\n\\usepackage{graphicx}\n\\usepackage{amsmath,amssymb}\n\\usepackage{booktabs}\n\n\\begin{document}\n\n\\title{{{title}}}\n\\titlerunning{{{running_title}}}\n\\author{{{authors}}}\n\\authorrunning{{{running_authors}}}\n\\institute{{{institute}}}\n\n\\maketitle\n\n\\begin{abstract}\nSummarize the theoretical or algorithmic problem, proposed formulation, and calibration or accuracy gains.\n\\keywords{{{keywords}}}\n\\end{abstract}\n\n\\section{Introduction}\nEstablish motivation, related work context, and key contributions.\n\n\\section{Methodology}\nFormalize the mathematical model and algorithmic complexity.\n\n\\section{Experimental Results}\n\\begin{table}[htbp]\n  \\centering\n  \\caption{Benchmark Accuracy and Calibration Summary}\n  \\begin{tabular}{l c c c}\n    \\toprule\n    Method & Metric A & Metric B & ECE (\\%) \\\\\n    \\midrule\n    Baseline & 0.412 & 0.684 & 9.8 \\\\\n    Proposed & 0.427 & 0.701 & 5.8 \\\\\n    \\bottomrule\n  \\end{tabular}\n\\end{table}\n\n\\section{Conclusion}\n{{#if grant_ack}}Supported by {{grant_ack}}. {{/if}}Conclude with open questions and future extensions.\n\n\\bibliographystyle{splncs04}\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "apa7_manuscript",
        name: "APA 7th Edition Manuscript",
        category: TemplateCategory::AcademicAndThesis,
        description: "APA 7th Edition social and behavioral science manuscript with running head, author note, Method/Results/Discussion, and APA table.",
        format: "latex",
        fields: &["title", "short_title", "author", "affiliation", "email", "keywords"],
        content: "\\documentclass[man,12pt]{apa7}\n\\usepackage[utf8]{inputenc}\n\\usepackage{booktabs}\n\\usepackage{amsmath}\n\\usepackage{threeparttable}\n\n\\title{{{title}}}\n\\shorttitle{{{short_title}}}\n\\author{{{author}}}\n\\affiliation{{{affiliation}}}\n\\authornote{Correspondence concerning this article should be addressed to {{author}} ({{email}}).{{#if preregistration_id}} Preregistration ID: {{preregistration_id}}.{{/if}} No conflicts of interest to disclose.}\n\n\\abstract{Summarize theoretical motivation, participant sample, experimental design, effect sizes with 95\\% confidence intervals, and implications.}\n\n\\keywords{{{keywords}}}\n\n\\begin{document}\n\\maketitle\n\n\\section{Introduction}\nSynthesize prior behavioral literature and state explicit preregistered hypotheses.\n\n\\section{Method}\n\\subsection{Participants}\nReport recruitment criteria, total sample size, demographic summary, and ethics approval.\n\n\\subsection{Materials and Procedure}\nDescribe tasks, validated instruments, and analytic plan.\n\n\\section{Results}\nReport descriptive statistics, inferential tests, and exact effect sizes.\n\n\\section{Discussion}\nDiscuss theoretical implications, constraints on generality, and practical relevance.\n\n\\bibliographystyle{apacite}\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "elsevier_article",
        name: "Elsevier Journal Article (elsarticle)",
        category: TemplateCategory::AcademicAndThesis,
        description: "Elsevier elsarticle manuscript with structured frontmatter, CRediT authorship, competing-interest declaration, and data availability.",
        format: "latex",
        fields: &["journal", "title", "author", "email", "institution", "country", "keywords"],
        content: "\\documentclass[preprint,12pt]{elsarticle}\n\\usepackage[utf8]{inputenc}\n\\usepackage{amsmath,amssymb}\n\\usepackage{booktabs}\n\\usepackage{hyperref}\n\n\\journal{{{journal}}}\n\n\\begin{document}\n\n\\begin{frontmatter}\n\\title{{{title}}}\n\\author[inst1]{{{author}}\\corref{cor1}}\n\\cortext[cor1]{Corresponding author. Email: {{email}}}\n\\affiliation[inst1]{organization={{{institution}}}, country={{{country}}}}\n\n\\begin{abstract}\nState the engineering or scientific problem, methodological innovation, primary empirical metrics, and translational impact.\n\\end{abstract}\n\n\\begin{keyword}\n{{keywords}}\n\\end{keyword}\n\\end{frontmatter}\n\n\\section{Introduction}\nMotivate the study and define explicit research objectives.\n\n\\section{Material and Methods}\nDocument datasets, modeling equations, validation splits, and statistical safeguards.\n\n\\section{Results}\nPresent comparative benchmark tables and sensitivity analyses.\n\n\\section{Discussion and Conclusions}\nInterpret mechanisms, note limitations, and summarize key takeaways.\n\n\\section*{CRediT Authorship Contribution Statement}\n\\textbf{{{author}}}: Conceptualization, Methodology, Software, Formal analysis, Writing -- original draft.\n\n\\section*{Declaration of Competing Interest}\nThe authors declare no competing financial interests.{{#if funding_statement}} Funding: {{funding_statement}}.{{/if}}\n\n\\bibliographystyle{elsarticle-num}\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "plos_article",
        name: "PLOS ONE / PLOS Biology Article",
        category: TemplateCategory::AcademicAndThesis,
        description: "Open-access biomedical PLOS manuscript with Author Summary, structured IMRaD sections, ethics statement, and data availability.",
        format: "markdown",
        fields: &["title", "short_title", "authors", "affiliations", "correspondence", "keywords"],
        content: "# {{title}}\n\n**Short Title:** {{short_title}}  \n**Authors:** {{authors}}  \n**Affiliations:** {{affiliations}}  \n**Correspondence:** {{correspondence}}  \n**Keywords:** {{keywords}}\n\n## Abstract\n\nProvide a concise single-paragraph abstract (<= 300 words) stating background, methodology, principal quantitative findings, and conclusions.\n\n## Author Summary\n\nExplain in plain, non-specialist English why this study was conducted, what the researchers found, and why it matters.\n\n## Introduction\n\nEstablish the open scientific question and explicit study hypotheses.\n\n## Materials and Methods\n\n### Study Design & Ethics\n\n{{#if ethics_statement}}{{ethics_statement}}{{else}}Institutional ethics review and written informed consent were obtained prior to data collection.{{/if}}\n\n### Statistical & Computational Analysis\n\nDocument reproducible software versions, cohort denominators, and multiple-testing corrections.\n\n## Results\n\n| Cohort / Arm | Sample Size (n) | Primary Metric | 95% CI |\n| --- | :---: | :---: | :---: |\n| Reference | 200 | 0.81 | 0.76–0.86 |\n| Proposed | 200 | 0.93 | 0.89–0.96 |\n\n## Discussion\n\nContextualize empirical findings, address confounders, and outline translational scope.\n\n## Data Availability Statement\n\nAll summary data and reproducible code required to replicate findings are deposited in open repositories.\n",
    },
    DocumentTemplate {
        id: "oxford_bioinformatics",
        name: "Oxford Bioinformatics (Original Paper / Application Note)",
        category: TemplateCategory::AcademicAndThesis,
        description: "Oxford Bioinformatics structured manuscript with Motivation/Results/Availability/Contact abstract, complexity analysis, and benchmark table.",
        format: "latex",
        fields: &["title", "running_title", "authors", "affiliation", "email", "repository_url"],
        content: "\\documentclass[10pt,twocolumn]{article}\n\\usepackage[utf8]{inputenc}\n\\usepackage[margin=0.75in]{geometry}\n\\usepackage{amsmath,amssymb}\n\\usepackage{booktabs}\n\\usepackage{hyperref}\n\n\\title{{{title}}}\n\\author{{{authors}}\\\\\\small {{affiliation}} \\\\ \\small Contact: {{email}}}\n\\date{}\n\n\\begin{document}\n\\maketitle\n\n\\begin{abstract}\n\\noindent\\textbf{Motivation:} State the computational biology or bioinformatics bottleneck addressed.\\\\\n\\textbf{Results:} Summarize exact precision, recall, F1, runtime, and memory improvements over baselines.\\\\\n\\textbf{Availability and implementation:} Source code and containerized workflows are freely available under an open-source license at {{repository_url}}.\\\\\n\\textbf{Contact:} {{email}}{{#if supplementary_note}}\\\\\\textbf{Supplementary information:} {{supplementary_note}}{{/if}}\n\\end{abstract}\n\n\\section{Introduction}\nRunning head: {{running_title}}. Frame algorithmic limitations in existing genomic or computational tools.\n\n\\section{System and Methods}\nSpecify data structures, statistical models, calibration safeguards, and containerized execution.\n\n\\section{Implementation and Benchmarks}\n\\begin{table}[htbp]\n  \\centering\n  \\caption{Benchmark Precision, Recall, F1, and Peak Memory}\n  \\begin{tabular}{l c c c c}\n    \\toprule\n    Tool & Precision & Recall & F1 & Peak RAM (GB) \\\\\n    \\midrule\n    Baseline & 0.842 & 0.791 & 0.816 & 14.2 \\\\\n    Proposed & 0.938 & 0.914 & 0.926 & 6.4 \\\\\n    \\bottomrule\n  \\end{tabular}\n\\end{table}\n\n\\section{Discussion}\nDiscuss cross-cohort generalization, edge cases, and clinical or research usability.\n\n\\bibliographystyle{plain}\n\\bibliography{references}\n\\end{document}\n",
    },
    DocumentTemplate {
        id: "cell_press_ajhg",
        name: "Cell Press / AJHG (Human Genetics)",
        category: TemplateCategory::AcademicAndThesis,
        description: "Cell Press / AJHG human genetics manuscript with eTOC blurb, structured Summary, Subjects and Methods, Web Resources, and Data Availability.",
        format: "markdown",
        fields: &["title", "authors", "affiliation", "correspondence", "keywords"],
        content: "# {{title}}\n\n**Authors:** {{authors}}  \n**Affiliation:** {{affiliation}}  \n**Correspondence:** {{correspondence}}  \n**Keywords:** {{keywords}}\n\n## eTOC Blurb\n\nProvide a concise 40–50 word third-person summary highlighting the core genetic or methodological advance for broad readers.\n\n## Summary\n\nWrite a single cohesive paragraph (<= 250 words) integrating clinical or biological context, analytical methodology, validated findings across cohorts, and diagnostic significance.\n\n## Introduction\n\nFrame the human genetics knowledge gap, population diversity considerations, and specific study aims.\n\n## Subjects and Methods\n\n### Cohort Governance & Ethics\n\nDescribe institutional ethics oversight, participant consent, de-identification protocols, and data-sovereignty safeguards.\n\n### Analytical & Statistical Pipeline\n\nSpecify variant calling, quality-control thresholds, cross-validation isolation, and orthogonal validation procedures.\n\n## Results\n\n| Stratum | Evaluable Calls | Sensitivity (%) | PPV (%) | F1 Score |\n| --- | :---: | :---: | :---: | :---: |\n| Discovery Cohort | 1,240 | 92.4 | 94.1 | 0.932 |\n| Validation Cohort | 680 | 90.8 | 93.5 | 0.921 |\n\n## Discussion\n\nInterpret biological and clinical implications, ancestry transferability, and methodological boundaries.\n\n## Data and Code Availability\n\nState controlled-access repository terms, open-source software version, and container provenance.\n\n{{#if web_resources}}## Web Resources\n\n{{web_resources}}\n{{/if}}",
    },
    DocumentTemplate {
        id: "neurips_icml",
        name: "NeurIPS / ICML Machine Learning Paper",
        category: TemplateCategory::AcademicAndThesis,
        description: "Machine learning conference manuscript with formal optimization objective, ablation table, reproducibility checklist, and broader-impact statement.",
        format: "latex",
        fields: &["title", "authors", "affiliation", "email", "code_url"],
        content: "\\documentclass[10pt]{article}\n\\usepackage[utf8]{inputenc}\n\\usepackage[margin=1in]{geometry}\n\\usepackage{amsmath,amssymb,amsthm}\n\\usepackage{booktabs}\n\\usepackage{hyperref}\n\n\\title{{{title}}}\n\\author{{{authors}}\\\\{{affiliation}}\\\\{{email}}}\n\\date{}\n\n\\begin{document}\n\\maketitle\n\n\\begin{abstract}\nState the learning-theoretic or empirical bottleneck, proposed algorithm, theoretical or calibration guarantee, and benchmark uplift. Code: {{code_url}}.\n\\end{abstract}\n\n\\section{Introduction}\nMotivate generalization under distribution shift and summarize main empirical and theoretical contributions.\n\n\\section{Method}\n\\begin{equation}\n\\min_{\\theta} \\; \\mathbb{E}_{(x,y) \\sim \\mathcal{D}} \\left[ \\ell(f_{\\theta}(x), y) \\right] + \\lambda \\Omega(\\theta)\n\\end{equation}\n\n\\section{Experiments and Ablations}\n\\begin{table}[htbp]\n  \\centering\n  \\caption{Main Results and Ablation Study (Mean $\\pm$ SD across 5 Seeds)}\n  \\begin{tabular}{l c c c}\n    \\toprule\n    Model Variant & AUROC & Brier Score & ECE \\\\\n    \\midrule\n    Baseline & $0.884 \\pm 0.006$ & $0.118 \\pm 0.004$ & $0.062$ \\\\\n    Full Method & $0.941 \\pm 0.004$ & $0.071 \\pm 0.003$ & $0.021$ \\\\\n    \\bottomrule\n  \\end{tabular}\n\\end{table}\n\n\\section{Limitations and Reproducibility}\nReport compute budget, random seeds, dataset leakage guards, and failure modes.{{#if ethics_impact}} \\textbf{Broader Impact:} {{ethics_impact}}{{/if}}\n\n\\bibliographystyle{plain}\n\\bibliography{references}\n\\end{document}\n",
    },
    // --- Fiction & Creative (+3) ---
    DocumentTemplate {
        id: "novella_manuscript",
        name: "Novella Manuscript",
        category: TemplateCategory::FictionAndNarrative,
        description: "Focused 17,500–40,000 word novella manuscript scaffold structured around a tight single-POV central dramatic question.",
        format: "markdown",
        fields: &["title", "author", "genre", "target_words"],
        content: "# {{title}}\n\n*A {{genre}} Novella by {{author}}*  \n{{#if series_name}}*Series:* {{series_name}} · {{/if}}Target Length: {{target_words}} words\n\n---\n\n## Part I: The Inciting Fracture\n\n### Chapter 1\n\nEstablish the protagonist's closed world, pressing desire, and immediate disruption within the first 1,500 words.\n\n## Part II: Escalation & Midpoint Reversal\n\n### Chapter 2\n\nTighten the single central conflict without subplot bloat; raise personal stakes at the midpoint.\n\n## Part III: Climax & Resonant Afterimage\n\n### Chapter 3\n\nForce an irreversible choice that resolves both external plot and internal arc.\n",
    },
    DocumentTemplate {
        id: "two_act_stageplay",
        name: "Two-Act Stageplay Script",
        category: TemplateCategory::FictionAndNarrative,
        description: "Theatrical two-act stageplay template with dramatis personae, stage directions, dialogue cues, and act-break curtain notes.",
        format: "markdown",
        fields: &["title", "playwright", "setting_place", "setting_time", "draft_version"],
        content: "# {{title}}\n\n**A Play in Two Acts**  \n**By:** {{playwright}} · **Draft:** {{draft_version}}\n\n## Dramatis Personae\n\n- **CLARA** (late 30s) — Archivist with an eye for what was erased.\n- **TOMAS** (40s) — Municipal engineer guarding an inconvenient ledger.\n\n## Setting\n\n**Place:** {{setting_place}}  \n**Time:** {{setting_time}}\n\n---\n\n## ACT I\n\n### SCENE 1\n\n*[Lights rise slowly on a rain-streaked reading room. Stage left, a wooden cabinet stands half-open. CLARA enters carrying a brass lamp.]*\n\n**CLARA**  \n*(setting the lamp down)*  \nYou locked the outer gate ten minutes early.\n\n**TOMAS**  \n*(from the doorway, coat still dripping)*  \nStorm warning. Nobody reads blueprints in a blackout.\n\n*[A distant thunderclap. Curtain falls on Act I.]*\n\n{{#if intermission_note}}*Intermission Note:* {{intermission_note}}\n\n{{/if}}---\n\n## ACT II\n\n### SCENE 1\n\n*[Dawn light cuts across stage right. The ledger lies open between them.]*\n",
    },
    DocumentTemplate {
        id: "poetry_anthology",
        name: "Poetry Collection & Verse Anthology",
        category: TemplateCategory::FictionAndNarrative,
        description: "Structured poetry chapbook or full-length verse anthology with epigraph, thematic sections, stanzaic spacing, and form notes.",
        format: "markdown",
        fields: &["collection_title", "poet_name", "section_one_title", "year"],
        content: "# {{collection_title}}\n\n*Poems by {{poet_name}}* ({{year}})\n\n{{#if epigraph}}> *{{epigraph}}*\n\n{{/if}}---\n\n## Section I: {{section_one_title}}\n\n### 1. First Light Over Quarry Stone\n\nCold silver gathers on the quarry rim,  \nwhere rainwater remembers every seam;  \na heron lifts its shadow from the brim  \nand folds the quiet morning into steam.\n\nNo ledger counts the salt along the reed,  \nno bell announces how the hillside wakes—  \nonly a bright and unannounced new seed  \npushing through frost until the granite breaks.\n\n---\n\n## Notes on Form & Sequence\n\nDocument stanza architecture, metrical variations, and thematic echoes across sections.\n",
    },
    // --- Non-Fiction & Books (+4: 2 Publishing + 2 BusinessAndFinance) ---
    DocumentTemplate {
        id: "nonfiction_book",
        name: "Non-Fiction Trade / Academic Book",
        category: TemplateCategory::Publishing,
        description: "Full-length non-fiction book manuscript with optional foreword, part structure, chapter takeaways, and endnotes.",
        format: "markdown",
        fields: &["title", "subtitle", "author", "publisher", "year"],
        content: "# {{title}}\n\n### {{subtitle}}\n\n**Author:** {{author}}  \n**Publisher:** {{publisher}} ({{year}})\n\n{{#if foreword_author}}## Foreword\n\n*By {{foreword_author}}*\n\nFrame the timely relevance of this volume for readers and practitioners.\n\n{{/if}}## Introduction: The Core Thesis\n\nState the unifying question, empirical evidence base, and roadmap of the book.\n\n## Part I: Foundations\n\n### Chapter 1: Framing the Problem\n\nOpen with a concrete historical or contemporary case, then extract generalizable principles.\n\n> **Key Takeaway:** Distill the chapter's actionable insight into two crisp sentences.\n\n## Part II: Evidence & Practice\n\n### Chapter 2: Empirical Turning Points\n\n| Case | Baseline Constraint | Intervention | Verified Outcome |\n| --- | --- | --- | --- |\n| Case A | High latency | Local-first design | 3.2x faster delivery |\n\n## Notes & Further Reading\n\nCompile chapter-indexed citations and primary archival references.\n",
    },
    DocumentTemplate {
        id: "memoir_biography",
        name: "Memoir & Biography Manuscript",
        category: TemplateCategory::Publishing,
        description: "Life-writing manuscript combining chronological eras, vivid scene-grounded reflection, and archival source provenance.",
        format: "markdown",
        fields: &["title", "subtitle", "author", "era_span", "location"],
        content: "# {{title}}\n\n*{{subtitle}}*  \n**By {{author}}** · Era: {{era_span}} · Primary Setting: {{location}}\n\n{{#if epigraph}}> *{{epigraph}}*\n\n{{/if}}## Prologue\n\nAnchor the reader in a pivotal lived moment that crystallizes the memoir's central emotional and historical question.\n\n## Chapter 1: Origins ({{era_span}})\n\nBalance concrete sensory scene work with retrospective clarity; let lived dialogue and place carry thematic weight.\n\n## Chapter 2: Turning Point\n\nTrace the tension between private conviction and external historical currents.\n\n## Author's Note on Memory & Archival Sources\n\nDocument diaries, interviews, public archives, and any privacy anonymizations used to protect living individuals.\n",
    },
    DocumentTemplate {
        id: "policy_brief",
        name: "Evidence-Based Policy Brief",
        category: TemplateCategory::BusinessAndFinance,
        description: "Decision-ready 2–4 page policy brief with inverted-pyramid key takeaways, policy options matrix, cost-benefit table, and implementation roadmap.",
        format: "markdown",
        fields: &["brief_title", "brief_number", "authors", "organization", "date", "target_audience"],
        content: "# Policy Brief {{brief_number}}: {{brief_title}}\n\n**Authors:** {{authors}}  \n**Organization:** {{organization}} · **Date:** {{date}}  \n**Target Audience:** {{target_audience}}{{#if jurisdiction}} · **Jurisdiction:** {{jurisdiction}}{{/if}}\n\n## Key Takeaways\n\n- **Urgency:** Quantify the concrete policy gap and cost of inaction.\n- **Evidence:** Cite the strongest comparative or empirical finding.\n- **Action:** Recommend the highest-feasibility policy option with clear ownership.\n\n## 1. Policy Context & Problem Statement\n\nSummarize current regulatory or service-delivery bottlenecks in plain executive language.\n\n## 2. Policy Options Comparison\n\n| Option | Fiscal Cost | Implementation Horizon | Equity Impact | Feasibility |\n| --- | :---: | :---: | :---: | :---: |\n| Option A: Status Quo | Low | Immediate | Negative | High |\n| Option B: Targeted Reform | Medium | 12 Months | High | High |\n| Option C: Full Overhaul | High | 36 Months | High | Medium |\n\n## 3. Actionable Recommendations\n\n1. **Immediate (0–6 months):** Adopt standardized reporting and pilot governance.\n2. **Medium-term (6–18 months):** Scale funding tied to audited outcome KPIs.\n",
    },
    DocumentTemplate {
        id: "case_study_report",
        name: "Empirical Case Study Report",
        category: TemplateCategory::BusinessAndFinance,
        description: "Structured applied case study documenting context, diagnostic findings, intervention design, quantified outcomes, and lessons learned.",
        format: "markdown",
        fields: &["study_title", "subject_org", "analyst", "period", "sector"],
        content: "# Empirical Case Study: {{study_title}}\n\n**Subject Organization:** {{subject_org}} ({{sector}})  \n**Analyst:** {{analyst}} · **Study Period:** {{period}}\n\n{{#if confidential_notice}}> **Distribution Notice:** {{confidential_notice}}\n\n{{/if}}## 1. Executive Overview\n\nSummarize the initial operational challenge, intervention executed, and verified quantitative impact.\n\n## 2. Baseline Diagnostic\n\nDocument root causes, baseline bottlenecks, and stakeholder constraints prior to intervention.\n\n## 3. Intervention & Quantitative Outcomes\n\n| KPI | Baseline | Post-Intervention | Net Change |\n| --- | :---: | :---: | :---: |\n| Turnaround Time (days) | 14.0 | 4.5 | -67.9% |\n| Error Rate (%) | 6.2 | 0.9 | -5.3 pp |\n\n## 4. Lessons Learned & Transferability\n\nIdentify conditions required to replicate outcomes across comparable organizations.\n",
    },
    // --- Career & Comms (+1) ---
    DocumentTemplate {
        id: "motivation_letter",
        name: "Letter of Motivation / Statement of Purpose",
        category: TemplateCategory::CareerAndPersonal,
        description: "Structured graduate admission, fellowship, or funding motivation letter linking academic record, research trajectory, and program fit.",
        format: "markdown",
        fields: &["applicant_name", "program_name", "institution", "department", "intake_term", "date"],
        content: "{{date}}\n\n**Statement of Purpose — {{program_name}} ({{intake_term}})**  \n**Institution:** {{institution}}, {{department}}{{#if scholarship_code}} · **Fellowship Ref:** {{scholarship_code}}{{/if}}\n\nDear Admissions and Selection Committee,\n\nI am applying for the **{{program_name}}** in the {{department}} at **{{institution}}** for {{intake_term}}. My academic training and applied research have prepared me to contribute rigorous empirical work from day one.\n\n## Academic Preparation & Quantified Achievements\n\nSummarize core coursework, independent research outputs, technical methods, and verifiable milestones.\n\n## Research Alignment & Program Fit\n\n{{#if advisor_name}}In particular, the research focus of **{{advisor_name}}** aligns directly with my proposed trajectory. {{/if}}Articulate concrete methodological questions you aim to investigate and why {{institution}} provides the ideal scholarly environment.\n\n## Long-Term Impact\n\nConnect this training to measurable scientific, clinical, or societal contributions.\n\nSincerely,  \n**{{applicant_name}}**\n",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn formcast_provides_50_unique_commercially_safe_templates_across_6_categories() {
        let all = list_templates();
        assert_eq!(all.len(), 50);

        let catalog = templates_catalog_json();
        assert_eq!(
            catalog.get("total_templates").and_then(JsonValue::as_f64),
            Some(50.0)
        );

        let mut ids = HashSet::new();
        for t in all {
            assert!(ids.insert(t.id), "duplicate template id '{}'", t.id);
            assert!(!t.name.is_empty());
            assert!(!t.description.is_empty());
            assert!(!t.content.is_empty());
            assert!(
                !t.fields.is_empty(),
                "template '{}' has no merge fields",
                t.id
            );
            assert!(get_template(t.id).is_some());
            // Guarantee zero private cohort identifiers
            let banned = [
                ["EG", "AF"].concat(),
                ["EG", "AN"].concat(),
                ["D3", "S"].concat(),
            ];
            for tok in &banned {
                assert!(
                    !t.content.contains(tok.as_str()),
                    "template '{}' contains disallowed identifier",
                    t.id
                );
            }
        }

        // Verify all 18 superset template IDs are present
        const SUPERSET_18: [&str; 18] = [
            "ieee_transactions",
            "acm_sigconf",
            "nature_springer",
            "springer_lncs",
            "apa7_manuscript",
            "elsevier_article",
            "plos_article",
            "oxford_bioinformatics",
            "cell_press_ajhg",
            "neurips_icml",
            "novella_manuscript",
            "two_act_stageplay",
            "poetry_anthology",
            "nonfiction_book",
            "memoir_biography",
            "policy_brief",
            "case_study_report",
            "motivation_letter",
        ];
        for id in SUPERSET_18 {
            assert!(
                get_template(id).is_some(),
                "expected unified superset template '{id}'"
            );
        }

        // Verify exact category counts summing to 50
        assert_eq!(
            list_templates_by_category(TemplateCategory::AcademicAndThesis).len(),
            18
        );
        assert_eq!(
            list_templates_by_category(TemplateCategory::FictionAndNarrative).len(),
            9
        );
        assert_eq!(
            list_templates_by_category(TemplateCategory::BusinessAndFinance).len(),
            10
        );
        assert_eq!(
            list_templates_by_category(TemplateCategory::CareerAndPersonal).len(),
            5
        );
        assert_eq!(
            list_templates_by_category(TemplateCategory::TechnicalAndSoftware).len(),
            4
        );
        assert_eq!(
            list_templates_by_category(TemplateCategory::Publishing).len(),
            4
        );
    }

    #[test]
    fn all_50_formcast_templates_complete_clean_strict_mail_merge_round_trip() {
        for t in list_templates() {
            let mut rec = BTreeMap::new();
            for &field in t.fields {
                rec.insert(
                    field.to_string(),
                    JsonValue::String(format!("Sample_{field}_A&B_100%")),
                );
            }
            let json_payload = JsonValue::Array(vec![JsonValue::Object(rec)]).to_compact_string();
            let output_format = if t.format == "latex" {
                MailMergeFormat::Latex
            } else {
                MailMergeFormat::Markdown
            };
            let rep = run_mail_merge(
                t.content,
                &json_payload,
                &MailMergeOptions {
                    output_format,
                    data_format: MailMergeDataFormat::Json,
                    strict_missing_fields: true,
                    ..MailMergeOptions::default()
                },
            )
            .unwrap_or_else(|e| panic!("strict mail merge failed for template '{}': {e}", t.id));

            assert_eq!(rep.records_processed, 1, "template '{}'", t.id);
            assert!(
                rep.total_substitutions >= t.fields.len(),
                "template '{}' substituted {} < {} declared fields",
                t.id,
                rep.total_substitutions,
                t.fields.len()
            );
            assert!(
                rep.missing_field_diagnostics.is_empty(),
                "template '{}' had missing fields: {:?}",
                t.id,
                rep.missing_field_diagnostics
            );
            let rendered = rep.outputs[0].rendered_text.as_deref().unwrap();
            assert!(
                !rendered.contains("{{")
                    && !rendered.contains("{{#if")
                    && !rendered.contains("{{/if"),
                "template '{}' left unresolved merge markers in rendered output",
                t.id
            );
            if t.format != "latex" {
                assert!(
                    !rendered.contains("}}"),
                    "non-LaTeX template '{}' left stray closing merge marker '}}}}'",
                    t.id
                );
            }
            let esc_ctx = if t.format == "latex" {
                MailMergeEscapeContext::Latex
            } else {
                MailMergeEscapeContext::Markdown
            };
            for &field in t.fields {
                let expected = escape_merge_value(&format!("Sample_{field}_A&B_100%"), esc_ctx);
                assert!(
                    rendered.contains(&expected),
                    "template '{}' rendered output missing substituted value for field '{}'",
                    t.id,
                    field
                );
            }
            if t.format == "latex" {
                assert!(
                    rendered.contains(r"\&") && rendered.contains(r"\%"),
                    "LaTeX template '{}' did not escape special merge characters",
                    t.id
                );
            }
        }

        // Also verify optional {{#if}} conditional blocks toggle cleanly on new LaTeX & Markdown templates
        let ieee = get_template("ieee_transactions").unwrap();
        let ieee_json = r#"[{"title":"Edge Consensus","authors":"A. Smith","affiliation":"Tech Univ","email":"a@example.org","keywords":"Edge, Consensus","funding":"Grant 2026"}]"#;
        let ieee_rep = run_mail_merge(
            ieee.content,
            ieee_json,
            &MailMergeOptions {
                output_format: MailMergeFormat::Latex,
                data_format: MailMergeDataFormat::Json,
                strict_missing_fields: true,
                ..MailMergeOptions::default()
            },
        )
        .unwrap();
        let ieee_tex = ieee_rep.outputs[0].rendered_text.as_deref().unwrap();
        assert!(ieee_tex.contains("\\title{Edge Consensus}"));
        assert!(ieee_tex.contains("Funding: Grant 2026"));

        let policy = get_template("policy_brief").unwrap();
        let policy_json = r#"[{"brief_title":"Open Diagnostics","brief_number":"PB-2026-04","authors":"N. Osei","organization":"Policy Lab","date":"2026-08-01","target_audience":"Health Ministries","jurisdiction":"Regional"}]"#;
        let policy_rep = run_mail_merge(
            policy.content,
            policy_json,
            &MailMergeOptions {
                output_format: MailMergeFormat::Docx,
                data_format: MailMergeDataFormat::Json,
                strict_missing_fields: true,
                ..MailMergeOptions::default()
            },
        )
        .unwrap();
        crate::validate_xml_archive_bytes(&policy_rep.outputs[0].rendered_bytes).unwrap();
    }

    #[test]
    fn mail_merge_handles_csv_tsv_json_conditionals_context_escaping_and_docx_batch() {
        let csv_data = "id,name,vip,amount\nINV-01,\"Alice & Co <script>\",true,1200\nINV-02,\"Bob_100% \\write18\",false,850\n";
        let md_tpl = "# Hello {{name}}\n\nAmount: {{amount}} {{missing_col}}\n\n{{#if vip}}Priority Partner!{{else}}Standard Account{{/if}}\n";

        // 1. Markdown batch merge + missing-field diagnostics
        let rep_md = run_mail_merge(
            md_tpl,
            csv_data,
            &MailMergeOptions {
                output_format: MailMergeFormat::Markdown,
                data_format: MailMergeDataFormat::Csv,
                filename_pattern: Some("notice_{{id}}".into()),
                ..MailMergeOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rep_md.records_processed, 2);
        assert_eq!(rep_md.outputs[0].suggested_filename, "notice_INV-01.md");
        assert!(rep_md.outputs[0]
            .rendered_text
            .as_deref()
            .unwrap()
            .contains("&lt;script&gt;"));
        assert!(rep_md.outputs[0]
            .rendered_text
            .as_deref()
            .unwrap()
            .contains("Priority Partner!"));
        assert!(rep_md.outputs[1]
            .rendered_text
            .as_deref()
            .unwrap()
            .contains("Standard Account"));
        assert_eq!(rep_md.missing_field_diagnostics.len(), 2);

        // 2. HTML context-aware escaping on raw HTML template
        let html_tpl =
            "<html><body><p>Client: {{name}}</p>{{#if vip}}<span>VIP</span>{{/if}}</body></html>";
        let rep_html = run_mail_merge(
            html_tpl,
            csv_data,
            &MailMergeOptions {
                output_format: MailMergeFormat::Html,
                data_format: MailMergeDataFormat::Auto,
                ..MailMergeOptions::default()
            },
        )
        .unwrap();
        let h0 = rep_html.outputs[0].rendered_text.as_deref().unwrap();
        assert!(h0.contains("Alice &amp; Co &lt;script&gt;"));
        assert!(!h0.contains("<script>"));

        // 3. LaTeX context-aware escaping on raw LaTeX template
        let tex_tpl = "\\documentclass{article}\\begin{document}\\section{{{name}}}\\end{document}";
        let rep_tex = run_mail_merge(
            tex_tpl,
            csv_data,
            &MailMergeOptions {
                output_format: MailMergeFormat::Latex,
                data_format: MailMergeDataFormat::Csv,
                ..MailMergeOptions::default()
            },
        )
        .unwrap();
        let t1 = rep_tex.outputs[1].rendered_text.as_deref().unwrap();
        assert!(t1.contains(r"Bob\_100\% \textbackslash{}write18"));

        // 4. JSON records + XML escaping + batch verified .docx output
        let json_data = r#"[
            {"invoice_number": "2026-101", "issue_date": "2026-07-01", "due_date": "2026-07-31", "vendor_name": "Acme & Sons", "client_name": "Globex Corp", "item_description": "Consulting <Phase 1>", "amount": 5000, "currency": "USD", "notes": "Net 30"},
            {"invoice_number": "2026-102", "issue_date": "2026-07-02", "due_date": "2026-08-01", "vendor_name": "Acme & Sons", "client_name": "Initech", "item_description": "Audit", "amount": 3200, "currency": "USD"}
        ]"#;
        let invoice_tpl = get_template("invoice").unwrap().content;
        let rep_docx = run_mail_merge(
            invoice_tpl,
            json_data,
            &MailMergeOptions {
                output_format: MailMergeFormat::Docx,
                data_format: MailMergeDataFormat::Json,
                filename_pattern: Some("invoice_{{invoice_number}}".into()),
                ..MailMergeOptions::default()
            },
        )
        .unwrap();
        assert_eq!(rep_docx.outputs.len(), 2);
        assert_eq!(
            rep_docx.outputs[0].suggested_filename,
            "invoice_2026-101.docx"
        );
        for out in &rep_docx.outputs {
            crate::validate_xml_archive_bytes(&out.rendered_bytes).unwrap();
        }

        // 5. TSV parsing & strict missing field rejection
        let tsv_data = "name\tcity\nClara\tCape Town\n";
        let err = run_mail_merge(
            "Hello {{name}} from {{country}}",
            tsv_data,
            &MailMergeOptions {
                data_format: MailMergeDataFormat::Tsv,
                strict_missing_fields: true,
                ..MailMergeOptions::default()
            },
        );
        assert!(err.is_err());
    }

    #[test]
    fn rt1_mail_merge_markdown_to_latex_blocks_write18_and_tex_injection() {
        // Red-Team #5: Mail merge targeting MailMergeFormat::Latex on a Markdown template with
        // CSV value `$\write18{canary}$` must NEVER pass raw `\write18{canary}` into `.tex`.
        let csv_data = "name,note\n\"$\\write18{canary}$\",\"100% #1 & _a ~b ^c `tick` {x}\"\n";
        let md_tpl = "# Report for {{name}}\n\nDetails: {{note}}\n\n$$\n{{name}}\n$$\n";

        let rep = run_mail_merge(
            md_tpl,
            csv_data,
            &MailMergeOptions {
                output_format: MailMergeFormat::Latex,
                data_format: MailMergeDataFormat::Csv,
                ..MailMergeOptions::default()
            },
        )
        .unwrap();

        let tex = rep.outputs[0].rendered_text.as_deref().unwrap();
        assert!(
            !tex.contains("\\write18"),
            "raw \\write18 leaked into merged LaTeX output:\n{tex}"
        );
        assert!(tex.contains(r"\$\textbackslash{}write18\{canary\}\$"));
        assert!(tex.contains(r"100\% \#1 \& \_a \textasciitilde{}b \textasciicircum{}c \textasciigrave{}tick\textasciigrave{} \{x\}"));
    }
}
