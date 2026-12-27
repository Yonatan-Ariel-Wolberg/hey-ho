//! **Folio Canvas** — Dual-engine parity and `.docx` OOXML structural auditor.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strictly read-only in-memory auditing through hardened `ZipReader` and `validate_well_formed_xml` with zero filesystem mutation
//! - **Key Public APIs:** `AuditIssue`, `AuditReport`, `audit_docx`
//!
//! Audits `.docx` archives for ZIP/CRC-32 integrity, mandatory OOXML parts, well-formed XML, internal relationship targets, zero raw-LaTeX prose leaks, per-table Booktabs DXA pagination flags (`<w:tblW>`, `<w:tblGrid>`, `<w:tblHeader/>`, `<w:cantSplit/>`), and Markdown reference parity.

use crate::docx::import_docx_bytes;
use crate::find_matching_xml_close;
use crate::markdown::parse_markdown;
use heyho_core::json::JsonValue;
use heyho_core::xml::{extract_attr, validate_well_formed_xml};
use heyho_core::zip::ZipReader;
use std::collections::BTreeMap;

/// Individual audit finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditIssue {
    pub severity: String,
    pub code: String,
    pub message: String,
}

/// Complete OpenXML & parity audit report.
#[derive(Clone, Debug)]
pub struct AuditReport {
    pub passed: bool,
    pub xml_parts_checked: usize,
    pub word_count_docx: usize,
    pub word_count_reference: Option<usize>,
    pub word_ratio: f64,
    pub table_count: usize,
    pub heading_count: usize,
    pub svg_blip_count: usize,
    pub page_num_type_count: usize,
    pub issues: Vec<AuditIssue>,
}

impl AuditReport {
    /// Serializes the audit report into a structured [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("passed".to_string(), JsonValue::Bool(self.passed));
        m.insert(
            "xml_parts_checked".to_string(),
            JsonValue::Number(self.xml_parts_checked as f64),
        );
        m.insert(
            "word_count_docx".to_string(),
            JsonValue::Number(self.word_count_docx as f64),
        );
        if let Some(r) = self.word_count_reference {
            m.insert(
                "word_count_reference".to_string(),
                JsonValue::Number(r as f64),
            );
        }
        m.insert("word_ratio".to_string(), JsonValue::Number(self.word_ratio));
        m.insert(
            "table_count".to_string(),
            JsonValue::Number(self.table_count as f64),
        );
        m.insert(
            "heading_count".to_string(),
            JsonValue::Number(self.heading_count as f64),
        );
        m.insert(
            "svg_blip_count".to_string(),
            JsonValue::Number(self.svg_blip_count as f64),
        );
        m.insert(
            "page_num_type_count".to_string(),
            JsonValue::Number(self.page_num_type_count as f64),
        );
        let issues_arr: Vec<JsonValue> = self
            .issues
            .iter()
            .map(|iss| {
                let mut im = BTreeMap::new();
                im.insert(
                    "severity".to_string(),
                    JsonValue::String(iss.severity.clone()),
                );
                im.insert("code".to_string(), JsonValue::String(iss.code.clone()));
                im.insert(
                    "message".to_string(),
                    JsonValue::String(iss.message.clone()),
                );
                JsonValue::Object(im)
            })
            .collect();
        m.insert("issues".to_string(), JsonValue::Array(issues_arr));
        JsonValue::Object(m)
    }
}

const LATEX_LEAK_TOKENS: &[&str] = &[
    "\\section{",
    "\\subsection{",
    "\\textbf{",
    "\\textit{",
    "\\cite{",
    "\\begin{",
    "\\end{",
    "\\usepackage",
    "\\toprule",
    "\\midrule",
    "\\bottomrule",
    "\\ref{",
    "\\textbackslash",
    "\\textasciicircum",
    "\\shortstack",
    "\\quad",
];

fn is_placeholder_svg_content(svg: &str) -> bool {
    svg.contains(r#"width="480" height="240""#)
        && svg.contains(r##"fill="#f8fafc" stroke="#0072b2""##)
}

fn find_unresolved_latex_labels(prose: &str) -> Vec<String> {
    let prefixes = [
        "ch:", "chap:", "sec:", "subsec:", "tab:", "tbl:", "fig:", "eq:", "app:",
    ];
    let mut found = Vec::new();
    for raw_tok in prose.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | ',' | '.' | ';' | '\'' | '"'
            )
        });
        if tok.contains("://") || tok.contains('/') || tok.starts_with('#') {
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        for p in prefixes {
            if let Some(rest) = lower.strip_prefix(p) {
                if rest.len() >= 2
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                    && rest.chars().any(|c| c.is_ascii_alphabetic())
                {
                    if !found.contains(&tok.to_string()) {
                        found.push(tok.to_string());
                    }
                    break;
                }
            }
        }
    }
    found
}

/// Audits a `.docx` byte buffer for ZIP/XML validity, internal rels integrity,
/// zero raw LaTeX leaks in body prose, per-table Booktabs DXA quality,
/// and optional cross-engine parity with reference Markdown.
#[must_use]
pub fn audit_docx(docx_bytes: &[u8], reference_markdown: Option<&str>) -> AuditReport {
    let mut issues = Vec::new();
    let mut xml_parts_checked = 0usize;

    let reader = match ZipReader::from_bytes(docx_bytes) {
        Ok(r) => r,
        Err(e) => {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "ZIP_INVALID".into(),
                message: format!("Failed hardened ZIP validation: {e}"),
            });
            return AuditReport {
                passed: false,
                xml_parts_checked: 0,
                word_count_docx: 0,
                word_count_reference: None,
                word_ratio: 0.0,
                table_count: 0,
                heading_count: 0,
                svg_blip_count: 0,
                page_num_type_count: 0,
                issues,
            };
        }
    };

    for req in [
        "[Content_Types].xml",
        "_rels/.rels",
        "word/document.xml",
        "word/styles.xml",
    ] {
        if reader.get(req).is_none() {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "MISSING_PART".into(),
                message: format!("Required OOXML part '{req}' is missing"),
            });
        }
    }

    for entry in reader.entries() {
        if entry.name.ends_with(".xml")
            || entry.name.ends_with(".rels")
            || entry.name.ends_with(".svg")
        {
            match std::str::from_utf8(&entry.data) {
                Ok(text) => {
                    xml_parts_checked += 1;
                    if let Err(e) = validate_well_formed_xml(text) {
                        issues.push(AuditIssue {
                            severity: "ERROR".into(),
                            code: "XML_MALFORMED".into(),
                            message: format!("Malformed XML in '{}': {e}", entry.name),
                        });
                    }
                }
                Err(_) => issues.push(AuditIssue {
                    severity: "ERROR".into(),
                    code: "XML_NON_UTF8".into(),
                    message: format!("XML part '{}' is not valid UTF-8", entry.name),
                }),
            }
        }
    }

    // Verify internal relationship targets in word/_rels/document.xml.rels exist in the ZIP
    // (skip External hyperlink targets and resolve relative paths under `word/`).
    if let Ok(rels_xml) = reader.read_text("word/_rels/document.xml.rels") {
        let mut rpos = 0usize;
        while let Some(rel) = rels_xml[rpos..].find("<Relationship ") {
            let start = rpos + rel;
            let Some(gt) = rels_xml[start..].find('>') else {
                break;
            };
            let tag = &rels_xml[start..=start + gt];
            let target_mode = extract_attr(tag, "TargetMode").unwrap_or_default();
            if !target_mode.eq_ignore_ascii_case("External") {
                if let Some(target) = extract_attr(tag, "Target") {
                    let clean = target.trim_start_matches('/');
                    let full_target = if clean.starts_with("word/") {
                        clean.to_string()
                    } else {
                        format!("word/{clean}")
                    };
                    if reader.get(&full_target).is_none() {
                        issues.push(AuditIssue {
                            severity: "ERROR".into(),
                            code: "BROKEN_REL_TARGET".into(),
                            message: format!(
                                "word/_rels/document.xml.rels references missing part '{full_target}'"
                            ),
                        });
                    }
                }
            }
            rpos = start + gt + 1;
        }
    }

    let doc_xml = reader.read_text("word/document.xml").unwrap_or_default();
    let mut placeholder_svg_count = 0usize;
    for entry in reader.entries() {
        if entry.name.starts_with("word/media/") && entry.name.ends_with(".svg") {
            if let Ok(svg_txt) = std::str::from_utf8(&entry.data) {
                if is_placeholder_svg_content(svg_txt) {
                    placeholder_svg_count += 1;
                }
            }
        }
    }
    if placeholder_svg_count > 0 {
        issues.push(AuditIssue {
            severity: "ERROR".into(),
            code: "PLACEHOLDER_IMAGE".into(),
            message: format!(
                "{placeholder_svg_count} embedded figure(s) fell back to grey placeholder SVG boxes instead of real artwork"
            ),
        });
    }
    let svg_blip_count = doc_xml
        .matches("svgBlip")
        .count()
        .saturating_sub(placeholder_svg_count);
    let page_num_type_count = doc_xml.matches("<w:pgNumType").count();

    let imported = match import_docx_bytes(docx_bytes) {
        Ok(d) => d,
        Err(e) => {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "DOCX_PARSE_FAIL".into(),
                message: format!("Failed importing word/document.xml: {e}"),
            });
            return AuditReport {
                passed: false,
                xml_parts_checked,
                word_count_docx: 0,
                word_count_reference: None,
                word_ratio: 0.0,
                table_count: 0,
                heading_count: 0,
                svg_blip_count,
                page_num_type_count,
                issues,
            };
        }
    };

    // Scan prose-only text (excludes fenced code blocks & math blocks)
    let prose_text = imported.prose_text_for_audit();
    for leak in LATEX_LEAK_TOKENS {
        if prose_text.contains(leak) {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "LATEX_LEAK".into(),
                message: format!("Raw LaTeX token '{leak}' leaked into .docx body text"),
            });
        }
    }
    let unresolved_labels = find_unresolved_latex_labels(&prose_text);
    if !unresolved_labels.is_empty() {
        let sample: Vec<&str> = unresolved_labels
            .iter()
            .take(5)
            .map(String::as_str)
            .collect();
        issues.push(AuditIssue {
            severity: "ERROR".into(),
            code: "UNRESOLVED_LATEX_LABEL".into(),
            message: format!(
                "{} unresolved raw LaTeX cross-reference label(s) leaked into .docx prose (e.g. {})",
                unresolved_labels.len(),
                sample.join(", ")
            ),
        });
    }

    // Per-table structural DXA & pagination verification
    let table_count = imported.table_count();
    let tables_xml = extract_top_level_tables(&doc_xml);
    let mut data_table_num = 0usize;
    for tbl_xml in &tables_xml {
        // 1-row borderless equation alignment frames (`heyho-equation-layout`) are NOT data
        // tables and have no repeating column header row; still enforce DXA width/grid/cantSplit.
        let is_eq_layout = tbl_xml.contains(r#"<w:tblDescription w:val="heyho-equation-layout"/>"#);
        let label = if is_eq_layout {
            "Equation layout table".to_string()
        } else {
            data_table_num += 1;
            format!("Table {data_table_num}")
        };
        if !tbl_xml.contains("<w:tblW ") {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "TBL_MISSING_WIDTH".into(),
                message: format!("{label} missing explicit DXA <w:tblW>"),
            });
        }
        if !tbl_xml.contains("<w:tblGrid>") {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "TBL_MISSING_GRID".into(),
                message: format!("{label} missing explicit <w:tblGrid>"),
            });
        }
        if !is_eq_layout {
            let has_hdr_repeat = tbl_xml.contains("<w:tblHeader/>")
                || tbl_xml.contains(r#"<w:tblHeader w:val="true"/>"#)
                || tbl_xml.contains(r#"<w:tblHeader w:val="1"/>"#)
                || tbl_xml.contains("<w:tblHeader ");
            if !has_hdr_repeat {
                issues.push(AuditIssue {
                    severity: "WARN".into(),
                    code: "TBL_MISSING_HEADER_REPEAT".into(),
                    message: format!("{label} missing <w:tblHeader/> repeat-header flag"),
                });
            }
        }
        let has_cant_split = tbl_xml.contains("<w:cantSplit/>")
            || tbl_xml.contains(r#"<w:cantSplit w:val="true"/>"#)
            || tbl_xml.contains(r#"<w:cantSplit w:val="1"/>"#)
            || tbl_xml.contains("<w:cantSplit ");
        if !has_cant_split {
            issues.push(AuditIssue {
                severity: "WARN".into(),
                code: "TBL_MISSING_CANT_SPLIT".into(),
                message: format!("{label} missing <w:cantSplit/> row pagination guard"),
            });
        }
    }

    let word_count_docx = imported.word_count();
    let heading_count = imported.heading_count();
    let mut word_count_reference = None;
    let mut word_ratio = 1.0f64;

    if let Some(ref_md) = reference_markdown {
        let ref_doc = parse_markdown(ref_md);
        let ref_words = ref_doc.word_count();
        word_count_reference = Some(ref_words);
        // Guard 0-word reference against division-by-zero while flagging unexpected non-empty docx drift.
        if ref_words == 0 && word_count_docx > 0 {
            word_ratio = f64::INFINITY;
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "WORD_PARITY_DRIFT".into(),
                message: format!(
                    "Word count parity mismatch: ref has 0 words but docx has {word_count_docx}"
                ),
            });
        } else if ref_words > 0 {
            // Allow +-20-25% tokenization variance across formats while catching dropped/duplicated sections.
            word_ratio = word_count_docx as f64 / ref_words as f64;
            if !(0.80..=1.25).contains(&word_ratio) {
                issues.push(AuditIssue {
                    severity: "ERROR".into(),
                    code: "WORD_PARITY_DRIFT".into(),
                    message: format!(
                        "Word count parity out of range: docx={word_count_docx}, ref={ref_words}, ratio={word_ratio:.2}"
                    ),
                });
            }
        }
        if ref_doc.table_count() != table_count {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "TABLE_PARITY_MISMATCH".into(),
                message: format!(
                    "Table count mismatch: docx={table_count}, ref={}",
                    ref_doc.table_count()
                ),
            });
        }
        if ref_doc.heading_count() != heading_count {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "HEADING_PARITY_MISMATCH".into(),
                message: format!(
                    "Heading count mismatch: docx={heading_count}, ref={}",
                    ref_doc.heading_count()
                ),
            });
        }
    }

    let has_errors = issues.iter().any(|i| i.severity == "ERROR");
    AuditReport {
        passed: !has_errors,
        xml_parts_checked,
        word_count_docx,
        word_count_reference,
        word_ratio,
        table_count,
        heading_count,
        svg_blip_count,
        page_num_type_count,
        issues,
    }
}

fn extract_top_level_tables(doc_xml: &str) -> Vec<&str> {
    // Use depth-aware matching so nested `<w:tbl>` elements inside table cells do not split
    // or double-count the enclosing top-level Booktabs table.
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = doc_xml[pos..].find("<w:tbl") {
        let start = pos + rel;
        let after = start + "<w:tbl".len();
        if !matches!(doc_xml.as_bytes().get(after), Some(b'>' | b' ')) {
            pos = after;
            continue;
        }
        let Some(gt) = doc_xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        let Some((_, full_end)) = find_matching_xml_close(doc_xml, "w:tbl", open_end) else {
            break;
        };
        out.push(&doc_xml[start..full_end]);
        pos = full_end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docx::{markdown_to_docx_bytes, DocxOptions};

    #[test]
    fn auditor_passes_clean_docx_and_catches_latex_leak() {
        let md = "# Parity Test\n\nClean prose paragraph.\n\n| K | V |\n|---|---|\n| Precision | 0.97 |\n";
        let bytes = markdown_to_docx_bytes(md, &DocxOptions::default()).unwrap();
        let report = audit_docx(&bytes, Some(md));
        assert!(report.passed, "issues: {:?}", report.issues);
        assert_eq!(report.table_count, 1);
        assert!(report.xml_parts_checked >= 8);

        let leaked_md = "# Leak\n\nRaw \\textbf{leaked} text.\n";
        let leaked_bytes = markdown_to_docx_bytes(leaked_md, &DocxOptions::default()).unwrap();
        let leaked_report = audit_docx(&leaked_bytes, None);
        assert!(!leaked_report.passed);
        assert!(leaked_report.issues.iter().any(|i| i.code == "LATEX_LEAK"));

        // LaTeX inside fenced code block must NOT trigger false-positive LATEX_LEAK
        let code_md = "# Code Example\n\n```tex\n\\section{Example} \\textbf{ok}\n```\n";
        let code_bytes = markdown_to_docx_bytes(code_md, &DocxOptions::default()).unwrap();
        let code_report = audit_docx(&code_bytes, None);
        assert!(
            code_report.passed,
            "unexpected issues: {:?}",
            code_report.issues
        );

        // Zero-word ref vs non-empty docx flags WORD_PARITY_DRIFT
        let empty_ref_report = audit_docx(&bytes, Some(""));
        assert!(!empty_ref_report.passed);
        assert!(empty_ref_report
            .issues
            .iter()
            .any(|i| i.code == "WORD_PARITY_DRIFT"));
    }

    #[test]
    fn auditor_reports_zero_warnings_on_numbered_equation_layout_and_booktabs_tables() {
        let md = "# Equations & Tables\n\n$$\n\\begin{equation}\nE = mc^2 \\tag{1.1}\n\\end{equation}\n$$\n\n| Metric | Value |\n|---|---|\n| MCC | 0.88 |\n";
        let bytes = markdown_to_docx_bytes(md, &DocxOptions::default()).unwrap();
        let report = audit_docx(&bytes, None);
        assert!(report.passed, "unexpected issues: {:?}", report.issues);
        assert!(
            report.issues.is_empty(),
            "expected zero errors and zero TBL_MISSING_HEADER_REPEAT warnings, got: {:?}",
            report.issues
        );
        assert_eq!(report.table_count, 1);
    }
}
