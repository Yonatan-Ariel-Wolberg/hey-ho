//! Pure-Rust Dual-Engine Parity & OpenXML Auditor.
//!
//! Verifies:
//! - Hardened ZIP structural & CRC-32 integrity.
//! - Required OOXML parts present (`[Content_Types].xml`, `_rels/.rels`, `word/document.xml`, `word/styles.xml`).
//! - Well-formed XML across every `.xml` and `.rels` part.
//! - Zero raw LaTeX leaks in body text (`\section{`, `\textbf{`, `\cite{`, `\begin{`, `\toprule`, etc.).
//! - Booktabs table DXA integrity (`tblW`, `tblGrid`, `tblHeader`, `cantSplit`).
//! - Word-count ratio, heading-count parity, and table-count parity against reference Markdown.

use crate::docx::import_docx_bytes;
use crate::markdown::parse_markdown;
use heyho_core::json::JsonValue;
use heyho_core::xml::validate_well_formed_xml;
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
];

/// Audits a `.docx` byte buffer for ZIP/XML validity, zero raw LaTeX leaks,
/// Booktabs table quality, and optional cross-engine parity with reference Markdown.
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
        if entry.name.ends_with(".xml") || entry.name.ends_with(".rels") {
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

    let doc_xml = reader.read_text("word/document.xml").unwrap_or_default();
    let svg_blip_count = doc_xml.matches("svgBlip").count();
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

    let body_text = imported.plain_text();
    for leak in LATEX_LEAK_TOKENS {
        if body_text.contains(leak) {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "LATEX_LEAK".into(),
                message: format!("Raw LaTeX token '{leak}' leaked into .docx body text"),
            });
        }
    }

    let table_count = imported.table_count();
    if table_count > 0 {
        if !doc_xml.contains("<w:tblW ") {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "TBL_MISSING_WIDTH".into(),
                message: "Tables present without explicit DXA <w:tblW>".into(),
            });
        }
        if !doc_xml.contains("<w:tblGrid>") {
            issues.push(AuditIssue {
                severity: "ERROR".into(),
                code: "TBL_MISSING_GRID".into(),
                message: "Tables present without explicit <w:tblGrid>".into(),
            });
        }
        if !doc_xml.contains("<w:tblHeader/>") {
            issues.push(AuditIssue {
                severity: "WARN".into(),
                code: "TBL_MISSING_HEADER_REPEAT".into(),
                message: "Tables missing <w:tblHeader/> repeat-header flag".into(),
            });
        }
        if !doc_xml.contains("<w:cantSplit/>") {
            issues.push(AuditIssue {
                severity: "WARN".into(),
                code: "TBL_MISSING_CANT_SPLIT".into(),
                message: "Tables missing <w:cantSplit/> row pagination guard".into(),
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
        if ref_words > 0 {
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
    }
}
