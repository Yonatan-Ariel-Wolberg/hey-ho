//! Optional Tauri v2 Native Desktop Shell for Hey-Ho Studio (`MIT OR Apache-2.0`).
//!
//! Wraps the 100% pure-Rust `heyho-core`, `heyho-formats`, and `heyho-engines`
//! crates directly over native Tauri IPC commands with strict offline CSP.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use heyho_engines::bibtex::{
    clean_mendeley_bibtex, format_bibliography, parse_bibtex, CitationStyle,
};
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{markdown_to_docx_bytes, DocxOptions};
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};

#[tauri::command]
fn export_docx(markdown: String) -> Result<Vec<u8>, String> {
    markdown_to_docx_bytes(&markdown, &DocxOptions::default()).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_odt(markdown: String) -> Result<Vec<u8>, String> {
    markdown_to_odt_bytes(&markdown).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_pptx(markdown: String) -> Result<Vec<u8>, String> {
    markdown_to_pptx_bytes(&markdown).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_xlsx(csv_or_md: String) -> Result<Vec<u8>, String> {
    let book = spreadsheet_from_markdown_or_csv(&csv_or_md);
    export_xlsx_bytes(&book).map_err(|e| e.to_string())
}

#[tauri::command]
fn export_latex(markdown: String) -> String {
    markdown_to_latex(&markdown, true)
}

#[tauri::command]
fn render_mermaid(source: String, theme: String) -> Result<String, String> {
    compile_mermaid(&source, MermaidTheme::parse(&theme)).map_err(|e| e.to_string())
}

#[tauri::command]
fn lint_document(text: String, locale: String) -> String {
    let cfg = LintConfig {
        locale: SpellingLocale::parse(&locale),
        ..LintConfig::default()
    };
    lint_text(&text, &cfg).to_json().to_compact_string()
}

#[tauri::command]
fn format_bibtex_entries(source: String, style: String) -> Vec<String> {
    let (cleaned, _) = clean_mendeley_bibtex(&source);
    let cits = parse_bibtex(&cleaned);
    format_bibliography(&cits, CitationStyle::parse(&style))
}

#[tauri::command]
fn audit_markdown_docx(markdown: String) -> Result<String, String> {
    let bytes = markdown_to_docx_bytes(&markdown, &DocxOptions::default())
        .map_err(|e| e.to_string())?;
    let report = audit_docx(&bytes, Some(&markdown));
    Ok(report.to_json().to_compact_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            export_docx,
            export_odt,
            export_pptx,
            export_xlsx,
            export_latex,
            render_mermaid,
            lint_document,
            format_bibtex_entries,
            audit_markdown_docx,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Hey-Ho Desktop");
}
