//! Optional Tauri v2 Native Desktop Shell for Hey-Ho Studio (`MIT OR Apache-2.0`).
//!
//! Wraps the 100% pure-Rust `heyho-core`, `heyho-formats`, and `heyho-engines`
//! crates directly over native Tauri IPC commands with strict offline CSP and
//! rootless unprivileged execution enforcement.

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use heyho_core::collab::merge_three_way_labeled;
use heyho_core::json::JsonValue;
use heyho_core::vault::enforce_rootless_unprivileged;
use heyho_engines::ai_runtime::estimate_model_ram_gb;
use heyho_engines::ai_skills::{
    run_auto_routed_skill, AI_SKILL_SUITES, MAX_AUTO_ROUTE_PROMPT_TOKENS, OFFLINE_AI_SKILLS,
};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, format_bibliography, parse_bibtex, CitationStyle,
};
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_engines::smartart::{
    parse_smartart_outline, render_smartart, SmartArtLayout, SmartArtPalette,
};
use heyho_engines::typography::typography_catalog_to_json;
use heyho_engines::vector_scale::{
    audit_svg_optical_legibility, scale_svg_for_medium, PhysicalMedium, PHYSICAL_MEDIUM_SPECS,
};
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{markdown_to_docx_bytes, DocxOptions};
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::pdf_native::markdown_to_native_pdf_bytes;
use heyho_formats::pdf_toolkit::{
    extract_pdf_annotations, inspect_pdf_pages, read_pdf_metadata,
};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::templates::{get_template, templates_catalog_json};
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};
use std::collections::BTreeMap;

fn parse_medium_alias(raw: &str) -> Result<PhysicalMedium, String> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    let mapped = match norm.as_str() {
        "journal_single" => "journal_single_col",
        "journal_double" => "journal_double_col",
        "a1_poster" => "iso_a1_poster",
        "a0_poster" => "iso_a0_poster",
        _ => norm.as_str(),
    };
    PhysicalMedium::parse(mapped).map_err(|e| e.to_string())
}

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
fn export_native_pdf(markdown: String, title: String) -> Result<Vec<u8>, String> {
    let doc_title = if title.trim().is_empty() {
        "Hey-Ho Document"
    } else {
        title.as_str()
    };
    markdown_to_native_pdf_bytes(&markdown, doc_title).map_err(|e| e.to_string())
}

#[tauri::command]
fn render_mermaid(source: String, theme: String) -> Result<String, String> {
    compile_mermaid(&source, MermaidTheme::parse(&theme)).map_err(|e| e.to_string())
}

#[tauri::command]
fn render_smartart_svg(
    layout: String,
    outline: String,
    palette: String,
    medium: Option<String>,
    bleed: bool,
) -> Result<String, String> {
    let mut spec = parse_smartart_outline(&outline).map_err(|e| e.to_string())?;
    if !layout.trim().is_empty() && !layout.eq_ignore_ascii_case("auto") {
        spec.layout = SmartArtLayout::parse(&layout).map_err(|e| e.to_string())?;
    }
    if !palette.trim().is_empty() {
        spec.palette = SmartArtPalette::parse(&palette).map_err(|e| e.to_string())?;
    }
    let rendered = render_smartart(&spec).map_err(|e| e.to_string())?;
    let mut obj = match rendered.to_json() {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    if let Some(med_str) = medium.filter(|s| !s.trim().is_empty()) {
        let med = parse_medium_alias(&med_str)?;
        let scaled = scale_svg_for_medium(&rendered.svg, med, bleed).map_err(|e| e.to_string())?;
        let audit = audit_svg_optical_legibility(&scaled, med);
        obj.insert("svg".into(), JsonValue::String(scaled));
        obj.insert("medium_spec".into(), med.spec().to_json());
        obj.insert("optical_audit".into(), audit.to_json());
    }
    Ok(JsonValue::Object(obj).to_compact_string())
}

#[tauri::command]
fn scale_vector_for_medium(svg: String, medium: String, bleed: bool) -> Result<String, String> {
    let med = parse_medium_alias(&medium)?;
    let scaled = scale_svg_for_medium(&svg, med, bleed).map_err(|e| e.to_string())?;
    let audit = audit_svg_optical_legibility(&scaled, med);
    let mut m = BTreeMap::new();
    m.insert("medium".into(), JsonValue::String(med.as_str().into()));
    m.insert("include_bleed".into(), JsonValue::Bool(bleed));
    m.insert("spec".into(), med.spec().to_json());
    m.insert("svg".into(), JsonValue::String(scaled));
    m.insert("optical_audit".into(), audit.to_json());
    m.insert(
        "all_media".into(),
        JsonValue::Array(PHYSICAL_MEDIUM_SPECS.iter().map(|s| s.to_json()).collect()),
    );
    Ok(JsonValue::Object(m).to_compact_string())
}

#[tauri::command]
fn list_offline_skills() -> String {
    let mut root = BTreeMap::new();
    root.insert("module".into(), JsonValue::String("LocalMuse".into()));
    root.insert(
        "count".into(),
        JsonValue::Number(OFFLINE_AI_SKILLS.len() as f64),
    );
    root.insert(
        "suite_count".into(),
        JsonValue::Number(AI_SKILL_SUITES.len() as f64),
    );
    root.insert("turbo_eco_quantization".into(), JsonValue::String("q8_0".into()));
    root.insert(
        "skills".into(),
        JsonValue::Array(OFFLINE_AI_SKILLS.iter().map(|s| s.to_json()).collect()),
    );
    JsonValue::Object(root).to_compact_string()
}

#[tauri::command]
fn route_offline_skills(
    prompt: String,
    document: String,
    model: String,
    pinned_skill: Option<String>,
) -> Result<String, String> {
    let mdl = if model.trim().is_empty() {
        "smollm2:1.7b-q8_0"
    } else {
        model.as_str()
    };
    let pin = pinned_skill
        .as_deref()
        .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("auto"));
    let res = run_auto_routed_skill(&prompt, &document, mdl, pin, &[], None)
        .map_err(|e| e.to_string())?;
    let ram = estimate_model_ram_gb(mdl);
    let mut obj = match res.to_json() {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    obj.insert(
        "max_prompt_tokens".into(),
        JsonValue::Number(MAX_AUTO_ROUTE_PROMPT_TOKENS as f64),
    );
    obj.insert(
        "estimated_ram_gb".into(),
        JsonValue::Number((ram.estimated_ram_gb * 100.0).round() / 100.0),
    );
    obj.insert("turbo_eco_quantization".into(), JsonValue::String("q8_0".into()));
    Ok(JsonValue::Object(obj).to_compact_string())
}

#[tauri::command]
fn list_formcast_templates() -> String {
    templates_catalog_json().to_compact_string()
}

#[tauri::command]
fn render_formcast_template(template_id: String) -> Result<String, String> {
    get_template(&template_id)
        .map(|t| t.to_json(true).to_compact_string())
        .ok_or_else(|| format!("FormCast template '{template_id}' not found"))
}

#[tauri::command]
fn get_typography_catalog() -> String {
    typography_catalog_to_json().to_compact_string()
}

#[tauri::command]
fn inspect_pdf_info(pdf_bytes: Vec<u8>) -> Result<String, String> {
    let pages = inspect_pdf_pages(&pdf_bytes).map_err(|e| e.to_string())?;
    let meta = read_pdf_metadata(&pdf_bytes).map_err(|e| e.to_string())?;
    let annots = extract_pdf_annotations(&pdf_bytes).unwrap_or_default();
    let mut m = BTreeMap::new();
    m.insert("module".into(), JsonValue::String("PageLens".into()));
    m.insert("page_count".into(), JsonValue::Number(pages.len() as f64));
    m.insert("bytes".into(), JsonValue::Number(pdf_bytes.len() as f64));
    m.insert(
        "annotations_count".into(),
        JsonValue::Number(annots.len() as f64),
    );
    if let Some(t) = meta.title {
        m.insert("title".into(), JsonValue::String(t));
    }
    if let Some(a) = meta.author {
        m.insert("author".into(), JsonValue::String(a));
    }
    Ok(JsonValue::Object(m).to_compact_string())
}

#[tauri::command]
fn merge_three_way_text(base: String, ours: String, theirs: String) -> String {
    merge_three_way_labeled(&base, &ours, &theirs, "OURS", "THEIRS")
        .to_json()
        .to_compact_string()
}

#[tauri::command]
fn check_rootless_environment() -> Result<bool, String> {
    enforce_rootless_unprivileged()
        .map(|()| true)
        .map_err(|e| e.to_string())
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

fn default_desktop_workspace_dir() -> std::path::PathBuf {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("hey-ho"));

    #[cfg(windows)]
    {
        let onedrive_docs = home.join("OneDrive").join("Documents");
        if onedrive_docs.is_dir() {
            return onedrive_docs.join("Hey-Ho Projects");
        }
    }

    let docs = home.join("Documents");
    if docs.is_dir() {
        return docs.join("Hey-Ho Projects");
    }
    home.join("Hey-Ho Projects")
}

fn main() {
    let workspace_dir = default_desktop_workspace_dir();
    let _ = std::fs::create_dir_all(&workspace_dir);
    let _ = std::env::set_current_dir(&workspace_dir);

    enforce_rootless_unprivileged()
        .expect("Hey-Ho Desktop refuses to run as root / sudo / Administrator");

    tauri::Builder::default()
        .setup(move |app| {
            let port = heyho_cli::server::spawn_background_server(0, workspace_dir)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let url = tauri::Url::parse(&format!("http://127.0.0.1:{port}/"))?;
            tauri::WebviewWindowBuilder::new(app.handle(), "main", tauri::WebviewUrl::External(url))
                .title("Hey-Ho Studio — Pure-Rust Offline Publishing Suite")
                .inner_size(1366.0, 860.0)
                .resizable(true)
                .build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            export_docx,
            export_odt,
            export_pptx,
            export_xlsx,
            export_latex,
            export_native_pdf,
            render_mermaid,
            render_smartart_svg,
            scale_vector_for_medium,
            list_offline_skills,
            route_offline_skills,
            list_formcast_templates,
            render_formcast_template,
            get_typography_catalog,
            inspect_pdf_info,
            merge_three_way_text,
            check_rootless_environment,
            lint_document,
            format_bibtex_entries,
            audit_markdown_docx,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Hey-Ho Desktop");
}
