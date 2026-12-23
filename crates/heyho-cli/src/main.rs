//! `hey-ho` CLI entry point (100% pure Rust `std`, zero external dependencies, zero `unsafe`).

#![forbid(unsafe_code)]

mod server;

use heyho_core::binder::BinderProject;
use heyho_core::collab::{
    create_review_bundle, merge_three_way_labeled, read_review_bundle_file, verify_review_bundle,
    write_review_bundle_file, LanPairingSession, ReviewComment, DEFAULT_PAIRING_TTL_SECS,
};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::flashcards::{export_apkg_bytes, export_tsv, FlashcardDeck};
use heyho_core::fs_safe::{atomic_write, atomic_write_bytes};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::kanban::KanbanBoard;
use heyho_core::knowledge_graph::{KnowledgeGraph, SvgGraphOptions};
use heyho_core::lan_i18n::{generate_file_associations, I18nCatalog};
use heyho_core::lock::{is_lock_stale, read_lock_info, LOCK_FILENAME};
use heyho_core::provenance::{verify_ledger_chain, ProofSealLedger};
use heyho_core::search::Bm25Index;
use heyho_core::vault::{
    enforce_rootless_unprivileged, scan_phishing_and_scam_links, seal_path_to_vault,
    unseal_vault_to_dir, GateVerifyOutcome, PhishingFinding, PrivacyPreflightScanner,
    ProjectPasswordGate, DEFAULT_PBKDF2_ITERS,
};
use heyho_core::versioning::{recover_incomplete_wal, WAL_JOURNAL_REL};
use heyho_core::zip::{create_backup_zip, verify_backup_zip, ZipReader};
use heyho_engines::ai_runtime::{
    detect_local_backend, estimate_model_ram_gb, LocalBackendPreference,
    DEFAULT_MISTRALRS_ENDPOINT, DEFAULT_OLLAMA_ENDPOINT,
};
use heyho_engines::ai_skills::{
    load_custom_skills, run_auto_routed_skill, run_offline_skill, run_skill_with_project,
    AI_SKILL_SUITES, MAX_AUTO_ROUTE_PROMPT_TOKENS, OFFLINE_AI_SKILLS,
};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, find_duplicates, format_bibliography, parse_bibtex, parse_ris,
    CitationStyle,
};
use heyho_engines::budget_templates::{
    AcademicGrantBudget, InstitutionalTcoComparator, ResearchInvoiceTracker, SampleCostLedger,
};
use heyho_engines::csl_pdf::{extract_pdf_highlights, highlights_to_markdown, render_csl_bundle_json};
use heyho_engines::etl::{DataTable, EtlPipeline};
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_engines::ollama::OllamaClient;
use heyho_engines::smartart::{
    parse_smartart_outline, render_smartart, SmartArtLayout, SmartArtPalette,
};
use heyho_engines::stats::{
    benjamini_hochberg, clopper_pearson_ci, descriptive_stats, fisher_exact_2x2, mann_whitney_u,
    welch_t_test,
};
use heyho_engines::typography::typography_catalog_to_json;
use heyho_engines::vector_scale::{
    audit_svg_optical_legibility, check_effective_raster_dpi, scale_svg_for_medium,
    PhysicalMedium, PHYSICAL_MEDIUM_SPECS,
};
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{markdown_to_docx_bytes, DocxOptions};
use heyho_formats::epub::markdown_to_epub_bytes;
use heyho_formats::epub_audit::{
    audit_epub_bytes, calculate_print_cover, render_cover_template_svg, BindingType,
    CoverPaperStock, PrintCoverSpec,
};
use heyho_formats::fountain_quarto::{
    export_beamer_tex, export_fountain_docx_bytes, export_fountain_html, export_fountain_latex,
    export_fountain_markdown, export_reveal_html, export_slides_pptx, parse_fountain,
    parse_slide_deck,
};
use heyho_formats::html::markdown_to_html;
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::markdown::{accept_critic_markup, parse_markdown, reject_critic_markup};
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::omml::{latex_to_omml, omml_to_latex};
use heyho_formats::overleaf::{
    compile_overleaf_to_pdf, write_overleaf_docx, write_overleaf_split_docx, OverleafPartKind,
    OverleafProject,
};
use heyho_formats::pdf_native::markdown_to_native_pdf_bytes;
use heyho_formats::pdf_toolkit::{
    add_pdf_annotations, edit_pdf_metadata, extract_pdf_annotations, inspect_pdf_pages, merge_pdfs,
    parse_page_spec, read_pdf_metadata, reorder_delete_rotate_pages, scrub_pdf_metadata, split_pdf,
    stamp_pdf, PageTransform, PdfAnnotationKind, PdfAnnotationSpec, PdfMetadata, PdfStampOptions,
};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{
    calculate_kdp_spine, convert_to_pdfa_2b, inspect_pdf_bytes, PaperStock,
};
use heyho_formats::scrivener::export_document_to_scriv;
use heyho_formats::templates::{
    get_template, list_templates, list_templates_by_category, render_merge_template,
    run_mail_merge, templates_catalog_json, MailMergeDataFormat, MailMergeEscapeContext,
    MailMergeFormat, MailMergeOptions, TemplateCategory,
};
use heyho_formats::universal_import::{import_any_to_markdown, InputFormat};
use heyho_formats::write_verified_archive_file;
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "unexpected internal error".to_string()
        };
        if msg.contains("Broken pipe") {
            return;
        }
        eprintln!("\n[HH-E012] hey-ho encountered an unexpected internal error ({loc}): {msg}");
        eprintln!(
            "SafeLedger Crash-Safety Guidance:\n\
             - Multi-file edits are protected by the SafeLedger Write-Ahead Log (.heyho/journal.wal.json).\n\
             - Run `hey-ho doctor --root <project_dir> --fix` to roll back any incomplete WAL transaction\n\
               and safely clear any stale .heyho.lock file without touching your user documents."
        );
    }));
}

fn main() -> ExitCode {
    install_panic_hook();
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hey-ho error: {}", e.formatted_diagnostic());
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return Ok(());
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!(
            "hey-ho {} (MIT OR Apache-2.0, pure Rust std, zero external deps)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    // Strict Rootless Security Policy: actively refuse root / sudo / Admin execution.
    enforce_rootless_unprivileged()?;

    match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "convert" => cmd_convert(&args[1..]),
        "thesis" => cmd_thesis(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
        "smartart" => cmd_smartart(&args[1..]),
        "pdf" => cmd_pdf(&args[1..]),
        "templates" => cmd_templates(&args[1..]),
        "vector-scale" => cmd_vector_scale(&args[1..]),
        "dpi-check" => cmd_dpi_check(&args[1..]),
        "collab" => cmd_collab(&args[1..]),
        "slides" => cmd_slides(&args[1..]),
        "screenplay" => cmd_screenplay(&args[1..]),
        "epub-audit" => cmd_epub_audit(&args[1..]),
        "print-cover" => cmd_print_cover(&args[1..]),
        "stats" => cmd_stats(&args[1..]),
        "etl" => cmd_etl(&args[1..]),
        "budget" => cmd_budget(&args[1..]),
        "graph" => cmd_graph(&args[1..]),
        "flashcards" => cmd_flashcards(&args[1..]),
        "kanban" => cmd_kanban(&args[1..]),
        "provenance" => cmd_provenance(&args[1..]),
        "phishing-scan" => cmd_phishing_scan(&args[1..]),
        "gate" => cmd_gate(&args[1..]),
        "wizard" => cmd_wizard(&args[1..]),
        "mermaid" => cmd_mermaid(&args[1..]),
        "audit" => cmd_audit(&args[1..]),
        "search" => cmd_search(&args[1..]),
        "lint" => cmd_lint(&args[1..]),
        "bibtex" => cmd_bibtex(&args[1..]),
        "backup" => cmd_backup(&args[1..]),
        "verify-backup" => cmd_verify_backup(&args[1..]),
        "privacy" => cmd_privacy(&args[1..]),
        "vault" => cmd_vault(&args[1..]),
        "omml" => cmd_omml(&args[1..]),
        "preflight" => cmd_preflight(&args[1..]),
        "ai-skills" => cmd_ai_skills(&args[1..]),
        "typography" => cmd_typography(),
        "csl" => cmd_csl(&args[1..]),
        "i18n" => cmd_i18n(&args[1..]),
        "file-assoc" => cmd_file_assoc(&args[1..]),
        "install-status" => cmd_install_status(&args[1..]),
        "uninstall" => cmd_uninstall(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        other => Err(HeyHoError::InvalidFormat(format!(
            "unknown subcommand '{other}'. Run `hey-ho --help`."
        ))),
    }
}

fn cmd_init(args: &[String]) -> Result<()> {
    let dir = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho init <dir> [--title TITLE]".into())
    })?;
    let title = flag_value(args, "--title").unwrap_or("Untitled Project");
    let proj = BinderProject::init(Path::new(dir), title)?;
    println!(
        "[QuillBinder] Initialized project '{}' at {} ({} starter items).",
        proj.title,
        proj.root.display(),
        proj.items.len()
    );
    Ok(())
}

fn cmd_build(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho build <input> --fmt <docx|odt|pptx|xlsx|tex|epub|scriv|html|md> -o <out> [--critic accept|reject|track]".into(),
        )
    })?;
    let fmt = flag_value(args, "--fmt")
        .or_else(|| flag_value(args, "-f"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing --fmt <format>".into()))?
        .to_ascii_lowercase();
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <output_path>".into()))?;
    let critic = flag_value(args, "--critic").unwrap_or("track");

    build_or_convert(Path::new(input), Path::new(out), &fmt, critic)
}

fn cmd_convert(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho convert <input> -o <output> [--fmt <fmt>] [--critic accept|reject|track]".into(),
        )
    })?;
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <output_path>".into()))?;
    let out_path = Path::new(out);
    let fmt = flag_value(args, "--fmt")
        .or_else(|| flag_value(args, "-f"))
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            out_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
        })
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "could not infer output format from extension; pass --fmt <docx|odt|pptx|xlsx|tex|epub|scriv|html|md>".into(),
            )
        })?;
    let critic = flag_value(args, "--critic").unwrap_or("track");

    build_or_convert(Path::new(input), out_path, &fmt, critic)
}

fn build_or_convert(in_path: &Path, out_path: &Path, fmt: &str, critic: &str) -> Result<()> {
    let (mut md_source, detected_label, warnings) = load_input_as_markdown(in_path)?;
    match critic {
        "accept" => md_source = accept_critic_markup(&md_source),
        "reject" => md_source = reject_critic_markup(&md_source),
        _ => {}
    }

    let base_dir = if in_path.is_dir() {
        in_path.to_path_buf()
    } else {
        in_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    };

    match fmt {
        "docx" => {
            let opts = DocxOptions::default().with_base_dir(&base_dir);
            let bytes = markdown_to_docx_bytes(&md_source, &opts)?;
            write_verified_archive_file(out_path, &bytes)?;
        }
        "odt" => {
            let bytes = markdown_to_odt_bytes(&md_source)?;
            write_verified_archive_file(out_path, &bytes)?;
        }
        "pptx" => {
            let bytes = markdown_to_pptx_bytes(&md_source)?;
            write_verified_archive_file(out_path, &bytes)?;
        }
        "xlsx" => {
            let book = spreadsheet_from_markdown_or_csv(&md_source);
            let bytes = export_xlsx_bytes(&book)?;
            write_verified_archive_file(out_path, &bytes)?;
        }
        "latex" | "tex" => {
            let tex = markdown_to_latex(&md_source, true);
            atomic_write(out_path, &tex)?;
        }
        "epub" => {
            let bytes = markdown_to_epub_bytes(&md_source)?;
            write_verified_archive_file(out_path, &bytes)?;
        }
        "scriv" => {
            let doc = parse_markdown(&md_source);
            export_document_to_scriv(&doc, out_path)?;
        }
        "html" | "htm" => {
            let html = markdown_to_html(&md_source, true);
            atomic_write(out_path, &html)?;
        }
        "pdf" => {
            let title = in_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Hey-Ho Document");
            let bytes = markdown_to_native_pdf_bytes(&md_source, title)?;
            atomic_write_bytes(out_path, &bytes)?;
        }
        "md" | "markdown" => {
            atomic_write(out_path, &md_source)?;
        }
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported PolyMorph output format '{other}'"
            )))
        }
    }

    for w in warnings {
        eprintln!("[PolyMorph warning] {w}");
    }
    println!(
        "[PolyMorph] Converted [{detected_label}] -> [{fmt}] => {}",
        out_path.display()
    );
    Ok(())
}

fn load_input_as_markdown(in_path: &Path) -> Result<(String, &'static str, Vec<String>)> {
    if in_path.is_dir() && in_path.join("project.json").is_file() {
        let proj = BinderProject::load(in_path)?;
        let scriv = proj.compile_scrivenings("\n\n")?;
        return Ok((scriv.combined_markdown, "quillbinder", Vec::new()));
    }
    let imported = import_any_to_markdown(in_path)?;
    Ok((
        imported.markdown,
        input_format_name(imported.format),
        imported.warnings,
    ))
}

fn input_format_name(fmt: InputFormat) -> &'static str {
    match fmt {
        InputFormat::Markdown => "md",
        InputFormat::PlainText => "txt",
        InputFormat::Latex => "tex",
        InputFormat::OverleafZip => "tex-zip",
        InputFormat::Docx => "docx",
        InputFormat::LegacyDocDot => "legacy-doc",
        InputFormat::Odt => "odt",
        InputFormat::Scrivener => "scriv",
        InputFormat::Pptx => "pptx",
        InputFormat::Xlsx => "xlsx",
        InputFormat::Csv => "csv",
        InputFormat::Tsv => "tsv",
        InputFormat::Epub => "epub",
        InputFormat::Html => "html",
        InputFormat::Rtf => "rtf",
        InputFormat::Ipynb => "ipynb",
        InputFormat::BibTex => "bib",
        InputFormat::Ris => "ris",
        InputFormat::Pdf => "pdf",
    }
}

// ---------------------------------------------------------------------------
// Typeset Studio (`hey-ho thesis`)
// ---------------------------------------------------------------------------

fn cmd_thesis(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho thesis <input-dir-or-zip-or-tex> --out-dir <dir> [--pdf] [--docx] [--split-docx] [--json]".into(),
        )
    })?;
    let out_dir_str = flag_value(args, "--out-dir")
        .or_else(|| flag_value(args, "-o"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing --out-dir <dir>".into()))?;
    let want_pdf = args.iter().any(|a| a == "--pdf");
    let want_docx_flag = args.iter().any(|a| a == "--docx");
    let want_split_flag = args.iter().any(|a| a == "--split-docx");
    let as_json = args.iter().any(|a| a == "--json");

    // Default when no target flag is specified: emit both full .docx and split per-chapter .docx.
    let (want_docx, want_split) = if !want_pdf && !want_docx_flag && !want_split_flag {
        (true, true)
    } else {
        (want_docx_flag, want_split_flag)
    };

    let summary = run_thesis_build(
        Path::new(input),
        Path::new(out_dir_str),
        want_docx,
        want_split,
        want_pdf,
    )?;

    if as_json {
        println!("{}", summary.to_pretty_string());
    } else {
        let title = summary
            .get("title")
            .and_then(JsonValue::as_str)
            .unwrap_or("Untitled");
        let main_tex = summary
            .get("main_tex")
            .and_then(JsonValue::as_str)
            .unwrap_or("main.tex");
        let files_n = summary
            .get("included_files_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let bib_n = summary
            .get("bibliography_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        let parts_n = summary
            .get("parts")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .unwrap_or(0);
        println!(
            "[Typeset Studio] '{}' (main: {}, {} files, {} refs, {} parts)",
            title, main_tex, files_n, bib_n, parts_n
        );
        if let Some(arr) = summary.get("outputs").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(p) = item.as_str() {
                    println!("  -> {p}");
                }
            }
        }
    }
    Ok(())
}

fn run_thesis_build(
    in_path: &Path,
    out_dir: &Path,
    want_docx: bool,
    want_split: bool,
    want_pdf: bool,
) -> Result<JsonValue> {
    // Strictly READ-ONLY load on source input
    let project = if in_path.is_dir() {
        OverleafProject::from_dir(in_path)?
    } else if in_path.is_file() {
        match in_path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("zip") => OverleafProject::from_zip_file(in_path)?,
            Some("tex" | "ltx") => OverleafProject::from_tex_file(in_path)?,
            _ => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "Typeset Studio requires a directory, .zip, or .tex file: {}",
                    in_path.display()
                )))
            }
        }
    } else {
        return Err(HeyHoError::NotFound(format!(
            "Typeset Studio input not found: {}",
            in_path.display()
        )));
    };

    fs::create_dir_all(out_dir)?;
    let canon_out = fs::canonicalize(out_dir)?;
    if let Some(ref src_dir) = project.source_dir {
        if canon_out == *src_dir {
            return Err(HeyHoError::SecurityViolation(
                "Typeset Studio is strictly read-only on source: --out-dir must differ from the source directory".into(),
            ));
        }
    }

    let opts = DocxOptions::default();
    let mut outputs: Vec<String> = Vec::new();
    let mut pdf_report_json: Option<JsonValue> = None;

    if want_docx {
        let full_path = out_dir.join(format!("{}_full.docx", project.root_name));
        write_overleaf_docx(&project, &full_path, &opts)?;
        outputs.push(full_path.display().to_string());
    }

    if want_split {
        let split_dir = out_dir.join("split_docx");
        let written = write_overleaf_split_docx(&project, &split_dir, &opts)?;
        for p in written {
            outputs.push(p.display().to_string());
        }
    }

    if want_pdf {
        let pdf_src = if in_path.is_file()
            && in_path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "tex" | "ltx"))
        {
            in_path.parent().unwrap_or_else(|| Path::new("."))
        } else {
            in_path
        };
        let pdf_path = out_dir.join(format!("{}.pdf", project.root_name));
        let rep = compile_overleaf_to_pdf(pdf_src, &pdf_path)?;
        outputs.push(rep.pdf_path.display().to_string());
        let mut pm = BTreeMap::new();
        pm.insert(
            "pdf_path".into(),
            JsonValue::String(rep.pdf_path.display().to_string()),
        );
        pm.insert(
            "bytes_written".into(),
            JsonValue::Number(rep.bytes_written as f64),
        );
        pm.insert(
            "page_count_estimate".into(),
            JsonValue::Number(rep.page_count_estimate as f64),
        );
        pm.insert("used_biber".into(), JsonValue::Bool(rep.used_biber));
        pm.insert("passes_run".into(), JsonValue::Number(rep.passes_run as f64));
        pm.insert(
            "warnings".into(),
            JsonValue::Array(rep.warnings.into_iter().map(JsonValue::String).collect()),
        );
        pdf_report_json = Some(JsonValue::Object(pm));
    }

    let parts_arr: Vec<JsonValue> = project
        .parts
        .iter()
        .map(|p| {
            let mut m = BTreeMap::new();
            m.insert("slug".into(), JsonValue::String(p.slug.clone()));
            m.insert("title".into(), JsonValue::String(p.title.clone()));
            let kind = match p.kind {
                OverleafPartKind::FrontMatter => "front_matter".to_string(),
                OverleafPartKind::Chapter(n) => format!("chapter_{n}"),
                OverleafPartKind::References => "references".to_string(),
                OverleafPartKind::Appendix(c) => format!("appendix_{c}"),
            };
            m.insert("kind".into(), JsonValue::String(kind));
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("root_name".into(), JsonValue::String(project.root_name));
    root.insert("title".into(), JsonValue::String(project.title));
    root.insert("author".into(), JsonValue::String(project.author));
    root.insert("main_tex".into(), JsonValue::String(project.main_tex_path));
    root.insert(
        "included_files_count".into(),
        JsonValue::Number(project.included_files.len() as f64),
    );
    root.insert(
        "bibliography_count".into(),
        JsonValue::Number(project.bibliography.len() as f64),
    );
    root.insert("parts".into(), JsonValue::Array(parts_arr));
    root.insert(
        "outputs".into(),
        JsonValue::Array(outputs.into_iter().map(JsonValue::String).collect()),
    );
    if let Some(pdf_j) = pdf_report_json {
        root.insert("pdf".into(), pdf_j);
    }
    Ok(JsonValue::Object(root))
}

// ---------------------------------------------------------------------------
// CareKit Offline Doctor (`hey-ho doctor`)
// ---------------------------------------------------------------------------

fn cmd_doctor(args: &[String]) -> Result<()> {
    let root = flag_value(args, "--root")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let as_json = args.iter().any(|a| a == "--json");
    let apply_fix = args.iter().any(|a| a == "--fix");
    let show_guide = args.iter().any(|a| a == "--guide");

    if show_guide {
        let guide = collect_doctor_install_guide();
        if as_json {
            println!("{}", guide.to_pretty_string());
        } else {
            println!(
                "[CareKit Zero-Sudo User-Space Install Guide] hey-ho {} (ZERO root/sudo/Admin required)",
                env!("CARGO_PKG_VERSION")
            );
            println!("  Note: Every core hey-ho capability runs 100% pure Rust without these optional tools.");
            if let Some(items) = guide.get("tools").and_then(JsonValue::as_array) {
                for t in items {
                    let name = t.get("tool").and_then(JsonValue::as_str).unwrap_or("");
                    let module = t.get("module").and_then(JsonValue::as_str).unwrap_or("");
                    let ok = t.get("installed").and_then(JsonValue::as_bool).unwrap_or(false);
                    let unix_cmd = t.get("linux_macos_cmd").and_then(JsonValue::as_str).unwrap_or("");
                    let win_cmd = t.get("windows_cmd").and_then(JsonValue::as_str).unwrap_or("");
                    let fallback = t.get("fallback_when_absent").and_then(JsonValue::as_str).unwrap_or("");
                    println!(
                        "\n  * {name} [{module}] — {}",
                        if ok { "INSTALLED" } else { "OPTIONAL (not detected)" }
                    );
                    println!("    Linux/macOS (user-space): {unix_cmd}");
                    println!("    Windows (user-space):     {win_cmd}");
                    println!("    Built-in Rust fallback:   {fallback}");
                }
            }
        }
        return Ok(());
    }

    let report = collect_doctor_report(&root, apply_fix);
    if as_json {
        println!("{}", report.to_pretty_string());
    } else {
        let healthy = report
            .get("healthy")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        println!(
            "[CareKit Doctor] hey-ho {} — Status: {}",
            env!("CARGO_PKG_VERSION"),
            if healthy { "HEALTHY" } else { "ACTION RECOMMENDED" }
        );
        if let Some(checks) = report.get("checks").and_then(JsonValue::as_array) {
            for c in checks {
                let status = c.get("status").and_then(JsonValue::as_str).unwrap_or("info");
                let name = c.get("name").and_then(JsonValue::as_str).unwrap_or("");
                let detail = c.get("detail").and_then(JsonValue::as_str).unwrap_or("");
                let code = c.get("code").and_then(JsonValue::as_str).unwrap_or("");
                if code.is_empty() {
                    println!("  [{:>5}] {name}: {detail}", status.to_ascii_uppercase());
                } else {
                    println!(
                        "  [{:>5}] {name} ({code}): {detail}",
                        status.to_ascii_uppercase()
                    );
                }
                if let Some(hint) = c.get("hint").and_then(JsonValue::as_str) {
                    if !hint.is_empty() {
                        println!("          Hint: {hint}");
                    }
                }
            }
        }
    }
    Ok(())
}

/// Runs CareKit offline diagnostics on `root`. When `apply_fix` is `true`, safely recovers
/// any incomplete SafeLedger WAL transaction and cleans stale `.heyho.lock` files.
pub fn collect_doctor_report(root: &Path, apply_fix: bool) -> JsonValue {
    let mut checks: Vec<JsonValue> = Vec::new();
    let mut healthy = true;

    let mut push_check = |name: &str, status: &str, detail: String, code: &str, hint: &str| {
        if status == "error" {
            healthy = false;
        }
        let mut m = BTreeMap::new();
        m.insert("name".into(), JsonValue::String(name.to_string()));
        m.insert("status".into(), JsonValue::String(status.to_string()));
        m.insert("detail".into(), JsonValue::String(detail));
        if !code.is_empty() {
            m.insert("code".into(), JsonValue::String(code.to_string()));
        }
        if !hint.is_empty() {
            m.insert("hint".into(), JsonValue::String(hint.to_string()));
        }
        checks.push(JsonValue::Object(m));
    };

    // 1. Binary, Rootless Policy & Workspace existence
    let exe_str = env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "hey-ho".to_string());
    push_check(
        "Binary",
        "ok",
        format!(
            "hey-ho {} (pure Rust std, zero external deps, exe: {exe_str})",
            env!("CARGO_PKG_VERSION")
        ),
        "",
        "",
    );
    match enforce_rootless_unprivileged() {
        Ok(()) => push_check(
            "Rootless Policy",
            "ok",
            "verified non-root unprivileged user-space execution (0 sudo/Admin)".into(),
            "",
            "",
        ),
        Err(e) => push_check(
            "Rootless Policy",
            "error",
            format!("{e}"),
            e.code(),
            e.remediation_hint(),
        ),
    }

    if !root.exists() {
        push_check(
            "Workspace",
            "error",
            format!("directory does not exist: {}", root.display()),
            "HH-E001",
            "Pass an existing workspace directory via --root <dir> or initialize one with `hey-ho init <dir>`.",
        );
    } else {
        // 2. SafeLedger WAL check / recovery
        let journal_path = root.join(WAL_JOURNAL_REL);
        let mut orphan_tmps = Vec::new();
        scan_orphaned_tmps_readonly(root, root, &mut orphan_tmps);
        let has_incomplete_wal = journal_path.is_file()
            && fs::read_to_string(&journal_path)
                .ok()
                .and_then(|s| parse_json(&s).ok())
                .and_then(|v| v.get("state").and_then(JsonValue::as_str).map(str::to_string))
                .as_deref()
                == Some("IN_PROGRESS");

        if apply_fix && (has_incomplete_wal || !orphan_tmps.is_empty() || journal_path.is_file()) {
            match recover_incomplete_wal(root) {
                Ok(rep) => {
                    let detail = if rep.was_clean {
                        "SafeLedger WAL is clean (0 orphaned temp files, 0 incomplete transactions).".into()
                    } else {
                        format!(
                            "SafeLedger recovered tx={:?}, rolled_back={}, removed_created={}, swept_tmp={}",
                            rep.recovered_tx_id,
                            rep.rolled_back_files.len(),
                            rep.removed_created_files.len(),
                            rep.swept_tmp_files.len()
                        )
                    };
                    push_check(
                        "SafeLedger WAL",
                        if rep.was_clean { "ok" } else { "fixed" },
                        detail,
                        "",
                        "",
                    );
                }
                Err(e) => {
                    push_check(
                        "SafeLedger WAL",
                        "error",
                        format!("WAL recovery failed: {e}"),
                        e.code(),
                        e.remediation_hint(),
                    );
                }
            }
        } else if has_incomplete_wal {
            push_check(
                "SafeLedger WAL",
                "error",
                format!(
                    "detected IN_PROGRESS WAL journal ({}) and {} orphaned temp file(s)",
                    WAL_JOURNAL_REL,
                    orphan_tmps.len()
                ),
                "HH-E010",
                "Run `hey-ho doctor --root <dir> --fix` to roll back the interrupted transaction safely.",
            );
        } else if !orphan_tmps.is_empty() {
            push_check(
                "SafeLedger WAL",
                "warn",
                format!("found {} orphaned temporary file(s)", orphan_tmps.len()),
                "HH-E004",
                "Run `hey-ho doctor --root <dir> --fix` to sweep orphaned *.tmp.* files.",
            );
        } else {
            push_check(
                "SafeLedger WAL",
                "ok",
                "clean (no incomplete transactions or orphaned temp files)".into(),
                "",
                "",
            );
        }

        // 3. Project Lock (.heyho.lock)
        let lock_path = root.join(LOCK_FILENAME);
        if lock_path.exists() {
            let stale = is_lock_stale(&lock_path, 3600);
            let holder = read_lock_info(&lock_path)
                .map(|i| format!("PID {} (owner '{}')", i.pid, i.owner))
                .unwrap_or_else(|_| "unparseable metadata".into());
            if stale && apply_fix {
                match fs::remove_file(&lock_path) {
                    Ok(()) => push_check(
                        "Project Lock",
                        "fixed",
                        format!("removed stale {LOCK_FILENAME} previously held by {holder}"),
                        "",
                        "",
                    ),
                    Err(e) => push_check(
                        "Project Lock",
                        "error",
                        format!("could not remove stale {LOCK_FILENAME}: {e}"),
                        "HH-E002",
                        "Check file permissions on .heyho.lock and retry.",
                    ),
                }
            } else if stale {
                push_check(
                    "Project Lock",
                    "warn",
                    format!("stale {LOCK_FILENAME} present ({holder})"),
                    "HH-E008",
                    "Run `hey-ho doctor --root <dir> --fix` to safely clear the abandoned lock.",
                );
            } else {
                push_check(
                    "Project Lock",
                    "warn",
                    format!("active {LOCK_FILENAME} held by {holder}"),
                    "HH-E008",
                    "Close the other running Hey-Ho process before modifying this workspace.",
                );
            }
        } else {
            push_check(
                "Project Lock",
                "ok",
                "no active lock file".into(),
                "",
                "",
            );
        }

        // 4. CipherGate Status
        match ProjectPasswordGate::status(root) {
            Ok(st) if st.enabled => {
                let msg = format!(
                    "enabled (KDF: {}, {} iters, encrypt_at_rest={}, failed_attempts={}, locked_out={})",
                    st.kdf, st.iterations, st.encrypt_at_rest, st.failed_attempts, st.locked_out
                );
                push_check("CipherGate", "ok", msg, "", "");
            }
            Ok(_) => {
                push_check(
                    "CipherGate",
                    "ok",
                    "disabled (enable anytime with `hey-ho gate enable --root <dir>`)".into(),
                    "",
                    "",
                );
            }
            Err(e) => {
                push_check(
                    "CipherGate",
                    "error",
                    format!("gate metadata invalid or tampered: {e}"),
                    e.code(),
                    e.remediation_hint(),
                );
            }
        }
    }

    // 5. Optional Local Tools (read-only PATH presence check)
    let mut tools_map = BTreeMap::new();
    for tool in ["pdflatex", "biber", "python3", "Rscript", "sqlite3", "gs", "tesseract"] {
        let found = find_on_path(tool);
        tools_map.insert(tool.to_string(), JsonValue::Bool(found.is_some()));
        let status = if found.is_some() { "ok" } else { "info" };
        let detail = match found {
            Some(p) => format!("available at {}", p.display()),
            None => "not found in PATH (optional — run `hey-ho doctor --guide` for zero-sudo user-space setup)".into(),
        };
        push_check(&format!("Tool:{tool}"), status, detail, "", "");
    }

    let backend = detect_local_backend(
        LocalBackendPreference::Auto,
        DEFAULT_MISTRALRS_ENDPOINT,
        DEFAULT_OLLAMA_ENDPOINT,
        1,
    )
    .ok();
    let ollama_up = OllamaClient::new(DEFAULT_OLLAMA_ENDPOINT, 1)
        .map(|c| c.is_available())
        .unwrap_or(false);
    let mistral_up = backend
        .as_ref()
        .is_some_and(|b| b.kind.as_str() == "mistral_rs_openai_loopback");
    tools_map.insert("mistral.rs".into(), JsonValue::Bool(mistral_up));
    tools_map.insert("ollama".into(), JsonValue::Bool(ollama_up));
    push_check(
        "LocalMuse Loopback",
        if mistral_up || ollama_up { "ok" } else { "info" },
        if mistral_up {
            format!("native Rust mistral.rs OpenAI loopback reachable on {DEFAULT_MISTRALRS_ENDPOINT} (Turbo-Eco q8_0 ready)")
        } else if ollama_up {
            format!("local Ollama loopback reachable on {DEFAULT_OLLAMA_ENDPOINT} (Turbo-Eco q8_0 ready)")
        } else {
            "not running on loopback (LocalMuse uses built-in 66-skill deterministic Zero-LLM pure-Rust analyzer)".into()
        },
        "",
        "",
    );

    let mut out = BTreeMap::new();
    out.insert(
        "version".into(),
        JsonValue::String(env!("CARGO_PKG_VERSION").into()),
    );
    out.insert("healthy".into(), JsonValue::Bool(healthy));
    out.insert("applied_fix".into(), JsonValue::Bool(apply_fix));
    out.insert("tools".into(), JsonValue::Object(tools_map));
    out.insert("checks".into(), JsonValue::Array(checks));
    JsonValue::Object(out)
}

/// Builds the **CareKit** zero-sudo user-space installation guide for optional external tools
/// (`pdflatex`, `biber`, `python3`, `Rscript`, `mistral.rs`, `ollama`).
pub fn collect_doctor_install_guide() -> JsonValue {
    let mistral_bin = find_on_path("mistralrs-server").or_else(|| find_on_path("mistralrs-cli"));
    let ollama_bin = find_on_path("ollama");
    let backend = detect_local_backend(
        LocalBackendPreference::Auto,
        DEFAULT_MISTRALRS_ENDPOINT,
        DEFAULT_OLLAMA_ENDPOINT,
        1,
    )
    .ok();

    let entries: Vec<(&str, &str, bool, String, &str, &str, &str)> = vec![
        (
            "pdflatex",
            "Typeset Studio",
            find_on_path("pdflatex").is_some(),
            find_on_path("pdflatex").map(|p| p.display().to_string()).unwrap_or_default(),
            "Install TinyTeX in ~/.TinyTeX (zero sudo): curl -sL https://yihui.org/tinytex/install-bin-unix.sh | sh",
            "Install TinyTeX in %APPDATA%\\TinyTeX (zero Admin): irm https://yihui.org/tinytex/install-bin-windows.bat",
            "PageLens Zero-TeX Native PDF 1.4 writer (`hey-ho pdf native`) + native OOXML `.docx`",
        ),
        (
            "biber",
            "Typeset Studio & CiteVault",
            find_on_path("biber").is_some(),
            find_on_path("biber").map(|p| p.display().to_string()).unwrap_or_default(),
            "User-space TinyTeX/TeX Live package: tlmgr install biber biblatex",
            "User-space TinyTeX/MiKTeX package: tlmgr install biber biblatex",
            "CiteVault pure-Rust CSL 1.0.2 formatter (APA 7, Nature, Vancouver, IEEE, Chicago, Harvard)",
        ),
        (
            "python3",
            "LabBench & DataLoom",
            find_on_path("python3").is_some(),
            find_on_path("python3").map(|p| p.display().to_string()).unwrap_or_default(),
            "User-space uv/Python (zero sudo): curl -LsSf https://astral.sh/uv/install.sh | sh && uv python install 3.12",
            "User-space uv/Python (zero Admin): irm https://astral.sh/uv/install.ps1 | iex; uv python install 3.12",
            "DataLoom pure-Rust ETL, GridCalc spreadsheet engine, StatLens stats, and VectorPlot SVG",
        ),
        (
            "Rscript",
            "LabBench & StatLens",
            find_on_path("Rscript").is_some(),
            find_on_path("Rscript").map(|p| p.display().to_string()).unwrap_or_default(),
            "User-space R via rig/conda-forge or user prefix with R_LIBS_USER=~/R/library (zero sudo)",
            "User-space R installer to %LOCALAPPDATA%\\Programs\\R (zero Admin)",
            "StatLens pure-Rust statistics (t-test, Mann-Whitney, Fisher, Clopper-Pearson, BH/Holm, OLS, KM, ROC/PR)",
        ),
        (
            "mistral.rs",
            "LocalMuse (Turbo-Eco q8_0)",
            mistral_bin.is_some()
                || backend.as_ref().is_some_and(|b| b.kind.as_str() == "mistral_rs_openai_loopback"),
            mistral_bin
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| DEFAULT_MISTRALRS_ENDPOINT.to_string()),
            "cargo install --locked mistralrs-cli && mistralrs-server --port 1234 --isq q8_0 (bind 127.0.0.1 only)",
            "cargo install --locked mistralrs-cli; mistralrs-server --port 1234 --isq q8_0 (bind 127.0.0.1 only)",
            "LocalMuse 66-Skill Always-On Auto-Router + Deterministic Zero-LLM pure-Rust analyzer",
        ),
        (
            "ollama",
            "LocalMuse (Loopback)",
            ollama_bin.is_some()
                || backend.as_ref().is_some_and(|b| b.kind.as_str() == "ollama_loopback"),
            ollama_bin
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| DEFAULT_OLLAMA_ENDPOINT.to_string()),
            "Extract rootless Linux tarball to ~/.local/bin/ollama; launch with OLLAMA_HOST=127.0.0.1:11434 ollama serve",
            "User-space Ollama installer to %LOCALAPPDATA%\\Programs\\Ollama; set OLLAMA_HOST=127.0.0.1:11434",
            "LocalMuse 66-Skill Always-On Auto-Router + Deterministic Zero-LLM pure-Rust analyzer",
        ),
    ];

    let tools_json: Vec<JsonValue> = entries
        .into_iter()
        .map(|(tool, module, installed, path, unix_cmd, win_cmd, fallback)| {
            let mut m = BTreeMap::new();
            m.insert("tool".into(), JsonValue::String(tool.into()));
            m.insert("module".into(), JsonValue::String(module.into()));
            m.insert("installed".into(), JsonValue::Bool(installed));
            m.insert("location".into(), JsonValue::String(path));
            m.insert("rootless_no_sudo".into(), JsonValue::Bool(true));
            m.insert("linux_macos_cmd".into(), JsonValue::String(unix_cmd.into()));
            m.insert("windows_cmd".into(), JsonValue::String(win_cmd.into()));
            m.insert("fallback_when_absent".into(), JsonValue::String(fallback.into()));
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert("module".into(), JsonValue::String("CareKit".into()));
    root.insert("version".into(), JsonValue::String(env!("CARGO_PKG_VERSION").into()));
    root.insert("rootless_policy".into(), JsonValue::String("strict_unprivileged_zero_sudo".into()));
    root.insert("recommended_quantization".into(), JsonValue::String("q8_0 (Turbo-Eco, <=16 GB RAM)".into()));
    if let Some(b) = backend {
        root.insert("detected_ai_backend".into(), b.to_json());
    }
    root.insert("tool_count".into(), JsonValue::Number(tools_json.len() as f64));
    root.insert("tools".into(), JsonValue::Array(tools_json));
    JsonValue::Object(root)
}

/// Parses all physical medium names and CLI/API shorthand aliases (`business_card`,
/// `journal_single`, `journal_double`, `a4_thesis`, `slide_16x9`, `a1_poster`, `a0_poster`).
pub fn parse_physical_medium(raw: &str) -> Result<PhysicalMedium> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    let mapped = match norm.as_str() {
        "journal_single" => "journal_single_col",
        "journal_double" => "journal_double_col",
        "a1_poster" => "iso_a1_poster",
        "a0_poster" => "iso_a0_poster",
        _ => norm.as_str(),
    };
    PhysicalMedium::parse(mapped)
}

fn scan_orphaned_tmps_readonly(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if fs::symlink_metadata(&path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules") {
                continue;
            }
            scan_orphaned_tmps_readonly(root, &path, out);
        } else if name.contains(".heyho.tmp.") || name.contains(".tmp.") {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn find_on_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(bin);
        if cand.is_file() {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            let cand_exe = dir.join(format!("{bin}.exe"));
            if cand_exe.is_file() {
                return Some(cand_exe);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// ShieldScan Anti-Phishing Scanner (`hey-ho phishing-scan`)
// ---------------------------------------------------------------------------

struct FilePhishingFinding {
    file: String,
    finding: PhishingFinding,
}

fn cmd_phishing_scan(args: &[String]) -> Result<()> {
    let target = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho phishing-scan <path> [--json]".into())
    })?;
    let as_json = args.iter().any(|a| a == "--json");
    let (files_scanned, findings) = scan_path_for_phishing(Path::new(target))?;

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("passed".into(), JsonValue::Bool(findings.is_empty()));
        root.insert(
            "files_scanned".into(),
            JsonValue::Number(files_scanned as f64),
        );
        root.insert(
            "finding_count".into(),
            JsonValue::Number(findings.len() as f64),
        );
        let arr: Vec<JsonValue> = findings
            .iter()
            .map(|item| {
                let mut obj = match item.finding.to_json() {
                    JsonValue::Object(m) => m,
                    _ => BTreeMap::new(),
                };
                obj.insert("file".into(), JsonValue::String(item.file.clone()));
                JsonValue::Object(obj)
            })
            .collect();
        root.insert("findings".into(), JsonValue::Array(arr));
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else {
        println!(
            "[ShieldScan Anti-Phishing] {}: files={}, findings={}",
            if findings.is_empty() { "CLEAN" } else { "BLOCKED" },
            files_scanned,
            findings.len()
        );
        for item in &findings {
            println!(
                "  [{} · {}] {}:L{} — {} ({})",
                item.finding.severity,
                item.finding.category.as_str(),
                item.file,
                item.finding.line,
                item.finding.matched,
                item.finding.explanation
            );
        }
    }

    if findings.is_empty() {
        Ok(())
    } else {
        Err(HeyHoError::SecurityViolation(format!(
            "ShieldScan phishing scan detected {} deceptive link or scam finding(s)",
            findings.len()
        )))
    }
}

fn scan_path_for_phishing(path: &Path) -> Result<(usize, Vec<FilePhishingFinding>)> {
    if !path.exists() {
        return Err(HeyHoError::NotFound(format!(
            "target path not found: {}",
            path.display()
        )));
    }
    let mut results = Vec::new();
    let mut scanned = 0usize;

    if path.is_file() {
        let label = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".into());
        scan_single_file_phishing(path, &label, &mut scanned, &mut results)?;
    } else {
        let mut stack = vec![path.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            entries.sort();
            for p in entries {
                if fs::symlink_metadata(&p)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(true)
                {
                    continue;
                }
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                if p.is_dir() {
                    if matches!(name.as_str(), ".git" | "target" | "node_modules") {
                        continue;
                    }
                    stack.push(p);
                } else if p.is_file() {
                    let rel = p
                        .strip_prefix(path)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    scan_single_file_phishing(&p, &rel, &mut scanned, &mut results)?;
                }
            }
        }
    }

    Ok((scanned, results))
}

fn scan_single_file_phishing(
    path: &Path,
    label: &str,
    scanned: &mut usize,
    out: &mut Vec<FilePhishingFinding>,
) -> Result<()> {
    let raw = fs::read(path)?;
    let is_office_zip = raw.starts_with(b"PK\x03\x04")
        && matches!(
            path.extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("docx" | "odt" | "xlsx" | "pptx")
        );
    if is_office_zip {
        *scanned += 1;
        if let Ok(zr) = ZipReader::from_bytes(&raw) {
            for ent in zr.entries() {
                if ent.name.ends_with(".xml") || ent.name.ends_with(".rels") {
                    if let Ok(xml) = std::str::from_utf8(&ent.data) {
                        let sub = format!("{label}:{}", ent.name);
                        for f in scan_phishing_and_scam_links(xml) {
                            out.push(FilePhishingFinding {
                                file: sub.clone(),
                                finding: f,
                            });
                        }
                    }
                }
            }
        }
        return Ok(());
    }
    if raw.iter().take(4096).any(|&b| b == 0) {
        return Ok(());
    }
    *scanned += 1;
    let text = String::from_utf8_lossy(&raw);
    for f in scan_phishing_and_scam_links(&text) {
        out.push(FilePhishingFinding {
            file: label.to_string(),
            finding: f,
        });
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CipherGate CLI (`hey-ho gate`) — NEVER echoes plaintext passwords
// ---------------------------------------------------------------------------

fn read_passwords_for_gate(args: &[String], need_two: bool) -> Result<(String, Option<String>)> {
    if args.iter().any(|a| a == "--password-stdin") {
        let stdin = io::stdin();
        let mut lines = stdin.lock().lines();
        let first = lines
            .next()
            .ok_or_else(|| HeyHoError::InvalidFormat("expected passphrase on stdin".into()))??
            .trim_end_matches(['\r', '\n'])
            .to_string();
        let second = if need_two {
            let s = lines
                .next()
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(
                        "expected second line (new passphrase) on stdin".into(),
                    )
                })??
                .trim_end_matches(['\r', '\n'])
                .to_string();
            Some(s)
        } else {
            None
        };
        return Ok((first, second));
    }

    let first = flag_value(args, "--password")
        .or_else(|| flag_value(args, "--pass"))
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "supply passphrase via --password <pw> or --password-stdin".into(),
            )
        })?
        .to_string();
    let second = if need_two {
        let s = flag_value(args, "--new-password")
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "supply new passphrase via --new-password <pw> or --password-stdin (2 lines)".into(),
                )
            })?
            .to_string();
        Some(s)
    } else {
        None
    };
    Ok((first, second))
}

fn cmd_gate(args: &[String]) -> Result<()> {
    let action = args.first().map(String::as_str).unwrap_or("");
    let root = flag_value(args, "--root")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let as_json = args.iter().any(|a| a == "--json");
    let iterations = flag_value(args, "--iterations").and_then(|s| s.parse::<u32>().ok());

    match action {
        "status" => {
            let st = ProjectPasswordGate::status(&root)?;
            if as_json {
                println!("{}", st.to_json().to_pretty_string());
            } else if st.enabled {
                println!(
                    "[CipherGate] ENABLED (KDF={}, {} iters, encrypt_at_rest={}, failed_attempts={}, locked_out={})",
                    st.kdf, st.iterations, st.encrypt_at_rest, st.failed_attempts, st.locked_out
                );
                if let Some(h) = st.hint {
                    println!("  Hint: {h}");
                }
            } else {
                println!("[CipherGate] DISABLED for {}", root.display());
            }
            Ok(())
        }
        "enable" => {
            let (pw, _) = read_passwords_for_gate(args, false)?;
            let hint = flag_value(args, "--hint");
            let encrypt_at_rest = args.iter().any(|a| a == "--encrypt-at-rest");
            let st = ProjectPasswordGate::enable(&root, &pw, hint, encrypt_at_rest, iterations)?;
            if as_json {
                println!("{}", st.to_json().to_pretty_string());
            } else {
                println!(
                    "[CipherGate] Enabled for {} (KDF={}, {} iters, encrypt_at_rest={}).",
                    root.display(),
                    st.kdf,
                    st.iterations,
                    st.encrypt_at_rest
                );
            }
            Ok(())
        }
        "unlock" => {
            let (pw, _) = read_passwords_for_gate(args, false)?;
            let outcome = ProjectPasswordGate::verify(&root, &pw)?;
            if as_json {
                println!("{}", outcome.to_json().to_pretty_string());
            }
            match outcome {
                GateVerifyOutcome::Unlocked => {
                    if !as_json {
                        println!("[CipherGate] UNLOCKED: passphrase verified cleanly.");
                    }
                    Ok(())
                }
                GateVerifyOutcome::NotEnabled => {
                    if !as_json {
                        println!("[CipherGate] Not enabled for this workspace.");
                    }
                    Ok(())
                }
                GateVerifyOutcome::WrongPassword {
                    failed_attempts,
                    lockout_remaining_secs,
                } => Err(HeyHoError::IntegrityError(format!(
                    "CipherGate verification failed (failed_attempts={failed_attempts}, lockout={lockout_remaining_secs}s)"
                ))),
                GateVerifyOutcome::LockedOut { remaining_secs } => {
                    Err(HeyHoError::SecurityViolation(format!(
                        "CipherGate is locked out for {remaining_secs}s due to repeated wrong attempts"
                    )))
                }
            }
        }
        "passwd" => {
            let (cur, next) = read_passwords_for_gate(args, true)?;
            let next_pw = next.unwrap_or_default();
            let hint = flag_value(args, "--hint");
            let st =
                ProjectPasswordGate::change_password(&root, &cur, &next_pw, hint, iterations)?;
            if as_json {
                println!("{}", st.to_json().to_pretty_string());
            } else {
                println!(
                    "[CipherGate] Passphrase rotated cleanly ({} iters).",
                    st.iterations
                );
            }
            Ok(())
        }
        "disable" => {
            let (pw, _) = read_passwords_for_gate(args, false)?;
            ProjectPasswordGate::disable(&root, &pw)?;
            if as_json {
                println!(r#"{{"enabled":false}}"#);
            } else {
                println!("[CipherGate] Disabled for {}.", root.display());
            }
            Ok(())
        }
        "seal" => {
            let out_vault = flag_value(args, "--out")
                .or_else(|| flag_value(args, "-o"))
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(
                        "usage: hey-ho gate seal --root <dir> --out <vault.hhvault> [--password <pw>|--password-stdin]".into(),
                    )
                })?;
            let (pw, _) = read_passwords_for_gate(args, false)?;
            let n = ProjectPasswordGate::seal_project_vault(&root, &pw, Path::new(out_vault))?;
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("sealed_files".into(), JsonValue::Number(n as f64));
                m.insert("vault".into(), JsonValue::String(out_vault.to_string()));
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!("[CipherGate] Sealed {n} file(s) -> {out_vault}");
            }
            Ok(())
        }
        "unseal" => {
            let (pw, _) = read_passwords_for_gate(args, false)?;
            let (vault_path, target_dir) = if let Some(v) = flag_value(args, "--vault") {
                let dst = flag_value(args, "--out")
                    .or_else(|| flag_value(args, "-o"))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| root.clone());
                (PathBuf::from(v), dst)
            } else if let Some(o) = flag_value(args, "--out").or_else(|| flag_value(args, "-o")) {
                let o_path = PathBuf::from(o);
                if o_path.is_file() {
                    (o_path, root.clone())
                } else if root.is_file() {
                    (root.clone(), o_path)
                } else {
                    return Err(HeyHoError::NotFound(format!(
                        "vault archive not found at {} or {}",
                        o_path.display(),
                        root.display()
                    )));
                }
            } else {
                return Err(HeyHoError::InvalidFormat(
                    "usage: hey-ho gate unseal --root <target_dir> --out <vault.hhvault> [--password <pw>|--password-stdin]".into(),
                ));
            };
            let n = ProjectPasswordGate::unseal_project_vault(&vault_path, &target_dir, &pw)?;
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("unsealed_files".into(), JsonValue::Number(n as f64));
                m.insert(
                    "target_dir".into(),
                    JsonValue::String(target_dir.display().to_string()),
                );
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!(
                    "[CipherGate] Unsealed {n} file(s) -> {}",
                    target_dir.display()
                );
            }
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho gate <status|enable|unlock|passwd|disable|seal|unseal> --root <dir> [--password <pw> | --password-stdin] [--hint <h>] [--encrypt-at-rest] [--out <vault>]".into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// CareKit Guided Setup / Uninstall Wizard (`hey-ho wizard`)
// ---------------------------------------------------------------------------

fn cmd_wizard(args: &[String]) -> Result<()> {
    let is_uninstall = args.iter().any(|a| a == "--uninstall");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let assume_yes = args.iter().any(|a| a == "--yes" || a == "-y");
    let prefix = flag_value(args, "--prefix")
        .map(PathBuf::from)
        .unwrap_or_else(default_install_prefix);

    if is_uninstall {
        println!("[CareKit Wizard] Guided User-Space Uninstall");
        println!("  Target prefix: {}", prefix.display());
        println!("  User documents & manuscripts: NEVER touched.");
        let mut forward = vec!["--prefix".to_string(), prefix.display().to_string()];
        if dry_run {
            forward.push("--dry-run".to_string());
        }
        if assume_yes {
            forward.push("--yes".to_string());
        }
        if args.iter().any(|a| a == "--purge-config") {
            forward.push("--purge-config".to_string());
        }
        return cmd_uninstall(&forward);
    }

    if is_unsafe_prefix(&prefix) {
        return Err(HeyHoError::InvalidFormat(format!(
            "refusing unsafe install prefix: {}",
            prefix.display()
        )));
    }

    let bin_name = if cfg!(windows) { "hey-ho.exe" } else { "hey-ho" };
    let target_bin = prefix.join("bin").join(bin_name);
    let manifest_path = if cfg!(windows) {
        prefix.join("install-manifest.json")
    } else {
        prefix
            .join("share")
            .join("hey-ho")
            .join("install-manifest.json")
    };
    let current_exe = env::current_exe().ok();

    println!(
        "[CareKit Wizard] Guided User-Space Setup — hey-ho {}",
        env!("CARGO_PKG_VERSION")
    );
    println!("  1. Install prefix: {}", prefix.display());
    println!("  2. Target binary:  {}", target_bin.display());
    println!("  3. Manifest file:  {}", manifest_path.display());
    println!("  4. Optional tools: pdflatex={}, biber={}, python3={}, sqlite3={}",
        find_on_path("pdflatex").is_some(),
        find_on_path("biber").is_some(),
        find_on_path("python3").is_some(),
        find_on_path("sqlite3").is_some()
    );

    if dry_run || !assume_yes {
        println!(
            "[CareKit Wizard] {} — zero files modified. Pass `--yes` to install into {}.",
            if dry_run { "Dry-run complete" } else { "Preview mode" },
            prefix.display()
        );
        return Ok(());
    }

    if let Some(parent) = target_bin.parent() {
        fs::create_dir_all(parent)?;
    }
    if let Some(ref exe) = current_exe {
        if exe != &target_bin {
            let bytes = fs::read(exe)?;
            atomic_write_bytes(&target_bin, &bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o755))?;
            }
        }
    }
    let mut manifest = BTreeMap::new();
    manifest.insert(
        "version".into(),
        JsonValue::String(env!("CARGO_PKG_VERSION").into()),
    );
    manifest.insert(
        "prefix".into(),
        JsonValue::String(prefix.display().to_string()),
    );
    manifest.insert(
        "binary".into(),
        JsonValue::String(target_bin.display().to_string()),
    );
    atomic_write(
        &manifest_path,
        &JsonValue::Object(manifest).to_pretty_string(),
    )?;
    println!(
        "[CareKit Wizard] Installed hey-ho to {}. Add {} to PATH if needed.",
        target_bin.display(),
        prefix.join("bin").display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Existing Subcommands (hardened & module-branded)
// ---------------------------------------------------------------------------

fn cmd_mermaid(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho mermaid <in.mmd> -o <out.svg> [--theme light|dark|sepia]".into(),
        )
    })?;
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.svg>".into()))?;
    let theme = flag_value(args, "--theme")
        .map(MermaidTheme::parse)
        .unwrap_or(MermaidTheme::Light);
    let src = fs::read_to_string(input)?;
    let svg = compile_mermaid(&src, theme)?;
    atomic_write(Path::new(out), &svg)?;
    println!("[FlowSketch] Compiled diagram SVG -> {out}");
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<()> {
    let docx_path = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho audit <file.docx> [--ref <source.md>] [--json]".into(),
        )
    })?;
    let bytes = fs::read(docx_path)?;
    let ref_md = match flag_value(args, "--ref") {
        Some(p) => Some(fs::read_to_string(p)?),
        None => None,
    };
    let report = audit_docx(&bytes, ref_md.as_deref());
    if args.iter().any(|a| a == "--json") {
        println!("{}", report.to_json().to_pretty_string());
    } else {
        println!(
            "[Folio Canvas Audit] {}: xml_parts={}, words={}, tables={}, headings={}, svg_blips={}, pgNumTypes={}, ratio={:.2}",
            if report.passed { "PASSED" } else { "FAILED" },
            report.xml_parts_checked,
            report.word_count_docx,
            report.table_count,
            report.heading_count,
            report.svg_blip_count,
            report.page_num_type_count,
            report.word_ratio
        );
        for iss in &report.issues {
            println!("  [{}] {}: {}", iss.severity, iss.code, iss.message);
        }
    }
    if report.passed {
        Ok(())
    } else {
        Err(HeyHoError::IntegrityError(format!(
            "OpenXML audit failed with {} issue(s)",
            report.issues.len()
        )))
    }
}

fn cmd_search(args: &[String]) -> Result<()> {
    if args.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "usage: hey-ho search <project_dir> <query> [--limit N]".into(),
        ));
    }
    let proj_dir = Path::new(&args[0]);
    let query = &args[1];
    let limit = flag_value(args, "--limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(10);

    let proj = BinderProject::load(proj_dir)?;
    let mut index = Bm25Index::new();
    let indexed = index.index_binder(&proj)?;
    let hits = index.search(query, limit);
    println!(
        "[QuillBinder Search] Searched {indexed} document(s) for '{query}': {} hit(s)",
        hits.len()
    );
    for (rank, hit) in hits.iter().enumerate() {
        println!(
            "  {}. [{}] {} (BM25={:.3}) — {}",
            rank + 1,
            hit.doc_id,
            hit.title,
            hit.score,
            hit.snippet
        );
    }
    Ok(())
}

fn cmd_lint(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho lint <file> [--locale gb|us] [--max-words 40] [--json]".into(),
        )
    })?;
    let locale = flag_value(args, "--locale")
        .map(SpellingLocale::parse)
        .unwrap_or(SpellingLocale::EnGb);
    let max_sentence_words = flag_value(args, "--max-words")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(40);
    let text = fs::read_to_string(input)?;
    let report = lint_text(
        &text,
        &LintConfig {
            locale,
            max_sentence_words,
            preferred_terms: Vec::new(),
        },
    );
    if args.iter().any(|a| a == "--json") {
        println!("{}", report.to_json().to_pretty_string());
    } else {
        println!(
            "[StyleGuard] words={}, sentences={}, Flesch={:.1}, FK-Grade={:.1}, passive={}, walls={}, spelling={}, terminology={}",
            report.word_count,
            report.sentence_count,
            report.flesch_reading_ease,
            report.flesch_kincaid_grade,
            report.passive_count,
            report.sentence_wall_count,
            report.spelling_issue_count,
            report.terminology_issue_count
        );
        for iss in &report.issues {
            println!("  [{}] {}", iss.category, iss.message);
        }
    }
    Ok(())
}

fn cmd_bibtex(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho bibtex <file.bib|ris> [--style apa7|nature|vancouver|ieee|chicago|harvard] [--clean] [--dups]".into(),
        )
    })?;
    let style = flag_value(args, "--style")
        .map(CitationStyle::parse)
        .unwrap_or(CitationStyle::Apa7);
    let raw = fs::read_to_string(input)?;
    let (cleaned, citations) = if raw.contains("TY  - ") {
        let c = parse_ris(&raw);
        (heyho_engines::bibtex::to_bibtex(&c), c)
    } else {
        let (cl, _stats) = clean_mendeley_bibtex(&raw);
        let c = parse_bibtex(&cl);
        (cl, c)
    };
    if args.iter().any(|a| a == "--clean") {
        print!("{cleaned}");
    } else {
        for line in format_bibliography(&citations, style) {
            println!("{line}");
        }
    }
    if args.iter().any(|a| a == "--dups") {
        let dups = find_duplicates(&citations);
        println!("Duplicate groups: {}", dups.len());
        for d in dups {
            println!("  - {} ({})", d.keys.join(", "), d.reason);
        }
    }
    Ok(())
}

fn cmd_backup(args: &[String]) -> Result<()> {
    let proj_dir = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho backup <project_dir> -o <out.hhbackup.zip>".into())
    })?;
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.hhbackup.zip>".into()))?;
    let n = create_backup_zip(Path::new(proj_dir), Path::new(out))?;
    println!("[ProofSeal] Created tamper-evident backup {out} ({n} files SHA-256 hashed).");
    Ok(())
}

fn cmd_verify_backup(args: &[String]) -> Result<()> {
    let archive = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho verify-backup <archive.hhbackup.zip>".into())
    })?;
    let n = verify_backup_zip(Path::new(archive))?;
    println!("[ProofSeal] Backup VERIFIED: {n} files match SHA-256 manifest.");
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<()> {
    let port = flag_value(args, "--port")
        .or_else(|| flag_value(args, "-p"))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let root = flag_value(args, "--root").map(PathBuf::from);
    server::run_server(port, root)
}

fn cmd_privacy(args: &[String]) -> Result<()> {
    let target = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho privacy <file_or_dir> [--json]".into())
    })?;
    let report = PrivacyPreflightScanner::new().scan_path(Path::new(target))?;
    if args.iter().any(|a| a == "--json") {
        println!("{}", report.to_json().to_pretty_string());
    } else {
        println!(
            "[ShieldScan Privacy Gate] {}: files={}, findings={}",
            if report.passed { "CLEAN" } else { "BLOCKED" },
            report.files_scanned,
            report.findings.len()
        );
        for f in &report.findings {
            println!(
                "  [{}] L{}: {} ({})",
                f.severity, f.line, f.redacted_token, f.redacted_context
            );
        }
    }
    if report.passed {
        Ok(())
    } else {
        Err(HeyHoError::SecurityViolation(format!(
            "privacy pre-flight detected {} sensitive finding(s)",
            report.findings.len()
        )))
    }
}

fn cmd_vault(args: &[String]) -> Result<()> {
    let action = args.first().map(String::as_str).unwrap_or("");
    match action {
        "seal" => {
            let src = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho vault seal <src> -o <out.hhvault> --pass <pass>".into(),
                )
            })?;
            let out = flag_value(args, "-o")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.hhvault>".into()))?;
            let pass = flag_value(args, "--pass")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pass <passphrase>".into()))?;
            let n = seal_path_to_vault(Path::new(src), Path::new(out), pass, DEFAULT_PBKDF2_ITERS)?;
            println!(
                "[CipherGate] Sealed {n} file(s) -> {out} (PBKDF2-HMAC-SHA256 {DEFAULT_PBKDF2_ITERS} iters)"
            );
            Ok(())
        }
        "unseal" => {
            let src = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho vault unseal <in.hhvault> -o <dir> --pass <pass>".into(),
                )
            })?;
            let out = flag_value(args, "-o")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <target_dir>".into()))?;
            let pass = flag_value(args, "--pass")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pass <passphrase>".into()))?;
            let n = unseal_vault_to_dir(Path::new(src), Path::new(out), pass)?;
            println!("[CipherGate] Unsealed {n} file(s) -> {out}");
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho vault <seal|unseal> <path> -o <out> --pass <passphrase>".into(),
        )),
    }
}

fn cmd_omml(args: &[String]) -> Result<()> {
    let reverse = args.iter().any(|a| a == "--reverse");
    let display = args.iter().any(|a| a == "--display");
    let expr = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho omml <latex_or_xml> [--display|--reverse]".into(),
            )
        })?;
    if reverse {
        println!("{}", omml_to_latex(expr));
    } else {
        println!("{}", latex_to_omml(expr, display));
    }
    Ok(())
}

fn cmd_preflight(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "kdp" | "spine" => {
            let pages: u32 = flag_value(args, "--pages")
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
            let w: f64 = flag_value(args, "--width")
                .and_then(|s| s.parse().ok())
                .unwrap_or(6.0);
            let h: f64 = flag_value(args, "--height")
                .and_then(|s| s.parse().ok())
                .unwrap_or(9.0);
            let stock = flag_value(args, "--stock")
                .map(PaperStock::parse)
                .unwrap_or(PaperStock::White);
            let spec = calculate_kdp_spine(pages, w, h, stock, 0.125)?;
            println!("{}", spec.to_json().to_pretty_string());
            Ok(())
        }
        "pdf" => {
            let pdf_path = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho preflight pdf <in.pdf> [--pdfa-out <out.pdf>]".into(),
                )
            })?;
            let rep = if let Some(out_pdf) = flag_value(args, "--pdfa-out") {
                convert_to_pdfa_2b(Path::new(pdf_path), Path::new(out_pdf))?
            } else {
                inspect_pdf_bytes(&fs::read(pdf_path)?)
            };
            println!("{}", rep.to_json().to_pretty_string());
            if rep.passed {
                Ok(())
            } else {
                Err(HeyHoError::IntegrityError("PDF preflight failed".into()))
            }
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho preflight <spine --pages N|pdf <in.pdf> [--pdfa-out out.pdf]>".into(),
        )),
    }
}

fn cmd_ai_skills(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    if args.is_empty() || args[0] == "list" {
        let suite_filter = flag_value(args, "--suite");
        let filtered: Vec<_> = OFFLINE_AI_SKILLS
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                suite_filter
                    .map(|sf| s.suite.eq_ignore_ascii_case(sf) || s.category.to_ascii_lowercase().contains(&sf.to_ascii_lowercase()))
                    .unwrap_or(true)
            })
            .collect();
        if as_json {
            let mut root = BTreeMap::new();
            root.insert("module".into(), JsonValue::String("LocalMuse".into()));
            root.insert("count".into(), JsonValue::Number(filtered.len() as f64));
            root.insert("total_builtin".into(), JsonValue::Number(OFFLINE_AI_SKILLS.len() as f64));
            root.insert("suite_count".into(), JsonValue::Number(AI_SKILL_SUITES.len() as f64));
            root.insert("turbo_eco_quantization".into(), JsonValue::String("q8_0".into()));
            root.insert(
                "suites".into(),
                JsonValue::Array(
                    AI_SKILL_SUITES
                        .iter()
                        .map(|su| {
                            let mut sm = BTreeMap::new();
                            sm.insert("code".into(), JsonValue::String(su.code.into()));
                            sm.insert("title".into(), JsonValue::String(su.title.into()));
                            sm.insert("skill_count".into(), JsonValue::Number(su.skill_count as f64));
                            JsonValue::Object(sm)
                        })
                        .collect(),
                ),
            );
            root.insert(
                "skills".into(),
                JsonValue::Array(filtered.iter().map(|(_, s)| s.to_json()).collect()),
            );
            println!("{}", JsonValue::Object(root).to_pretty_string());
        } else {
            println!(
                "[LocalMuse] {} Offline AI Skills across {} Suites (Auto-Router + mistral.rs/Ollama/Zero-LLM + Turbo-Eco q8_0):",
                OFFLINE_AI_SKILLS.len(),
                AI_SKILL_SUITES.len()
            );
            for (idx, s) in filtered {
                println!("  #{:02} {:34} [{} · {}] {}", idx + 1, s.id, s.suite, s.category, s.name);
            }
        }
        return Ok(());
    }

    if args[0] == "auto" {
        let prompt = args.get(1).ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho ai-skills auto <prompt> [--file <doc.md>] [--model smollm2:1.7b-q8_0] [--pin <skill_id>] [--root <project_dir>] [--backend auto|mistralrs|ollama|offline] [--json]".into(),
            )
        })?;
        let doc_text = match flag_value(args, "--file") {
            Some(p) => fs::read_to_string(p)?,
            None => String::new(),
        };
        let model = flag_value(args, "--model").unwrap_or("smollm2:1.7b-q8_0");
        let pin = flag_value(args, "--pin");
        let custom_skills = match flag_value(args, "--root") {
            Some(r) => load_custom_skills(Path::new(r)).unwrap_or_default(),
            None => Vec::new(),
        };
        let backend_pref = match flag_value(args, "--backend").unwrap_or("offline") {
            "auto" => LocalBackendPreference::Auto,
            "mistralrs" | "mistral.rs" => LocalBackendPreference::PreferMistralRs,
            "ollama" => LocalBackendPreference::PreferOllama,
            _ => LocalBackendPreference::OfflineOnly,
        };
        let detected = detect_local_backend(
            backend_pref,
            DEFAULT_MISTRALRS_ENDPOINT,
            DEFAULT_OLLAMA_ENDPOINT,
            1,
        )?;
        let ollama_opt = if detected.kind.as_str() == "ollama_loopback" {
            Some(OllamaClient::default_loopback())
        } else {
            None
        };
        let res = run_auto_routed_skill(
            prompt,
            &doc_text,
            model,
            pin,
            &custom_skills,
            ollama_opt.as_ref(),
        )?;
        let ram = estimate_model_ram_gb(model);
        let mut obj = match res.to_json() {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        obj.insert("module".into(), JsonValue::String("LocalMuse".into()));
        obj.insert("max_prompt_tokens".into(), JsonValue::Number(MAX_AUTO_ROUTE_PROMPT_TOKENS as f64));
        obj.insert("backend".into(), detected.to_json());
        let mut rm = BTreeMap::new();
        rm.insert("model".into(), JsonValue::String(ram.model));
        rm.insert("estimated_ram_gb".into(), JsonValue::Number((ram.estimated_ram_gb * 100.0).round() / 100.0));
        rm.insert("fits_default_16gb".into(), JsonValue::Bool(ram.fits_default_16gb));
        rm.insert("turbo_eco_quantization".into(), JsonValue::String("q8_0".into()));
        obj.insert("ram_estimate".into(), JsonValue::Object(rm));
        println!("{}", JsonValue::Object(obj).to_pretty_string());
        return Ok(());
    }

    let (skill_id, file) = if args[0] == "run" {
        let sid = args.get(1).ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho ai-skills run <skill_id> <file> [--model smollm2:1.7b-q8_0] [--root <dir>]".into(),
            )
        })?;
        let f = args.get(2).ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho ai-skills run <skill_id> <file> [--model smollm2:1.7b-q8_0] [--root <dir>]".into(),
            )
        })?;
        (sid.as_str(), f.as_str())
    } else {
        let sid = args[0].as_str();
        let f = args.get(1).ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho ai-skills <list|auto|run> ...".into(),
            )
        })?;
        (sid, f.as_str())
    };
    let model = flag_value(args, "--model").unwrap_or("smollm2:1.7b-q8_0");
    let text = fs::read_to_string(file)?;
    let root_opt = flag_value(args, "--root").map(Path::new);
    let client = if args.iter().any(|a| a == "--offline") {
        None
    } else {
        Some(OllamaClient::default_loopback())
    };
    let res = if let Some(proj_root) = root_opt {
        run_skill_with_project(Some(proj_root), skill_id, &text, model, client.as_ref())?
    } else {
        run_offline_skill(skill_id, &text, model, client.as_ref())?
    };
    println!("{}", res.to_json().to_pretty_string());
    Ok(())
}

// ---------------------------------------------------------------------------
// Wave Q Subcommands: FlowSketch SmartArt, Multi-Scale Vector, PageLens PDF,
// FormCast Templates, OmniSync Collab, SlideCraft, SceneScript, PressForge,
// StatLens, DataLoom, GridCalc Budgets, NexusGraph, MemoDeck, TrackBoard, ProofSeal
// ---------------------------------------------------------------------------

fn cmd_smartart(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    if args.is_empty() || args[0] == "list" {
        let layouts: Vec<JsonValue> = SmartArtLayout::ALL
            .iter()
            .map(|l| JsonValue::String(l.as_str().into()))
            .collect();
        let palettes: Vec<JsonValue> = SmartArtPalette::ALL
            .iter()
            .map(|p| JsonValue::String(p.as_str().into()))
            .collect();
        if as_json {
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("FlowSketch".into()));
            m.insert("layout_count".into(), JsonValue::Number(layouts.len() as f64));
            m.insert("layouts".into(), JsonValue::Array(layouts));
            m.insert("palettes".into(), JsonValue::Array(palettes));
            println!("{}", JsonValue::Object(m).to_pretty_string());
        } else {
            println!("[FlowSketch] 9 SmartArt Layouts:");
            for l in SmartArtLayout::ALL {
                println!("  - {}", l.as_str());
            }
            println!("[FlowSketch] 4 Palettes: okabe_ito, clinical_navy, academic_sage, monochrome_print");
        }
        return Ok(());
    }

    let layout_arg = args[0].as_str();
    let outline_path = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho smartart <layout|list> <outline.md> -o <out.svg> [--palette okabe_ito] [--medium a4_thesis] [--bleed]".into(),
        )
    })?;
    let out_path = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.svg>".into()))?;
    let md = fs::read_to_string(outline_path)?;
    let mut spec = parse_smartart_outline(&md)?;
    if !layout_arg.eq_ignore_ascii_case("auto") {
        spec.layout = SmartArtLayout::parse(layout_arg)?;
    }
    if let Some(pal) = flag_value(args, "--palette") {
        spec.palette = SmartArtPalette::parse(pal)?;
    }
    let rendered = render_smartart(&spec)?;
    let include_bleed = args.iter().any(|a| a == "--bleed");
    let (final_svg, audit_json) = if let Some(med_str) = flag_value(args, "--medium") {
        let med = parse_physical_medium(med_str)?;
        let scaled = scale_svg_for_medium(&rendered.svg, med, include_bleed)?;
        let audit = audit_svg_optical_legibility(&scaled, med);
        (scaled, Some(audit.to_json()))
    } else {
        (rendered.svg.clone(), None)
    };
    atomic_write(Path::new(out_path), &final_svg)?;

    if as_json {
        let mut obj = match rendered.to_json() {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        obj.insert("output_path".into(), JsonValue::String(out_path.to_string()));
        if let Some(aj) = audit_json {
            obj.insert("optical_audit".into(), aj);
        }
        println!("{}", JsonValue::Object(obj).to_pretty_string());
    } else {
        println!(
            "[FlowSketch SmartArt] Rendered '{}' ({}) -> {out_path} ({} B)",
            rendered.layout.as_str(),
            rendered.palette.as_str(),
            final_svg.len()
        );
    }
    Ok(())
}

fn cmd_vector_scale(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    if args.first().map(String::as_str) == Some("list") {
        let specs: Vec<JsonValue> = PHYSICAL_MEDIUM_SPECS.iter().map(|s| s.to_json()).collect();
        println!("{}", JsonValue::Array(specs).to_pretty_string());
        return Ok(());
    }
    let in_svg = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho vector-scale <in.svg> -o <out.svg> --medium <business_card|journal_single|journal_double|a4_thesis|slide_16x9|a1_poster|a0_poster> [--bleed] [--json]".into(),
        )
    })?;
    let out_svg = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.svg>".into()))?;
    let med_str = flag_value(args, "--medium").unwrap_or("a4_thesis");
    let include_bleed = args.iter().any(|a| a == "--bleed");
    let medium = parse_physical_medium(med_str)?;
    let raw_svg = fs::read_to_string(in_svg)?;
    let scaled = scale_svg_for_medium(&raw_svg, medium, include_bleed)?;
    atomic_write(Path::new(out_svg), &scaled)?;
    let audit = audit_svg_optical_legibility(&scaled, medium);
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("VectorPlot".into()));
        m.insert("output_path".into(), JsonValue::String(out_svg.to_string()));
        m.insert("medium".into(), medium.spec().to_json());
        m.insert("include_bleed".into(), JsonValue::Bool(include_bleed));
        m.insert("optical_audit".into(), audit.to_json());
        println!("{}", JsonValue::Object(m).to_pretty_string());
    } else {
        println!(
            "[VectorPlot Multi-Scale] Scaled {in_svg} -> {out_svg} ({}, bleed={include_bleed}, audit={})",
            medium.spec().display_name,
            if audit.is_pass() { "PASS" } else { "REVIEW" }
        );
    }
    Ok(())
}

fn cmd_dpi_check(args: &[String]) -> Result<()> {
    if args.len() < 4 {
        return Err(HeyHoError::InvalidFormat(
            "usage: hey-ho dpi-check <img_file> <w_mm> <h_mm> <medium> [--json]".into(),
        ));
    }
    let img_path = &args[0];
    let w_mm: f64 = args[1]
        .parse()
        .map_err(|_| HeyHoError::InvalidFormat(format!("invalid width_mm '{}'", args[1])))?;
    let h_mm: f64 = args[2]
        .parse()
        .map_err(|_| HeyHoError::InvalidFormat(format!("invalid height_mm '{}'", args[2])))?;
    let medium = parse_physical_medium(&args[3])?;
    let bytes = fs::read(img_path)?;
    let rep = check_effective_raster_dpi(&bytes, w_mm, h_mm, medium);
    if args.iter().any(|a| a == "--json") {
        println!("{}", rep.to_json().to_pretty_string());
    } else {
        println!(
            "[PressForge DPI Check] {} ({}x{} px @ {:.1}x{:.1} mm on {}): {:.1} DPI (min {}, target {}) — {}",
            img_path,
            rep.pixel_width,
            rep.pixel_height,
            w_mm,
            h_mm,
            medium.spec().display_name,
            rep.effective_dpi,
            rep.min_effective_dpi,
            rep.target_dpi,
            rep.message
        );
    }
    Ok(())
}

fn pdf_metadata_to_json(meta: &PdfMetadata) -> JsonValue {
    let mut m = BTreeMap::new();
    if let Some(ref v) = meta.title {
        m.insert("title".into(), JsonValue::String(v.clone()));
    }
    if let Some(ref v) = meta.author {
        m.insert("author".into(), JsonValue::String(v.clone()));
    }
    if let Some(ref v) = meta.subject {
        m.insert("subject".into(), JsonValue::String(v.clone()));
    }
    if let Some(ref v) = meta.keywords {
        m.insert("keywords".into(), JsonValue::String(v.clone()));
    }
    if let Some(ref v) = meta.creator {
        m.insert("creator".into(), JsonValue::String(v.clone()));
    }
    if let Some(ref v) = meta.producer {
        m.insert("producer".into(), JsonValue::String(v.clone()));
    }
    JsonValue::Object(m)
}

fn cmd_pdf(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let as_json = args.iter().any(|a| a == "--json");
    match sub {
        "native" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf native <in.md> -o <out.pdf> [--title TITLE]".into())
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let md = fs::read_to_string(input)?;
            let default_title = Path::new(input)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("Document");
            let title = flag_value(args, "--title").unwrap_or(default_title);
            let bytes = markdown_to_native_pdf_bytes(&md, title)?;
            atomic_write_bytes(Path::new(out), &bytes)?;
            println!("[PageLens Zero-TeX PDF] Wrote native PDF 1.4 -> {out} ({} bytes)", bytes.len());
            Ok(())
        }
        "info" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf info <in.pdf> [--json]".into())
            })?;
            let bytes = fs::read(input)?;
            let pages = inspect_pdf_pages(&bytes)?;
            let meta = read_pdf_metadata(&bytes)?;
            let annots = extract_pdf_annotations(&bytes).unwrap_or_default();
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("PageLens".into()));
            m.insert("page_count".into(), JsonValue::Number(pages.len() as f64));
            m.insert("bytes".into(), JsonValue::Number(bytes.len() as f64));
            m.insert("metadata".into(), pdf_metadata_to_json(&meta));
            m.insert("annotations_count".into(), JsonValue::Number(annots.len() as f64));
            m.insert(
                "pages".into(),
                JsonValue::Array(
                    pages
                        .iter()
                        .map(|p| {
                            let mut pm = BTreeMap::new();
                            pm.insert("page_number".into(), JsonValue::Number(p.page_number as f64));
                            pm.insert("width_pt".into(), JsonValue::Number((p.media_box[2] - p.media_box[0]).abs()));
                            pm.insert("height_pt".into(), JsonValue::Number((p.media_box[3] - p.media_box[1]).abs()));
                            pm.insert("rotate".into(), JsonValue::Number(f64::from(p.rotate)));
                            pm.insert("annotation_count".into(), JsonValue::Number(p.annotation_count as f64));
                            JsonValue::Object(pm)
                        })
                        .collect(),
                ),
            );
            if as_json {
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!(
                    "[PageLens] {input}: {} page(s), {} bytes, {} annotation(s)",
                    pages.len(),
                    bytes.len(),
                    annots.len()
                );
            }
            Ok(())
        }
        "merge" => {
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("usage: hey-ho pdf merge <a.pdf> <b.pdf> [...] -o <out.pdf>".into()))?;
            let mut input_paths = Vec::new();
            let mut i = 1usize;
            while i < args.len() {
                if matches!(args[i].as_str(), "-o" | "--output") {
                    i += 2;
                    continue;
                }
                if !args[i].starts_with('-') {
                    input_paths.push(args[i].clone());
                }
                i += 1;
            }
            if input_paths.len() < 2 {
                return Err(HeyHoError::InvalidFormat("pdf merge requires at least 2 input PDFs".into()));
            }
            let buffers: Vec<Vec<u8>> = input_paths
                .iter()
                .map(fs::read)
                .collect::<std::io::Result<Vec<_>>>()?;
            let slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
            let merged = merge_pdfs(&slices)?;
            atomic_write_bytes(Path::new(out), &merged)?;
            println!("[PageLens] Merged {} PDFs -> {out} ({} bytes)", slices.len(), merged.len());
            Ok(())
        }
        "split" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf split <in.pdf> --pages <1-3,5> -o <out.pdf>".into())
            })?;
            let spec = flag_value(args, "--pages")
                .or_else(|| args.get(2).filter(|s| !s.starts_with('-')).map(String::as_str))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pages <page_spec>".into()))?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let bytes = fs::read(input)?;
            let split_bytes = split_pdf(&bytes, spec)?;
            atomic_write_bytes(Path::new(out), &split_bytes)?;
            println!("[PageLens] Split pages '{spec}' -> {out} ({} bytes)", split_bytes.len());
            Ok(())
        }
        "rotate" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf rotate <in.pdf> --degrees <90|180|270> [--pages <spec>] [--relative] -o <out.pdf>".into())
            })?;
            let degrees: i32 = flag_value(args, "--degrees")
                .or_else(|| flag_value(args, "-d"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(90);
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let relative = args.iter().any(|a| a == "--relative");
            let bytes = fs::read(input)?;
            let total = inspect_pdf_pages(&bytes)?.len();
            let selected: Vec<usize> = if let Some(spec) = flag_value(args, "--pages") {
                parse_page_spec(spec, total)?
            } else {
                (1..=total).collect()
            };
            let ops: Vec<PageTransform> = (1..=total)
                .map(|p| {
                    if selected.contains(&p) {
                        if relative {
                            PageTransform::add_rotation(p, degrees)
                        } else {
                            PageTransform::set_rotation(p, degrees)
                        }
                    } else {
                        PageTransform::keep(p)
                    }
                })
                .collect();
            let rotated = reorder_delete_rotate_pages(&bytes, &ops)?;
            atomic_write_bytes(Path::new(out), &rotated)?;
            println!("[PageLens] Rotated {} page(s) by {degrees} deg -> {out}", selected.len());
            Ok(())
        }
        "annotate" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf annotate <in.pdf> --page <N> --text <note> [--kind text|highlight] [--author <name>] -o <out.pdf>".into())
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let page: usize = flag_value(args, "--page")
                .and_then(|s| s.parse().ok())
                .unwrap_or(1);
            let text = flag_value(args, "--text").unwrap_or("PageLens annotation");
            let author = flag_value(args, "--author").map(str::to_string);
            let kind = match flag_value(args, "--kind").unwrap_or("text") {
                "highlight" => PdfAnnotationKind::Highlight,
                _ => PdfAnnotationKind::Text,
            };
            let rect = [72.0, 680.0, 240.0, 720.0];
            let annot = PdfAnnotationSpec {
                page,
                kind,
                rect,
                contents: text.to_string(),
                author,
                color: [1.0, 0.92, 0.23],
                quad_points: None,
            };
            let bytes = fs::read(input)?;
            let out_bytes = add_pdf_annotations(&bytes, &[annot])?;
            atomic_write_bytes(Path::new(out), &out_bytes)?;
            println!("[PageLens] Added annotation on page {page} -> {out}");
            Ok(())
        }
        "stamp" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf stamp <in.pdf> [--watermark <txt>] [--header <txt>] [--footer <txt>] [--page-numbers] -o <out.pdf>".into())
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let opts = PdfStampOptions {
                watermark_text: flag_value(args, "--watermark").map(str::to_string),
                header_text: flag_value(args, "--header").map(str::to_string),
                footer_text: flag_value(args, "--footer").map(str::to_string),
                include_page_numbers: args.iter().any(|a| a == "--page-numbers"),
                ..PdfStampOptions::default()
            };
            let bytes = fs::read(input)?;
            let out_bytes = stamp_pdf(&bytes, &opts)?;
            atomic_write_bytes(Path::new(out), &out_bytes)?;
            println!("[PageLens] Stamped PDF -> {out} ({} bytes)", out_bytes.len());
            Ok(())
        }
        "metadata" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf metadata <in.pdf> [--title T] [--author A] [--subject S] [--keywords K] [-o <out.pdf>] [--json]".into())
            })?;
            let bytes = fs::read(input)?;
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                let mut meta = read_pdf_metadata(&bytes)?;
                if let Some(v) = flag_value(args, "--title") {
                    meta.title = Some(v.to_string());
                }
                if let Some(v) = flag_value(args, "--author") {
                    meta.author = Some(v.to_string());
                }
                if let Some(v) = flag_value(args, "--subject") {
                    meta.subject = Some(v.to_string());
                }
                if let Some(v) = flag_value(args, "--keywords") {
                    meta.keywords = Some(v.to_string());
                }
                let updated = edit_pdf_metadata(&bytes, &meta)?;
                atomic_write_bytes(Path::new(out), &updated)?;
                println!("[PageLens] Updated PDF metadata -> {out}");
            } else {
                let meta = read_pdf_metadata(&bytes)?;
                println!("{}", pdf_metadata_to_json(&meta).to_pretty_string());
            }
            Ok(())
        }
        "scrub" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf scrub <in.pdf> -o <out.pdf>".into())
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let bytes = fs::read(input)?;
            let scrubbed = scrub_pdf_metadata(&bytes)?;
            atomic_write_bytes(Path::new(out), &scrubbed)?;
            println!("[PageLens] Scrubbed PDF metadata -> {out} ({} bytes)", scrubbed.len());
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho pdf <info|merge|split|rotate|annotate|stamp|metadata|scrub|native> ...".into(),
        )),
    }
}

fn cmd_templates(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let as_json = args.iter().any(|a| a == "--json");
    match sub {
        "list" => {
            if let Some(cat_str) = flag_value(args, "--category") {
                let needle = cat_str.to_ascii_lowercase();
                let cat = TemplateCategory::all()
                    .into_iter()
                    .find(|c| c.label().to_ascii_lowercase().contains(&needle))
                    .ok_or_else(|| HeyHoError::InvalidFormat(format!("unknown template category '{cat_str}'")))?;
                let items = list_templates_by_category(cat);
                if as_json {
                    println!(
                        "{}",
                        JsonValue::Array(items.iter().map(|t| t.to_json(false)).collect())
                            .to_pretty_string()
                    );
                } else {
                    println!("[FormCast] {} templates in '{}':", items.len(), cat.label());
                    for t in items {
                        println!("  {:30} {}", t.id, t.name);
                    }
                }
            } else if as_json {
                println!("{}", templates_catalog_json().to_pretty_string());
            } else {
                let all = list_templates();
                println!("[FormCast] {} Built-In Commercially-Safe Templates:", all.len());
                for t in all {
                    println!("  {:30} [{}] {}", t.id, t.category.label(), t.name);
                }
            }
            Ok(())
        }
        "render" => {
            let id = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho templates render <template_id> [-o <out>] [--var key=val] [--json]".into())
            })?;
            let tpl = get_template(id)
                .ok_or_else(|| HeyHoError::NotFound(format!("FormCast template '{id}' not found")))?;
            let mut vars = BTreeMap::new();
            for pair in args.windows(2) {
                if pair[0] == "--var" {
                    if let Some((k, v)) = pair[1].split_once('=') {
                        vars.insert(k.trim().to_string(), v.trim().to_string());
                    }
                }
            }
            let rendered = if vars.is_empty() {
                tpl.content.to_string()
            } else {
                let (txt, _, _) =
                    render_merge_template(tpl.content, &vars, MailMergeEscapeContext::Markdown);
                txt
            };
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &rendered)?;
                println!("[FormCast] Rendered '{}' -> {out}", tpl.id);
            } else if as_json {
                println!("{}", tpl.to_json(true).to_pretty_string());
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        "mail-merge" => {
            let tpl_arg = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho templates mail-merge <template_file_or_id> --data <data.csv|tsv|json> --out-dir <dir> [--fmt md|html|latex|xml|docx] [--json]".into())
            })?;
            let data_path = flag_value(args, "--data")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --data <file>".into()))?;
            let out_dir = flag_value(args, "--out-dir")
                .or_else(|| flag_value(args, "-o"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --out-dir <dir>".into()))?;
            let tpl_text = if Path::new(tpl_arg).is_file() {
                fs::read_to_string(tpl_arg)?
            } else if let Some(t) = get_template(tpl_arg) {
                t.content.to_string()
            } else {
                return Err(HeyHoError::NotFound(format!("template file or id '{tpl_arg}' not found")));
            };
            let data_text = fs::read_to_string(data_path)?;
            let output_format = match flag_value(args, "--fmt").unwrap_or("md") {
                "html" => MailMergeFormat::Html,
                "latex" | "tex" => MailMergeFormat::Latex,
                "xml" => MailMergeFormat::Xml,
                "docx" => MailMergeFormat::Docx,
                _ => MailMergeFormat::Markdown,
            };
            let opts = MailMergeOptions {
                output_format,
                data_format: MailMergeDataFormat::Auto,
                filename_pattern: flag_value(args, "--pattern").map(str::to_string),
                strict_missing_fields: args.iter().any(|a| a == "--strict"),
                docx_options: DocxOptions::default(),
            };
            let rep = run_mail_merge(&tpl_text, &data_text, &opts)?;
            fs::create_dir_all(out_dir)?;
            for rec in &rep.outputs {
                atomic_write_bytes(&Path::new(out_dir).join(&rec.suggested_filename), &rec.rendered_bytes)?;
            }
            if as_json {
                println!("{}", rep.to_json().to_pretty_string());
            } else {
                println!(
                    "[FormCast Mail Merge] Processed {} record(s) ({} substitutions) -> {out_dir}",
                    rep.records_processed, rep.total_substitutions
                );
            }
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho templates <list|render|mail-merge> ...".into(),
        )),
    }
}

fn cmd_collab(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let as_json = args.iter().any(|a| a == "--json");
    match sub {
        "merge" => {
            if args.len() < 4 {
                return Err(HeyHoError::InvalidFormat(
                    "usage: hey-ho collab merge <base> <ours> <theirs> [-o <out>] [--ours-label L1] [--theirs-label L2] [--json]".into(),
                ));
            }
            let base = fs::read_to_string(&args[1])?;
            let ours = fs::read_to_string(&args[2])?;
            let theirs = fs::read_to_string(&args[3])?;
            let ours_lbl = flag_value(args, "--ours-label").unwrap_or("OURS");
            let theirs_lbl = flag_value(args, "--theirs-label").unwrap_or("THEIRS");
            let res = merge_three_way_labeled(&base, &ours, &theirs, ours_lbl, theirs_lbl);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &res.merged)?;
            }
            if as_json {
                println!("{}", res.to_json().to_pretty_string());
            } else {
                println!(
                    "[ChronoDiff 3-Way Merge] clean={}, conflicts={}",
                    res.clean,
                    res.conflicts.len()
                );
            }
            Ok(())
        }
        "review-create" => {
            let base_path = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho collab review-create <base_doc> -o <out.hhreview> --reviewer <name> [--project <title>] [--comment <txt>] [--pass <pw>]".into(),
                )
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.hhreview>".into()))?;
            let reviewer = flag_value(args, "--reviewer").unwrap_or("Reviewer");
            let project = flag_value(args, "--project").unwrap_or("Hey-Ho Project");
            let base_bytes = fs::read(base_path)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let comments = match flag_value(args, "--comment") {
                Some(txt) => vec![ReviewComment {
                    id: "c1".into(),
                    author: reviewer.into(),
                    document_path: base_path.clone(),
                    paragraph_index: 0,
                    body: txt.into(),
                    created_epoch: now,
                    resolved: false,
                }],
                None => Vec::new(),
            };
            let bundle = create_review_bundle(
                format!("rev-{now}"),
                project,
                reviewer,
                &base_bytes,
                comments,
                Vec::new(),
                BTreeMap::new(),
                None,
            )?;
            let pass = flag_value(args, "--pass");
            let iters = flag_value(args, "--iterations")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(DEFAULT_PBKDF2_ITERS);
            write_review_bundle_file(Path::new(out), &bundle, pass, iters)?;
            if as_json {
                println!("{}", bundle.to_json().to_pretty_string());
            } else {
                println!(
                    "[OmniSync] Wrote .hhreview bundle -> {out} (encrypted={})",
                    pass.is_some()
                );
            }
            Ok(())
        }
        "review-verify" => {
            let review_path = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho collab review-verify <in.hhreview> [--base <base_doc>] [--pass <pw>] [--json]".into(),
                )
            })?;
            let pass = flag_value(args, "--pass");
            let bundle = read_review_bundle_file(Path::new(review_path), pass)?;
            let base_bytes = match flag_value(args, "--base") {
                Some(p) => Some(fs::read(p)?),
                None => None,
            };
            verify_review_bundle(&bundle, base_bytes.as_deref(), None)?;
            if as_json {
                println!("{}", bundle.to_json().to_pretty_string());
            } else {
                println!(
                    "[OmniSync] VERIFIED .hhreview '{}' by '{}' ({} comment(s))",
                    bundle.bundle_id,
                    bundle.reviewer,
                    bundle.comments.len()
                );
            }
            Ok(())
        }
        "lan-pin" => {
            let peer = flag_value(args, "--peer-id").unwrap_or("heyho-host");
            let ip = flag_value(args, "--ip").unwrap_or("127.0.0.1");
            let ttl: u64 = flag_value(args, "--ttl")
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_PAIRING_TTL_SECS);
            let sess = LanPairingSession::initiate(peer, ip, ttl)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("OmniSync".into()));
            m.insert("session_id".into(), JsonValue::String(sess.session_id().into()));
            m.insert("host_peer_id".into(), JsonValue::String(sess.host_peer_id().into()));
            m.insert("host_ip".into(), JsonValue::String(sess.host_ip().to_string()));
            m.insert("pin".into(), JsonValue::String(sess.pin().into()));
            m.insert("challenge_nonce_hex".into(), JsonValue::String(sess.challenge_nonce_hex().into()));
            m.insert("expires_epoch".into(), JsonValue::Number(sess.expires_epoch() as f64));
            if as_json {
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!(
                    "[OmniSync LAN Pairing] Session {} on {} — 6-digit PIN: {} (TTL {}s)",
                    sess.session_id(),
                    sess.host_ip(),
                    sess.pin(),
                    ttl
                );
            }
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho collab <merge|review-create|review-verify|lan-pin> ...".into(),
        )),
    }
}

fn cmd_slides(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho slides <in.md> [--fmt pptx|beamer|html|pacing] [-o <out>] [--json]".into(),
        )
    })?;
    let src = fs::read_to_string(input)?;
    let deck = parse_slide_deck(&src);
    let fmt = flag_value(args, "--fmt").unwrap_or("pacing").to_ascii_lowercase();
    match fmt.as_str() {
        "pptx" => {
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pptx>".into()))?;
            let bytes = export_slides_pptx(&deck)?;
            write_verified_archive_file(Path::new(out), &bytes)?;
            println!("[SlideCraft] Exported {} slide(s) -> {out}", deck.slides.len());
        }
        "beamer" | "tex" => {
            let tex = export_beamer_tex(&deck);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &tex)?;
                println!("[SlideCraft] Exported Beamer LaTeX -> {out}");
            } else {
                print!("{tex}");
            }
        }
        "html" | "reveal" => {
            let html = export_reveal_html(&deck);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &html)?;
                println!("[SlideCraft] Exported standalone HTML slides -> {out}");
            } else {
                print!("{html}");
            }
        }
        _ => {
            let rep = deck.estimate_pacing();
            println!("{}", rep.to_json().to_pretty_string());
        }
    }
    Ok(())
}

fn cmd_screenplay(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho screenplay <in.fountain> [--fmt html|md|tex|docx] [-o <out>]".into(),
        )
    })?;
    let src = fs::read_to_string(input)?;
    let script = parse_fountain(&src);
    let fmt = flag_value(args, "--fmt").unwrap_or("html").to_ascii_lowercase();
    match fmt.as_str() {
        "docx" => {
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.docx>".into()))?;
            let bytes = export_fountain_docx_bytes(&script, &DocxOptions::default())?;
            write_verified_archive_file(Path::new(out), &bytes)?;
            println!("[SceneScript] Exported '{}' -> {out}", script.title());
        }
        "md" | "markdown" => {
            let txt = export_fountain_markdown(&script);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &txt)?;
            } else {
                print!("{txt}");
            }
        }
        "tex" | "latex" => {
            let txt = export_fountain_latex(&script, true);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &txt)?;
            } else {
                print!("{txt}");
            }
        }
        _ => {
            let html = export_fountain_html(&script, true);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &html)?;
            } else {
                print!("{html}");
            }
        }
    }
    Ok(())
}

fn cmd_epub_audit(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho epub-audit <in.epub> [--json]".into())
    })?;
    let bytes = fs::read(input)?;
    let rep = audit_epub_bytes(&bytes);
    println!("{}", rep.to_json().to_pretty_string());
    Ok(())
}

fn cmd_print_cover(args: &[String]) -> Result<()> {
    let pages: u32 = flag_value(args, "--pages")
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let title = flag_value(args, "--title").unwrap_or("Doctoral Dissertation");
    let author = flag_value(args, "--author").unwrap_or("Author");
    let w: f64 = flag_value(args, "--width")
        .and_then(|s| s.parse().ok())
        .unwrap_or(6.0);
    let h: f64 = flag_value(args, "--height")
        .and_then(|s| s.parse().ok())
        .unwrap_or(9.0);
    let stock = match flag_value(args, "--stock").unwrap_or("white") {
        "cream" => CoverPaperStock::Cream,
        "standard_color" | "color" => CoverPaperStock::StandardColor,
        "premium_color" => CoverPaperStock::PremiumColor,
        _ => CoverPaperStock::White,
    };
    let binding = match flag_value(args, "--binding").unwrap_or("paperback") {
        "hardcover" | "casewrap" => BindingType::HardcoverCasewrap,
        "jacket" | "dust_jacket" => BindingType::HardcoverDustJacket,
        _ => BindingType::Paperback,
    };
    let spec = PrintCoverSpec::from_inches(title, author, pages, w, h, stock, binding);
    let dims = calculate_print_cover(&spec)?;
    if let Some(svg_out) = flag_value(args, "--svg-out").or_else(|| flag_value(args, "-o")) {
        let svg = render_cover_template_svg(&spec)?;
        atomic_write(Path::new(svg_out), &svg)?;
    }
    println!("{}", dims.to_json().to_pretty_string());
    Ok(())
}

fn parse_csv_f64_list(raw: &str) -> Result<Vec<f64>> {
    raw.split(',')
        .map(|s| {
            s.trim()
                .parse::<f64>()
                .map_err(|_| HeyHoError::InvalidFormat(format!("invalid numeric value '{s}'")))
        })
        .collect()
}

fn cmd_stats(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "descriptive" => {
            let raw = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho stats descriptive <v1,v2,...>".into())
            })?;
            let xs = parse_csv_f64_list(raw)?;
            let st = descriptive_stats(&xs)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("StatLens".into()));
            m.insert("n".into(), JsonValue::Number(st.n as f64));
            m.insert("mean".into(), JsonValue::Number(st.mean));
            m.insert("median".into(), JsonValue::Number(st.median));
            m.insert("std".into(), JsonValue::Number(st.std));
            m.insert("min".into(), JsonValue::Number(st.min));
            m.insert("max".into(), JsonValue::Number(st.max));
            m.insert("iqr".into(), JsonValue::Number(st.iqr));
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "ttest" => {
            if args.len() < 3 {
                return Err(HeyHoError::InvalidFormat("usage: hey-ho stats ttest <x1,x2,...> <y1,y2,...>".into()));
            }
            let x = parse_csv_f64_list(&args[1])?;
            let y = parse_csv_f64_list(&args[2])?;
            let r = welch_t_test(&x, &y)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("StatLens".into()));
            m.insert("t_stat".into(), JsonValue::Number(r.t_stat));
            m.insert("df".into(), JsonValue::Number(r.df));
            m.insert("p_value".into(), JsonValue::Number(r.p_value));
            m.insert("cohens_d".into(), JsonValue::Number(r.cohens_d));
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "mann-whitney" => {
            if args.len() < 3 {
                return Err(HeyHoError::InvalidFormat("usage: hey-ho stats mann-whitney <x1,x2,...> <y1,y2,...>".into()));
            }
            let x = parse_csv_f64_list(&args[1])?;
            let y = parse_csv_f64_list(&args[2])?;
            let r = mann_whitney_u(&x, &y)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("StatLens".into()));
            m.insert("u_stat".into(), JsonValue::Number(r.u_stat));
            m.insert("z_score".into(), JsonValue::Number(r.z_score));
            m.insert("p_value".into(), JsonValue::Number(r.p_value));
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "fisher" => {
            if args.len() < 5 {
                return Err(HeyHoError::InvalidFormat("usage: hey-ho stats fisher <a> <b> <c> <d>".into()));
            }
            let a: u64 = args[1].parse().map_err(|_| HeyHoError::InvalidFormat("invalid a".into()))?;
            let b: u64 = args[2].parse().map_err(|_| HeyHoError::InvalidFormat("invalid b".into()))?;
            let c: u64 = args[3].parse().map_err(|_| HeyHoError::InvalidFormat("invalid c".into()))?;
            let d: u64 = args[4].parse().map_err(|_| HeyHoError::InvalidFormat("invalid d".into()))?;
            let r = fisher_exact_2x2(a, b, c, d)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("StatLens".into()));
            m.insert("p_two_sided".into(), JsonValue::Number(r.p_two_sided));
            m.insert("p_less".into(), JsonValue::Number(r.p_less));
            m.insert("p_greater".into(), JsonValue::Number(r.p_greater));
            if let Some(or) = r.odds_ratio {
                m.insert("odds_ratio".into(), JsonValue::Number(or));
            }
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "clopper-pearson" => {
            if args.len() < 3 {
                return Err(HeyHoError::InvalidFormat("usage: hey-ho stats clopper-pearson <k> <n> [--confidence 0.95]".into()));
            }
            let k: u64 = args[1].parse().map_err(|_| HeyHoError::InvalidFormat("invalid k".into()))?;
            let n: u64 = args[2].parse().map_err(|_| HeyHoError::InvalidFormat("invalid n".into()))?;
            let conf: f64 = flag_value(args, "--confidence")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0.95);
            let ci = clopper_pearson_ci(k, n, conf)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("StatLens".into()));
            m.insert("estimate".into(), JsonValue::Number(ci.estimate));
            m.insert("lower".into(), JsonValue::Number(ci.lower));
            m.insert("upper".into(), JsonValue::Number(ci.upper));
            m.insert("confidence".into(), JsonValue::Number(ci.confidence));
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "bh" => {
            let raw = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho stats bh <p1,p2,...>".into())
            })?;
            let ps = parse_csv_f64_list(raw)?;
            let adj = benjamini_hochberg(&ps)?;
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("StatLens".into()));
            m.insert(
                "adjusted_p_values".into(),
                JsonValue::Array(adj.into_iter().map(JsonValue::Number).collect()),
            );
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho stats <descriptive|ttest|mann-whitney|fisher|clopper-pearson|bh> ...".into(),
        )),
    }
}

fn cmd_etl(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let input = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho etl <inspect|run> <in.csv|tsv|json> [--pipeline <pipe.json>] [--fmt csv|tsv|json] [-o <out>]".into())
    })?;
    let raw = fs::read_to_string(input)?;
    let ext = Path::new(input)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("csv")
        .to_ascii_lowercase();
    let table = match ext.as_str() {
        "tsv" => DataTable::from_tsv(&raw)?,
        "json" => DataTable::from_json(&raw)?,
        _ => DataTable::from_csv(&raw)?,
    };
    match sub {
        "inspect" => {
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("DataLoom".into()));
            m.insert("rows".into(), JsonValue::Number(table.row_count() as f64));
            m.insert("cols".into(), JsonValue::Number(table.col_count() as f64));
            m.insert("sha256".into(), JsonValue::String(table.fingerprint_sha256()));
            m.insert(
                "columns".into(),
                JsonValue::Array(table.column_names().into_iter().map(JsonValue::String).collect()),
            );
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "run" => {
            let pipe_path = flag_value(args, "--pipeline")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pipeline <pipe.json>".into()))?;
            let pipe = EtlPipeline::from_json(&fs::read_to_string(pipe_path)?)?;
            let rep = pipe.execute(&table)?;
            let out_fmt = flag_value(args, "--fmt").unwrap_or("csv");
            let rendered = match out_fmt {
                "tsv" => rep.result.to_tsv(),
                "json" => rep.result.to_json(),
                _ => rep.result.to_csv(),
            };
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &rendered)?;
                println!(
                    "[DataLoom] Pipeline '{}' ({} -> {} rows, sha256={}) -> {out}",
                    rep.pipeline_name, rep.input_rows, rep.output_rows, rep.output_sha256
                );
            } else {
                print!("{rendered}");
            }
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat("usage: hey-ho etl <inspect|run> <file> ...".into())),
    }
}

fn cmd_budget(args: &[String]) -> Result<()> {
    let kind = args.first().map(String::as_str).unwrap_or("grant");
    let export = match kind {
        "grant" => AcademicGrantBudget::preset_genomics_grant().build_export()?,
        "tco" => InstitutionalTcoComparator::preset_hpc_vs_cloud().build_export()?,
        "invoices" => ResearchInvoiceTracker::preset_lab_invoices().build_export()?,
        "cohort" => SampleCostLedger::preset_exome_cohort().build_export()?,
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unknown budget preset '{other}' (expected grant|tco|invoices|cohort)"
            )))
        }
    };
    let fmt = flag_value(args, "--fmt").unwrap_or("json");
    let content = match fmt {
        "md" | "markdown" => export.markdown.clone(),
        "csv" => export.csv.clone(),
        "tex" | "latex" => export.latex.clone(),
        _ => export.to_json().to_pretty_string(),
    };
    if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
        atomic_write(Path::new(out), &content)?;
        println!("[GridCalc Budget] Wrote '{}' ({fmt}) -> {out}", export.template_name);
    } else {
        println!("{content}");
    }
    Ok(())
}

fn cmd_graph(args: &[String]) -> Result<()> {
    let dir = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho graph <notes_dir> [--svg-out <out.svg>] [--json]".into())
    })?;
    let graph = KnowledgeGraph::scan_dir(Path::new(dir))?;
    if let Some(svg_out) = flag_value(args, "--svg-out").or_else(|| flag_value(args, "-o")) {
        let svg = graph.render_svg(&SvgGraphOptions::default())?;
        atomic_write(Path::new(svg_out), &svg)?;
    }
    let orphans = graph.orphan_notes();
    let hubs = graph.hub_notes(1);
    let mut m = BTreeMap::new();
    m.insert("module".into(), JsonValue::String("NexusGraph".into()));
    m.insert("note_count".into(), JsonValue::Number(graph.notes.len() as f64));
    m.insert("tag_count".into(), JsonValue::Number(graph.tag_index().len() as f64));
    m.insert("orphan_count".into(), JsonValue::Number(orphans.len() as f64));
    m.insert("hub_count".into(), JsonValue::Number(hubs.len() as f64));
    println!("{}", JsonValue::Object(m).to_pretty_string());
    Ok(())
}

fn cmd_flashcards(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("extract");
    let input = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho flashcards <extract|export-apkg|export-tsv> <in.md> [-o <out>] [--name <deck>]".into())
    })?;
    let text = fs::read_to_string(input)?;
    let deck_name = flag_value(args, "--name").unwrap_or("MemoDeck");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut deck = FlashcardDeck::new(deck_name);
    deck.ingest_document(&text, input, now);
    match sub {
        "export-apkg" => {
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.apkg>".into()))?;
            let bytes = export_apkg_bytes(&deck)?;
            atomic_write_bytes(Path::new(out), &bytes)?;
            println!("[MemoDeck] Exported {} card(s) -> {out}", deck.cards.len());
        }
        "export-tsv" => {
            let tsv = export_tsv(&deck.cards);
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &tsv)?;
                println!("[MemoDeck] Exported {} card(s) -> {out}", deck.cards.len());
            } else {
                print!("{tsv}");
            }
        }
        _ => {
            println!("{}", deck.to_json().to_pretty_string());
        }
    }
    Ok(())
}

fn cmd_kanban(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("inspect");
    let input = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho kanban <inspect|gantt> <board.md|json> [--today YYYY-MM-DD] [-o <out.svg>]".into())
    })?;
    let board = if input.ends_with(".json") {
        KanbanBoard::load_json(Path::new(input))?
    } else {
        KanbanBoard::load_markdown(Path::new(input))?
    };
    match sub {
        "gantt" => {
            let today = flag_value(args, "--today");
            let svg = board.render_gantt_svg(today)?;
            if let Some(out) = flag_value(args, "-o").or_else(|| flag_value(args, "--output")) {
                atomic_write(Path::new(out), &svg)?;
                println!("[TrackBoard] Rendered Gantt SVG -> {out}");
            } else {
                print!("{svg}");
            }
        }
        _ => {
            println!("{}", board.to_json().to_pretty_string());
        }
    }
    Ok(())
}

fn cmd_provenance(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    let ledger_path = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho provenance <seal|verify> <ledger.json> [--project P] [--tool T] [--command C] [--input F] [--output F] [--root D]".into())
    })?;
    match sub {
        "seal" => {
            let mut ledger = if Path::new(ledger_path).is_file() {
                ProofSealLedger::load(Path::new(ledger_path))?
            } else {
                ProofSealLedger::new(flag_value(args, "--project").unwrap_or("hey-ho"))
            };
            let tool = flag_value(args, "--tool").unwrap_or("hey-ho");
            let command = flag_value(args, "--command").unwrap_or("hey-ho build");
            let base_dir = flag_value(args, "--root").map(Path::new);
            let inputs: Vec<String> = args
                .windows(2)
                .filter(|w| w[0] == "--input")
                .map(|w| w[1].clone())
                .collect();
            let outputs: Vec<String> = args
                .windows(2)
                .filter(|w| w[0] == "--output")
                .map(|w| w[1].clone())
                .collect();
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let rec_json = ledger
                .record_build(
                    tool,
                    env!("CARGO_PKG_VERSION"),
                    command,
                    now,
                    base_dir,
                    &inputs,
                    &outputs,
                    BTreeMap::new(),
                )?
                .to_json();
            ledger.save(Path::new(ledger_path))?;
            println!("{}", rec_json.to_pretty_string());
            Ok(())
        }
        "verify" => {
            let ledger = ProofSealLedger::load(Path::new(ledger_path))?;
            let base_dir = flag_value(args, "--root").map(Path::new);
            let check_disk = !args.iter().any(|a| a == "--no-disk");
            let ver = verify_ledger_chain(&ledger, base_dir, check_disk);
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("ProofSeal".into()));
            m.insert("is_valid".into(), JsonValue::Bool(ver.is_valid));
            m.insert("checked_receipts".into(), JsonValue::Number(ver.checked_receipts as f64));
            m.insert("checked_files".into(), JsonValue::Number(ver.checked_files as f64));
            m.insert("finding_count".into(), JsonValue::Number(ver.findings.len() as f64));
            println!("{}", JsonValue::Object(m).to_pretty_string());
            if ver.is_valid {
                Ok(())
            } else {
                Err(HeyHoError::IntegrityError(format!(
                    "ProofSeal verification failed with {} tamper finding(s)",
                    ver.findings.len()
                )))
            }
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho provenance <seal|verify> <ledger.json> ...".into(),
        )),
    }
}

fn cmd_typography() -> Result<()> {
    println!("{}", typography_catalog_to_json().to_pretty_string());
    Ok(())
}

fn cmd_csl(args: &[String]) -> Result<()> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "highlights" => {
            let pdf = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho csl highlights <file.pdf>".into())
            })?;
            let notes = extract_pdf_highlights(&fs::read(pdf)?);
            print!("{}", highlights_to_markdown(pdf, &notes));
            Ok(())
        }
        _ => {
            let bib = args.first().ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho csl <file.bib|highlights file.pdf> [--style apa7]".into(),
                )
            })?;
            let style = flag_value(args, "--style").unwrap_or("apa7");
            let raw = fs::read_to_string(bib)?;
            println!("{}", render_csl_bundle_json(&raw, style).to_pretty_string());
            Ok(())
        }
    }
}

fn cmd_i18n(args: &[String]) -> Result<()> {
    let loc = args.first().map(String::as_str).unwrap_or("en");
    let cat = I18nCatalog::builtin();
    println!("{}", cat.locale_to_json(loc).to_pretty_string());
    Ok(())
}

fn cmd_file_assoc(args: &[String]) -> Result<()> {
    let bin = flag_value(args, "--bin").unwrap_or("/usr/local/bin/hey-ho");
    let bundle = generate_file_associations(bin);
    println!(
        "[CareKit] Generated 3-OS file associations: linux_desktop={} B, linux_mime={} B, macos_plist={} B, windows_reg={} B",
        bundle.linux_desktop.len(),
        bundle.linux_mime_xml.len(),
        bundle.macos_info_plist.len(),
        bundle.windows_hkcu_reg.len()
    );
    Ok(())
}

const HEYHO_RC_BEGIN: &str = "# >>> hey-ho initialize >>>";
const HEYHO_RC_END: &str = "# <<< hey-ho initialize <<<";

fn default_install_prefix() -> PathBuf {
    if cfg!(windows) {
        if let Ok(local_app) = env::var("LOCALAPPDATA") {
            return PathBuf::from(local_app).join("Programs").join("hey-ho");
        }
        if let Ok(profile) = env::var("USERPROFILE") {
            return PathBuf::from(profile)
                .join("AppData")
                .join("Local")
                .join("Programs")
                .join("hey-ho");
        }
        PathBuf::from("hey-ho")
    } else if let Ok(home) = env::var("HOME") {
        PathBuf::from(home).join(".local")
    } else {
        PathBuf::from(".local")
    }
}

fn strip_marked_rc_block(content: &str) -> (String, bool) {
    let mut out = Vec::new();
    let mut inside = false;
    let mut changed = false;
    for line in content.lines() {
        if line.trim_end() == HEYHO_RC_BEGIN {
            inside = true;
            changed = true;
            continue;
        }
        if line.trim_end() == HEYHO_RC_END {
            inside = false;
            continue;
        }
        if !inside {
            out.push(line);
        }
    }
    if !changed {
        return (content.to_string(), false);
    }
    let mut joined = out.join("\n");
    if content.ends_with('\n') && !joined.is_empty() && !joined.ends_with('\n') {
        joined.push('\n');
    }
    (joined, true)
}

fn is_unsafe_prefix(prefix: &Path) -> bool {
    let s = prefix.to_string_lossy();
    let trimmed = s.trim_end_matches(['/', '\\']);
    if trimmed.is_empty() || trimmed == "/" || trimmed.len() <= 3 {
        return true;
    }
    if let Ok(home) = env::var("HOME") {
        if trimmed == home.trim_end_matches('/') {
            return true;
        }
    }
    if let Ok(profile) = env::var("USERPROFILE") {
        if trimmed.eq_ignore_ascii_case(profile.trim_end_matches('\\')) {
            return true;
        }
    }
    false
}

fn cmd_install_status(args: &[String]) -> Result<()> {
    let prefix = flag_value(args, "--prefix")
        .map(PathBuf::from)
        .unwrap_or_else(default_install_prefix);
    let as_json = args.iter().any(|a| a == "--json");
    let exe = env::current_exe().ok();
    let bin_name = if cfg!(windows) { "hey-ho.exe" } else { "hey-ho" };
    let bin_path = prefix.join("bin").join(bin_name);
    let manifest_path = if cfg!(windows) {
        prefix.join("install-manifest.json")
    } else {
        prefix
            .join("share")
            .join("hey-ho")
            .join("install-manifest.json")
    };
    let uninstaller_path = if cfg!(windows) {
        prefix.join("uninstall.ps1")
    } else {
        prefix.join("share").join("hey-ho").join("uninstall.sh")
    };

    if as_json {
        let mut m = BTreeMap::new();
        m.insert(
            "version".into(),
            JsonValue::String(env!("CARGO_PKG_VERSION").into()),
        );
        m.insert(
            "prefix".into(),
            JsonValue::String(prefix.display().to_string()),
        );
        m.insert(
            "current_exe".into(),
            JsonValue::String(
                exe.as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
            ),
        );
        m.insert(
            "installed_binary_exists".into(),
            JsonValue::Bool(bin_path.exists()),
        );
        m.insert(
            "manifest_exists".into(),
            JsonValue::Bool(manifest_path.exists()),
        );
        m.insert(
            "uninstaller_exists".into(),
            JsonValue::Bool(uninstaller_path.exists()),
        );
        println!("{}", JsonValue::Object(m).to_pretty_string());
    } else {
        println!(
            "[CareKit] hey-ho {} — User-Space Install Status",
            env!("CARGO_PKG_VERSION")
        );
        println!("  Prefix:      {}", prefix.display());
        if let Some(p) = exe {
            println!("  Running exe: {}", p.display());
        }
        println!(
            "  Binary:      {} ({})",
            bin_path.display(),
            if bin_path.exists() {
                "installed"
            } else {
                "not found"
            }
        );
        println!(
            "  Manifest:    {} ({})",
            manifest_path.display(),
            if manifest_path.exists() {
                "present"
            } else {
                "absent"
            }
        );
        println!(
            "  Uninstaller: {} ({})",
            uninstaller_path.display(),
            if uninstaller_path.exists() {
                "present"
            } else {
                "absent"
            }
        );
    }
    Ok(())
}

fn uninstall_prefix(
    prefix: &Path,
    dry_run: bool,
    purge_config: bool,
    rc_files: &[PathBuf],
) -> Result<Vec<String>> {
    if is_unsafe_prefix(prefix) {
        return Err(HeyHoError::InvalidFormat(format!(
            "refusing unsafe uninstall prefix: {}",
            prefix.display()
        )));
    }
    let mut actions = Vec::new();
    let bin_name = if cfg!(windows) { "hey-ho.exe" } else { "hey-ho" };
    let candidates = [
        prefix.join("bin").join(bin_name),
        prefix.join("bin").join("hey-ho-uninstall"),
        prefix.join("install-manifest.json"),
        prefix.join("uninstall.ps1"),
        prefix.join("share").join("hey-ho"),
    ];

    for rc in rc_files {
        if rc.is_file() {
            if let Ok(raw) = fs::read_to_string(rc) {
                let (cleaned, changed) = strip_marked_rc_block(&raw);
                if changed {
                    if dry_run {
                        actions.push(format!("[dry-run] strip PATH block from {}", rc.display()));
                    } else {
                        atomic_write(rc, &cleaned)?;
                        actions.push(format!("stripped PATH block from {}", rc.display()));
                    }
                }
            }
        }
    }

    for item in &candidates {
        if item.exists() {
            if dry_run {
                actions.push(format!("[dry-run] remove {}", item.display()));
            } else if item.is_dir() {
                fs::remove_dir_all(item)?;
                actions.push(format!("removed {}", item.display()));
            } else {
                fs::remove_file(item)?;
                actions.push(format!("removed {}", item.display()));
            }
        }
    }

    if purge_config {
        if let Ok(home) = env::var("HOME") {
            for sub in [".config/hey-ho", ".cache/hey-ho"] {
                let dir = PathBuf::from(&home).join(sub);
                if dir.exists() {
                    if dry_run {
                        actions.push(format!("[dry-run] remove {}", dir.display()));
                    } else {
                        fs::remove_dir_all(&dir)?;
                        actions.push(format!("removed {}", dir.display()));
                    }
                }
            }
        }
    }

    if !dry_run {
        let _ = fs::remove_dir(prefix.join("bin"));
        let _ = fs::remove_dir(prefix.join("share"));
    }
    Ok(actions)
}

fn cmd_uninstall(args: &[String]) -> Result<()> {
    let prefix = flag_value(args, "--prefix")
        .map(PathBuf::from)
        .unwrap_or_else(default_install_prefix);
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let purge_config = args.iter().any(|a| a == "--purge-config");
    let assume_yes = args.iter().any(|a| a == "--yes" || a == "-y");

    if !dry_run && !assume_yes {
        println!(
            "Dry preview: pass `--dry-run` to inspect, or `--yes` to gracefully uninstall hey-ho from {} (your documents are never touched).",
            prefix.display()
        );
        return Ok(());
    }

    let mut rc_files = Vec::new();
    if let Ok(home) = env::var("HOME") {
        let h = PathBuf::from(home);
        for name in [".bashrc", ".zshrc", ".bash_profile", ".profile"] {
            rc_files.push(h.join(name));
        }
    }

    let actions = uninstall_prefix(&prefix, dry_run, purge_config, &rc_files)?;
    if actions.is_empty() {
        println!(
            "[CareKit] Nothing to remove under {} (already clean).",
            prefix.display()
        );
    } else {
        for act in &actions {
            println!("[CareKit] {act}");
        }
    }
    if dry_run {
        println!("[CareKit] Dry-run complete: zero files were removed.");
    } else {
        println!("[CareKit] Graceful uninstall complete. Your user documents were untouched.");
    }
    Ok(())
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].as_str())
}

fn print_usage() {
    println!(
        "hey-ho {} — 100% Pure-Rust Offline Publishing Suite (MIT OR Apache-2.0)

MODULES & USAGE:
  [Studio Server — InkFlow · Folio Canvas · Atlas Explorer · CipherGate]
    hey-ho serve [--port 0] [--root <dir>]

  [PolyMorph — Universal Multi-Format Build & Convert (.md/.docx/.odt/.tex/.zip/.pptx/.xlsx/.epub/.scriv/.rtf/.ipynb)]
    hey-ho build <input> --fmt <docx|odt|pptx|xlsx|tex|epub|scriv|html|md> -o <out> [--critic accept|reject|track]
    hey-ho convert <input> -o <output> [--fmt <fmt>] [--critic accept|reject|track]

  [Typeset Studio — Strictly Read-Only Multi-File LaTeX Compiler (.tex/.zip -> .docx/.pdf)]
    hey-ho thesis <input-dir-or-zip-or-tex> --out-dir <dir> [--pdf] [--docx] [--split-docx] [--json]

  [CipherGate — 600k PBKDF2-HMAC-SHA256 Password Gate & Encrypted .hhvault]
    hey-ho gate <status|enable|unlock|passwd|disable|seal|unseal> --root <dir> [--password <pw> | --password-stdin] [--hint <h>] [--encrypt-at-rest] [--out <vault>] [--json]
    hey-ho vault <seal|unseal> <path> -o <out> --pass <passphrase>

  [ShieldScan — Anti-Phishing, Deceptive-Link & 100% Redacted Privacy Pre-Flight]
    hey-ho phishing-scan <path> [--json]
    hey-ho privacy <file_or_dir> [--json]

  [CareKit & SafeLedger — Offline Diagnostics, Zero-Sudo Install Guide, WAL Recovery & Guided Wizards]
    hey-ho doctor [--root <dir>] [--json] [--fix] [--guide]
    hey-ho wizard [--uninstall] [--dry-run] [--prefix <dir>] [--yes]
    hey-ho install-status [--prefix <dir>] [--json]
    hey-ho uninstall [--prefix <dir>] [--dry-run] [--purge-config] [--yes]
    hey-ho file-assoc [--bin /usr/local/bin/hey-ho]

  [Wave Q — FlowSketch SmartArt · PageLens PDF · Multi-Scale Vector · FormCast · LocalMuse 66 · OmniSync]
    hey-ho smartart <layout|list> <outline.md> -o <out.svg> [--palette okabe_ito] [--medium a4_thesis] [--bleed]
    hey-ho vector-scale <in.svg> -o <out.svg> --medium <business_card|journal_single|journal_double|a4_thesis|slide_16x9|a1_poster|a0_poster> [--bleed]
    hey-ho dpi-check <img_file> <w_mm> <h_mm> <medium> [--json]
    hey-ho pdf <info|merge|split|rotate|annotate|stamp|metadata|scrub|native> ...
    hey-ho templates <list|render|mail-merge> ...
    hey-ho ai-skills <list|auto|run> ...
    hey-ho collab <merge|review-create|review-verify|lan-pin> ...
    hey-ho slides <in.md> [--fmt pptx|beamer|html|pacing] [-o <out>]
    hey-ho screenplay <in.fountain> [--fmt html|md|tex|docx] [-o <out>]
    hey-ho epub-audit <in.epub> [--json]
    hey-ho print-cover --pages <N> [--stock white|cream|color] [--binding paperback|hardcover] [--svg-out <out.svg>]
    hey-ho stats <descriptive|ttest|mann-whitney|fisher|clopper-pearson|bh> ...
    hey-ho etl <inspect|run> <file> [--pipeline <pipe.json>] [-o <out>]
    hey-ho budget <grant|tco|invoices|cohort> [--fmt json|md|csv|latex] [-o <out>]
    hey-ho graph <notes_dir> [--svg-out <out.svg>]
    hey-ho flashcards <extract|export-apkg|export-tsv> <in.md> [-o <out>]
    hey-ho kanban <inspect|gantt> <board.md|json> [-o <out.svg>]
    hey-ho provenance <seal|verify> <ledger.json> ...

  [QuillBinder · FlowSketch · Folio Canvas · StyleGuard · CiteVault · PressForge · LocalMuse]
    hey-ho init <dir> [--title TITLE]
    hey-ho search <project_dir> <query> [--limit N]
    hey-ho mermaid <in.mmd> -o <out.svg> [--theme light|dark|sepia]
    hey-ho audit <file.docx> [--ref <source.md>] [--json]
    hey-ho lint <file> [--locale gb|us] [--max-words 40] [--json]
    hey-ho bibtex <file.bib|ris> [--style apa7|nature|vancouver|ieee|chicago|harvard] [--clean] [--dups]
    hey-ho csl <file.bib|highlights file.pdf> [--style apa7]
    hey-ho omml <latex_or_xml> [--display|--reverse]
    hey-ho preflight <spine --pages N|pdf <in.pdf> [--pdfa-out out.pdf]>
    hey-ho backup <project_dir> -o <out.hhbackup.zip>
    hey-ho verify-backup <archive.hhbackup.zip>
    hey-ho typography
    hey-ho i18n [en|es|fr|de|ar|he]",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::versioning::WalTransaction;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "heyho_cli_{label}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn strips_only_marked_heyho_rc_block() {
        let orig = "export EDITOR=vim\n\n# >>> hey-ho initialize >>>\nexport PATH=\"$HOME/.local/bin:$PATH\"\n# <<< hey-ho initialize <<<\nalias ll='ls -la'\n";
        let (cleaned, changed) = strip_marked_rc_block(orig);
        assert!(changed);
        assert!(cleaned.contains("export EDITOR=vim"));
        assert!(cleaned.contains("alias ll='ls -la'"));
        assert!(!cleaned.contains("hey-ho initialize"));
        assert!(!cleaned.contains(".local/bin"));
    }

    #[test]
    fn refuses_unsafe_uninstall_prefixes() {
        assert!(is_unsafe_prefix(Path::new("/")));
        assert!(is_unsafe_prefix(Path::new("")));
        assert!(uninstall_prefix(Path::new("/"), true, false, &[]).is_err());
    }

    #[test]
    fn dry_run_and_graceful_uninstall_prefix_preserve_user_docs() {
        let dir = temp_dir("uninst");
        let prefix = dir.join("prefix");
        let bin_dir = prefix.join("bin");
        let share_dir = prefix.join("share").join("hey-ho");
        let docs_dir = dir.join("my_thesis");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&share_dir).unwrap();
        fs::create_dir_all(&docs_dir).unwrap();

        let bin_name = if cfg!(windows) { "hey-ho.exe" } else { "hey-ho" };
        let fake_bin = bin_dir.join(bin_name);
        fs::write(&fake_bin, b"binary").unwrap();
        fs::write(share_dir.join("install-manifest.json"), b"{}").unwrap();
        let thesis_doc = docs_dir.join("chapter1.md");
        fs::write(&thesis_doc, b"# My Thesis").unwrap();

        let rc = dir.join(".bashrc");
        fs::write(
            &rc,
            "export FOO=bar\n# >>> hey-ho initialize >>>\nexport PATH=\"/tmp/x:$PATH\"\n# <<< hey-ho initialize <<<\n",
        )
        .unwrap();

        let preview = uninstall_prefix(&prefix, true, false, std::slice::from_ref(&rc)).unwrap();
        assert!(!preview.is_empty());
        assert!(fake_bin.exists());
        assert!(fs::read_to_string(&rc).unwrap().contains("hey-ho initialize"));

        let done = uninstall_prefix(&prefix, false, false, std::slice::from_ref(&rc)).unwrap();
        assert!(!done.is_empty());
        assert!(!fake_bin.exists());
        assert!(!share_dir.exists());
        assert!(thesis_doc.exists());
        let rc_after = fs::read_to_string(&rc).unwrap();
        assert!(rc_after.contains("export FOO=bar"));
        assert!(!rc_after.contains("hey-ho initialize"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn doctor_detects_and_fixes_crashed_wal_and_stale_lock() {
        let dir = temp_dir("doctor");
        let chapter = dir.join("chapter1.md");
        fs::write(&chapter, "Original Safe Content").unwrap();

        // Simulate a mid-flight crash after flushing WAL & partially modifying chapter1.md
        let mut wal = WalTransaction::begin(&dir).unwrap();
        wal.stage_write("chapter1.md", b"Half-Written Corrupt Content")
            .unwrap();
        wal.apply_step(0).unwrap();
        drop(wal); // Crash without commit!

        // Plant an orphaned temp file and a stale .heyho.lock from dead PID 999_999
        fs::write(dir.join("chapter1.md.heyho.tmp.999999"), b"orphan").unwrap();
        fs::write(
            dir.join(LOCK_FILENAME),
            r#"{"pid":999999,"timestamp_secs":1000,"owner":"crashed","nonce":"deadbeef","hostname":""}"#,
        )
        .unwrap();

        // Read-only doctor flags unhealthy without mutating
        let rep_before = collect_doctor_report(&dir, false);
        assert_eq!(rep_before.get("healthy").and_then(JsonValue::as_bool), Some(false));
        assert!(dir.join(LOCK_FILENAME).exists());

        // `doctor --fix` rolls back WAL, restores Original Safe Content, sweeps tmp, clears stale lock
        let rep_fixed = collect_doctor_report(&dir, true);
        assert_eq!(rep_fixed.get("healthy").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            fs::read_to_string(&chapter).unwrap(),
            "Original Safe Content"
        );
        assert!(!dir.join("chapter1.md.heyho.tmp.999999").exists());
        assert!(!dir.join(LOCK_FILENAME).exists());

        // CLI invocation smoke test
        let args = vec![
            "doctor".to_string(),
            "--root".to_string(),
            dir.display().to_string(),
            "--json".to_string(),
        ];
        assert!(run(&args).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phishing_scan_catches_threats_and_passes_clean_workspace() {
        let dir = temp_dir("phish");
        let clean = dir.join("clean.md");
        fs::write(&clean, "Visit [University](https://www.wits.ac.za) for info.\n").unwrap();
        let (scanned_ok, findings_ok) = scan_path_for_phishing(&clean).unwrap();
        assert_eq!(scanned_ok, 1);
        assert!(findings_ok.is_empty());
        assert!(run(&[
            "phishing-scan".into(),
            clean.display().to_string(),
            "--json".into(),
        ])
        .is_ok());

        let bad = dir.join("scam.md");
        fs::write(
            &bad,
            "Verify account at [https://bank.example.com](https://evil-phish.xyz) or javascript:alert(1)\n",
        )
        .unwrap();
        let (_, findings_bad) = scan_path_for_phishing(&bad).unwrap();
        assert!(findings_bad.len() >= 2);
        assert!(run(&["phishing-scan".into(), bad.display().to_string()]).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gate_cli_lifecycle_status_enable_unlock_passwd_seal_unseal_disable() {
        let dir = temp_dir("gate_cli");
        let ws = dir.join("project");
        fs::create_dir_all(&ws).unwrap();
        fs::write(ws.join("notes.md"), "# Private Research Notes\n").unwrap();
        let vault_file = dir.join("backup.hhvault");
        let restored = dir.join("restored");

        let ws_s = ws.display().to_string();

        // 1. status (disabled)
        assert!(run(&["gate".into(), "status".into(), "--root".into(), ws_s.clone(), "--json".into()]).is_ok());

        // 2. enable (and assert gate file on disk never stores plaintext password)
        assert!(run(&[
            "gate".into(),
            "enable".into(),
            "--root".into(),
            ws_s.clone(),
            "--password".into(),
            "Initial-Pass-2026!".into(),
            "--hint".into(),
            "cohort phrase".into(),
            "--iterations".into(),
            "1000".into(),
            "--json".into(),
        ])
        .is_ok());
        let gate_disk = fs::read_to_string(ws.join(".heyho-gate.json")).unwrap();
        assert!(!gate_disk.contains("Initial-Pass-2026!"));
        let st_json = ProjectPasswordGate::status(&ws).unwrap().to_json().to_compact_string();
        assert!(!st_json.contains("Initial-Pass-2026!"));

        // 3. unlock fails on wrong password, succeeds on right password
        assert!(run(&[
            "gate".into(),
            "unlock".into(),
            "--root".into(),
            ws_s.clone(),
            "--password".into(),
            "Wrong-Pass-9999!".into(),
        ])
        .is_err());
        assert!(run(&[
            "gate".into(),
            "unlock".into(),
            "--root".into(),
            ws_s.clone(),
            "--password".into(),
            "Initial-Pass-2026!".into(),
        ])
        .is_ok());

        // 4. passwd rotation
        assert!(run(&[
            "gate".into(),
            "passwd".into(),
            "--root".into(),
            ws_s.clone(),
            "--password".into(),
            "Initial-Pass-2026!".into(),
            "--new-password".into(),
            "Rotated-Pass-2027!".into(),
            "--iterations".into(),
            "1000".into(),
        ])
        .is_ok());

        // 5. seal & unseal roundtrip
        assert!(run(&[
            "gate".into(),
            "seal".into(),
            "--root".into(),
            ws_s.clone(),
            "--out".into(),
            vault_file.display().to_string(),
            "--password".into(),
            "Rotated-Pass-2027!".into(),
        ])
        .is_ok());
        assert!(vault_file.is_file());

        assert!(run(&[
            "gate".into(),
            "unseal".into(),
            "--root".into(),
            restored.display().to_string(),
            "--out".into(),
            vault_file.display().to_string(),
            "--password".into(),
            "Rotated-Pass-2027!".into(),
        ])
        .is_ok());
        assert_eq!(
            fs::read_to_string(restored.join("notes.md")).unwrap(),
            "# Private Research Notes\n"
        );

        // 6. disable
        assert!(run(&[
            "gate".into(),
            "disable".into(),
            "--root".into(),
            ws_s.clone(),
            "--password".into(),
            "Rotated-Pass-2027!".into(),
        ])
        .is_ok());
        assert!(!ProjectPasswordGate::is_enabled(&ws));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn thesis_and_convert_and_wizard_smoke_tests_pass() {
        let dir = temp_dir("thesis_convert");
        let src = dir.join("thesis_src");
        let out = dir.join("thesis_out");
        fs::create_dir_all(src.join("chapters")).unwrap();
        let main_tex = "\\documentclass{report}\n\\title{Doctoral Study}\n\\author{A. Researcher}\n\\begin{document}\n\\frontmatter\n\\chapter*{Abstract}\nSummary paragraph.\n\\mainmatter\n\\input{chapters/ch1}\n\\end{document}\n";
        fs::write(src.join("main.tex"), main_tex).unwrap();
        fs::write(
            src.join("chapters/ch1.tex"),
            "\\chapter{Introduction}\nEmpirical analysis with $E = mc^2$.\n",
        )
        .unwrap();

        // Typeset Studio `hey-ho thesis` (full + split .docx, strictly read-only on src)
        assert!(run(&[
            "thesis".into(),
            src.display().to_string(),
            "--out-dir".into(),
            out.display().to_string(),
            "--docx".into(),
            "--split-docx".into(),
            "--json".into(),
        ])
        .is_ok());
        let full_docx = out.join("thesis_src_full.docx");
        assert!(full_docx.is_file());
        let audit_rep = audit_docx(&fs::read(&full_docx).unwrap(), None);
        assert!(audit_rep.passed);
        assert!(out.join("split_docx").is_dir());

        // Verify source was NOT mutated
        assert_eq!(fs::read_to_string(src.join("main.tex")).unwrap(), main_tex);

        // PolyMorph `hey-ho convert` (.csv -> .docx & .html)
        let csv = dir.join("metrics.csv");
        fs::write(&csv, "Caller,F1\nConsensus,0.96\n").unwrap();
        let out_docx = dir.join("metrics.docx");
        assert!(run(&[
            "convert".into(),
            csv.display().to_string(),
            "-o".into(),
            out_docx.display().to_string(),
        ])
        .is_ok());
        assert!(out_docx.is_file());

        // CareKit `hey-ho wizard --dry-run` and `--uninstall --dry-run`
        let fake_prefix = dir.join("wiz_prefix");
        assert!(run(&[
            "wizard".into(),
            "--dry-run".into(),
            "--prefix".into(),
            fake_prefix.display().to_string(),
        ])
        .is_ok());
        assert!(run(&[
            "wizard".into(),
            "--uninstall".into(),
            "--dry-run".into(),
            "--prefix".into(),
            fake_prefix.display().to_string(),
        ])
        .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave_q_cli_subcommands_end_to_end() {
        let dir = temp_dir("wave_q_cli");
        assert_eq!(input_format_name(InputFormat::Pdf), "pdf");

        // 1. CareKit --guide
        assert!(run(&["doctor".into(), "--guide".into(), "--json".into()]).is_ok());

        // 2. FlowSketch SmartArt + Multi-Scale Vector + DPI Check
        let outline = dir.join("smartart.md");
        fs::write(
            &outline,
            "# Consensus Pipeline\n- Extract | Read depth\n- Merge | Reciprocal overlap\n- Filter | CatBoost\n",
        )
        .unwrap();
        let sa_svg = dir.join("smartart.svg");
        assert!(run(&[
            "smartart".into(),
            "chevron".into(),
            outline.display().to_string(),
            "-o".into(),
            sa_svg.display().to_string(),
            "--palette".into(),
            "okabe_ito".into(),
            "--medium".into(),
            "a0_poster".into(),
            "--bleed".into(),
        ])
        .is_ok());
        assert!(fs::read_to_string(&sa_svg).unwrap().contains("<svg"));

        let scaled_svg = dir.join("card.svg");
        assert!(run(&[
            "vector-scale".into(),
            sa_svg.display().to_string(),
            "-o".into(),
            scaled_svg.display().to_string(),
            "--medium".into(),
            "business_card".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(scaled_svg.is_file());

        // Minimal PNG header for dpi-check
        let png_path = dir.join("tiny.png");
        let tiny_png: [u8; 29] = [
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R',
            0, 0, 0x04, 0xB0, 0, 0, 0x03, 0x20, 8, 2, 0, 0, 0,
        ];
        fs::write(&png_path, tiny_png).unwrap();
        assert!(run(&[
            "dpi-check".into(),
            png_path.display().to_string(),
            "85".into(),
            "55".into(),
            "business_card".into(),
            "--json".into(),
        ])
        .is_ok());

        // 3. PageLens PDF native + info + merge + split + rotate + annotate + stamp + metadata + scrub
        let md_a = dir.join("a.md");
        let md_b = dir.join("b.md");
        fs::write(&md_a, "# Alpha Document\n\nFirst page body.\n").unwrap();
        fs::write(&md_b, "# Beta Document\n\nSecond page body.\n").unwrap();
        let pdf_a = dir.join("a.pdf");
        let pdf_b = dir.join("b.pdf");
        let pdf_m = dir.join("merged.pdf");
        let pdf_s = dir.join("split.pdf");
        let pdf_r = dir.join("rot.pdf");
        let pdf_an = dir.join("annot.pdf");
        let pdf_st = dir.join("stamp.pdf");
        let pdf_md = dir.join("meta.pdf");
        let pdf_sc = dir.join("scrub.pdf");
        assert!(run(&["pdf".into(), "native".into(), md_a.display().to_string(), "-o".into(), pdf_a.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "native".into(), md_b.display().to_string(), "-o".into(), pdf_b.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "info".into(), pdf_a.display().to_string(), "--json".into()]).is_ok());
        assert!(run(&["pdf".into(), "merge".into(), pdf_a.display().to_string(), pdf_b.display().to_string(), "-o".into(), pdf_m.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "split".into(), pdf_m.display().to_string(), "--pages".into(), "1".into(), "-o".into(), pdf_s.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "rotate".into(), pdf_s.display().to_string(), "--degrees".into(), "90".into(), "-o".into(), pdf_r.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "annotate".into(), pdf_r.display().to_string(), "--page".into(), "1".into(), "--text".into(), "Review note".into(), "-o".into(), pdf_an.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "stamp".into(), pdf_an.display().to_string(), "--watermark".into(), "DRAFT".into(), "--page-numbers".into(), "-o".into(), pdf_st.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "metadata".into(), pdf_st.display().to_string(), "--title".into(), "Edited".into(), "-o".into(), pdf_md.display().to_string()]).is_ok());
        assert!(run(&["pdf".into(), "scrub".into(), pdf_md.display().to_string(), "-o".into(), pdf_sc.display().to_string()]).is_ok());
        assert!(pdf_sc.is_file());

        // 4. FormCast 50 templates + mail-merge
        assert!(run(&["templates".into(), "list".into(), "--json".into()]).is_ok());
        let first_tpl_id = list_templates()[0].id.to_string();
        let rendered_tpl = dir.join("tpl_out.md");
        assert!(run(&["templates".into(), "render".into(), first_tpl_id, "-o".into(), rendered_tpl.display().to_string()]).is_ok());
        let mm_tpl = dir.join("letter.md");
        let mm_csv = dir.join("people.csv");
        let mm_out = dir.join("merged_docs");
        fs::write(&mm_tpl, "Dear {{name}}, score={{score}}.\n").unwrap();
        fs::write(&mm_csv, "name,score\nAlice,98\nBob,94\n").unwrap();
        assert!(run(&[
            "templates".into(),
            "mail-merge".into(),
            mm_tpl.display().to_string(),
            "--data".into(),
            mm_csv.display().to_string(),
            "--out-dir".into(),
            mm_out.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        assert!(mm_out.is_dir());

        // 5. LocalMuse 66 skills + Always-On Auto-Router
        assert_eq!(OFFLINE_AI_SKILLS.len(), 66);
        assert!(run(&["ai-skills".into(), "list".into(), "--json".into()]).is_ok());
        assert!(run(&[
            "ai-skills".into(),
            "auto".into(),
            "check citations and readability".into(),
            "--file".into(),
            md_a.display().to_string(),
            "--backend".into(),
            "offline".into(),
        ])
        .is_ok());

        // 6. OmniSync / ChronoDiff Collab
        let f_base = dir.join("base.txt");
        let f_ours = dir.join("ours.txt");
        let f_theirs = dir.join("theirs.txt");
        let f_merged = dir.join("merged.txt");
        fs::write(&f_base, "line1\nline2\nline3\n").unwrap();
        fs::write(&f_ours, "line1_ours\nline2\nline3\n").unwrap();
        fs::write(&f_theirs, "line1\nline2\nline3_theirs\n").unwrap();
        assert!(run(&[
            "collab".into(),
            "merge".into(),
            f_base.display().to_string(),
            f_ours.display().to_string(),
            f_theirs.display().to_string(),
            "-o".into(),
            f_merged.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        let rev_file = dir.join("pack.hhreview");
        assert!(run(&[
            "collab".into(),
            "review-create".into(),
            f_base.display().to_string(),
            "-o".into(),
            rev_file.display().to_string(),
            "--reviewer".into(),
            "Dr. Supervisor".into(),
            "--comment".into(),
            "Looks crisp".into(),
        ])
        .is_ok());
        assert!(run(&[
            "collab".into(),
            "review-verify".into(),
            rev_file.display().to_string(),
            "--base".into(),
            f_base.display().to_string(),
        ])
        .is_ok());
        assert!(run(&["collab".into(), "lan-pin".into(), "--json".into()]).is_ok());

        // 7. SlideCraft, SceneScript, PressForge, StatLens, DataLoom, Budgets, NexusGraph, MemoDeck, TrackBoard, ProofSeal
        let deck_md = dir.join("deck.md");
        fs::write(&deck_md, "---\ntitle: Talk\n---\n# Slide 1\n- Point A\n").unwrap();
        assert!(run(&["slides".into(), deck_md.display().to_string(), "--fmt".into(), "pacing".into()]).is_ok());
        let fout = dir.join("script.fountain");
        fs::write(&fout, "Title: Demo\n\nINT. LAB - DAY\n\nALICE\nReady.\n").unwrap();
        assert!(run(&["screenplay".into(), fout.display().to_string(), "--fmt".into(), "md".into()]).is_ok());
        let epub_path = dir.join("book.epub");
        assert!(run(&["convert".into(), md_a.display().to_string(), "-o".into(), epub_path.display().to_string()]).is_ok());
        assert!(run(&["epub-audit".into(), epub_path.display().to_string()]).is_ok());
        let cov_svg = dir.join("cover.svg");
        assert!(run(&["print-cover".into(), "--pages".into(), "240".into(), "--svg-out".into(), cov_svg.display().to_string()]).is_ok());
        assert!(run(&["stats".into(), "descriptive".into(), "1,2,3,4,5".into()]).is_ok());
        assert!(run(&["stats".into(), "clopper-pearson".into(), "9".into(), "10".into()]).is_ok());
        assert!(run(&["etl".into(), "inspect".into(), mm_csv.display().to_string()]).is_ok());
        assert!(run(&["budget".into(), "grant".into(), "--fmt".into(), "md".into()]).is_ok());
        let notes_dir = dir.join("notes");
        fs::create_dir_all(&notes_dir).unwrap();
        fs::write(notes_dir.join("n1.md"), "# Note One\nLinks to [[n2]] #genomics\n").unwrap();
        fs::write(notes_dir.join("n2.md"), "# Note Two\nQ: What is F1?\nA: Harmonic mean of precision and recall.\n").unwrap();
        assert!(run(&["graph".into(), notes_dir.display().to_string()]).is_ok());
        let tsv_out = dir.join("cards.tsv");
        assert!(run(&["flashcards".into(), "export-tsv".into(), notes_dir.join("n2.md").display().to_string(), "-o".into(), tsv_out.display().to_string()]).is_ok());
        let kb_md = dir.join("board.md");
        fs::write(&kb_md, "# Thesis Board\n\n## Todo\n- [ ] Write Ch4 [due:2026-12-30]\n").unwrap();
        assert!(run(&["kanban".into(), "inspect".into(), kb_md.display().to_string()]).is_ok());
        let ledger = dir.join("proofseal.json");
        assert!(run(&[
            "provenance".into(),
            "seal".into(),
            ledger.display().to_string(),
            "--input".into(),
            md_a.display().to_string(),
            "--output".into(),
            pdf_a.display().to_string(),
        ])
        .is_ok());
        assert!(run(&["provenance".into(), "verify".into(), ledger.display().to_string()]).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
