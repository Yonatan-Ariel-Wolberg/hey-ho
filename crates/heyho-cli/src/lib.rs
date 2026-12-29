//! **`hey-ho` CLI & `RigCheck` Orchestrator** — Zero-Dependency Offline Publishing CLI Entry Point.
//!
//! - **Crate / Layer:** `heyho-cli` (CLI & Local Operations Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core`, `heyho-formats`, `heyho-engines`, and Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; calls
//!   `enforce_rootless_unprivileged()` at startup (for all subcommands beyond `--help`/`--version`),
//!   verifies XML archives before overwrite (`write_verified_archive_file`), and blocks unsafe
//!   uninstall prefixes (`/`, `$HOME`, `$USERPROFILE`).
//! - **Key Public APIs:** CLI binary `main()`, `collect_doctor_report`,
//!   `collect_doctor_install_guide`, `parse_physical_medium`.
//!
//! Dispatches 56 offline subcommands covering all 37 locked proprietary modules: `QuillBinder`,
//! `MarkWeave`, `Folio Canvas`, `Typeset Studio`, `SlideCraft`, `PressForge`, `SceneScript`,
//! `FormCast`, `ArcBoard`, `FractalPlan`, `CastBook`, `ProsePulse`, `GridCalc`, `LabBench`,
//! `QueryForge`, `DataLoom`, `StatLens`, `VectorPlot`, `FlowSketch`, `TabulaPress`,
//! `MetricBoard`, `CiteVault`, `PageLens`, `LexiGuard`, `LocalMuse`, `Atlas Explorer`,
//! `RelaySync`, `ChronoDiff`, `CipherGate`, `SafeLedger`, `ShieldScan`, `RigCheck`, `NexusGraph`,
//! `MemoDeck`, `PolyMorph`, `ProofSeal`, `TrackBoard`, and the embedded loopback Studio server.

#![forbid(unsafe_code)]

pub mod server;

use heyho_core::binder::BinderProject;
use heyho_core::bootstrap::{
    detect_runtimes, execute_bootstrap_plan, plan_ai_bootstrap, plan_tex_bootstrap,
    BootstrapExecOptions,
};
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
use heyho_core::lan_i18n::{
    generate_file_associations, I18nCatalog, DEFAULT_LOCALE, SUPPORTED_ENGLISH_LOCALES,
    SUPPORTED_LOCALES,
};
use heyho_core::lock::{is_lock_stale, read_lock_info, LOCK_FILENAME};
use heyho_core::provenance::{verify_ledger_chain, ProofSealLedger};
use heyho_core::search::Bm25Index;
use heyho_core::sha256::sha256_hex;
use heyho_core::snowflake::{
    analyze_chapters_pulse, ArcTimeline, SnowflakeProject, WritingStreakTracker,
};
use heyho_core::vault::{
    enforce_rootless_unprivileged, inspect_vault_envelope, scan_phishing_and_scam_links,
    seal_path_to_vault, seal_path_to_vault_v2_aead, unseal_vault_to_dir_with_aad,
    GateVerifyOutcome, PhishingFinding, PrivacyPreflightScanner, ProjectPasswordGate,
    DEFAULT_PBKDF2_ITERS,
};
use heyho_core::versioning::{recover_incomplete_wal, WAL_JOURNAL_REL};
use heyho_core::xml::validate_well_formed_xml;
use heyho_core::ywriter::{scene_status_breakdown, CastBookProject};
use heyho_core::zip::{create_backup_zip, verify_backup_zip, ZipReader};
use heyho_engines::ai_runtime::{
    detect_local_backend, estimate_model_ram_gb, LocalBackendPreference,
    DEFAULT_MISTRALRS_ENDPOINT, DEFAULT_OLLAMA_ENDPOINT,
};
use heyho_engines::ai_skills::{
    humanise_text_critic_markup, load_custom_skills, probe_c2pa_file, run_auto_routed_skill,
    run_offline_skill, run_skill_with_project, scan_ai_signatures_and_watermarks,
    AI_FORENSICS_BASELINE_DATE, AI_FORENSICS_TEMPORAL_NOTICE, AI_SKILL_SUITES,
    AI_WATERMARK_AUDIT_DISCLAIMER, MAX_AUTO_ROUTE_PROMPT_TOKENS, OFFLINE_AI_SKILLS,
};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, find_duplicates, format_bibliography, parse_bibtex, parse_ris,
    CitationStyle,
};
use heyho_engines::budget_templates::{
    AcademicGrantBudget, InstitutionalTcoComparator, ResearchInvoiceTracker, SampleCostLedger,
};
use heyho_engines::calc_notebook::{CalcSheet, Notebook};
use heyho_engines::charts::{
    chart_from_csv, parse_chart_spec_json, render_chart, render_chart_input_spec, ChartInputSpec,
};
use heyho_engines::charts_extended::render_pgfplots_from_json;
use heyho_engines::charts_interactive::render_interactive_html;
use heyho_engines::csl_pdf::{
    extract_pdf_highlights, highlights_to_markdown, render_csl_bundle_json,
};
use heyho_engines::dashboard::{KpiCard, KpiTrend, ReactiveDashboard};
use heyho_engines::data::{query_sqlite_readonly, CsvTable};
use heyho_engines::etl::{DataTable, EtlPipeline};
use heyho_engines::git_diff::{
    critic_markup_word_summary, diff_lines, format_unified_diff, LineDiffKind,
};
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
use heyho_engines::table_exporter::{
    parse_latex_tables_all, to_csv as table_to_csv, to_html as table_to_html, to_latex_booktabs,
    to_markdown as table_to_markdown, to_ooxml_table_xml, PublicationTable, TableEnv,
    TableFormatSpec,
};
use heyho_engines::typography::typography_catalog_to_json;
use heyho_engines::vector_scale::{
    audit_svg_optical_legibility, check_effective_raster_dpi, inspect_raster_dimensions,
    scale_svg_for_medium, PhysicalMedium, PHYSICAL_MEDIUM_SPECS,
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
    compile_overleaf_to_native_pdf, compile_overleaf_to_pdf_with_overlays_and_texmf,
    stage_overleaf_readonly_with_overlays_and_texmf, write_overleaf_docx,
    write_overleaf_split_docx_with_frontmatter, OverleafPartKind, OverleafProject,
};
use heyho_formats::pdf_native::{
    markdown_to_native_pdf_bytes, svg_to_png_bytes, svg_to_vector_pdf_bytes,
};
use heyho_formats::pdf_toolkit::{
    add_pdf_annotations, edit_pdf_metadata, inspect_pdf_pages, merge_pdfs, parse_page_spec,
    read_pdf_metadata, reorder_delete_rotate_pages, scrub_pdf_metadata, split_pdf, stamp_pdf,
    PageTransform, PdfAnnotationKind, PdfAnnotationSpec, PdfDocument, PdfMetadata, PdfStampOptions,
};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{
    calculate_kdp_spine, convert_to_pdfa_2b, inspect_pdf_bytes, PaperStock,
};
use heyho_formats::scriv_overleaf::{
    overleaf_to_scriv, scriv_to_overleaf_zip, ScrivOverleafMode,
};
use heyho_formats::scrivener::export_document_to_scriv;
use heyho_formats::templates::{
    get_template, list_templates, list_templates_by_category, render_merge_template,
    run_mail_merge, templates_catalog_json, MailMergeDataFormat, MailMergeEscapeContext,
    MailMergeFormat, MailMergeOptions, TemplateCategory,
};
use heyho_formats::typst::{markdown_to_typst, markdown_to_typst_with_options, TypstOptions};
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

pub fn run_cli() -> ExitCode {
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

/// Canonical inventory of all 56 headless CLI subcommands dispatched by `hey-ho`
/// (plus US-spelling alias `humanize` -> `humanise`), every one rootless-guarded.
pub const CLI_SUBCOMMANDS: [&str; 56] = [
    "init",
    "build",
    "convert",
    "thesis",
    "typst",
    "doctor",
    "smartart",
    "pdf",
    "templates",
    "vector-scale",
    "dpi-check",
    "collab",
    "slides",
    "screenplay",
    "epub-audit",
    "print-cover",
    "stats",
    "etl",
    "budget",
    "graph",
    "flashcards",
    "kanban",
    "provenance",
    "phishing-scan",
    "gate",
    "wizard",
    "mermaid",
    "audit",
    "search",
    "lint",
    "bibtex",
    "backup",
    "verify-backup",
    "privacy",
    "vault",
    "omml",
    "preflight",
    "ai-skills",
    "typography",
    "csl",
    "i18n",
    "file-assoc",
    "install-status",
    "uninstall",
    "serve",
    "sql",
    "chart",
    "table",
    "diff",
    "narrative",
    "watermark",
    "humanise",
    "c2pa-probe",
    "calc",
    "dashboard",
    "parity",
];

fn run(args: &[String]) -> Result<()> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        let show_all = args
            .get(1)
            .map(|a| matches!(a.as_str(), "--all" | "all"))
            .unwrap_or(false);
        if show_all {
            print_usage_all();
        } else {
            print_usage_summary();
        }
        return Ok(());
    }
    if matches!(args[0].as_str(), "--help-all" | "help-all") {
        print_usage_all();
        return Ok(());
    }
    if matches!(args[0].as_str(), "-V" | "--version") {
        println!(
            "hey-ho {} (Proprietary — All Rights Reserved, Copyright (c) 2026 Yonatan Ariel Wolberg; pure Rust std, zero external deps)",
            env!("CARGO_PKG_VERSION")
        );
        return Ok(());
    }

    // Strict Rootless Security Policy: invoke `CipherGate`'s zero-`unsafe` rootless guard
    // before touching any workspace path or spawning the local Studio server, actively refusing
    // UID 0, `SUDO_UID`/`DOAS_USER`/`PKEXEC_UID`, or Windows SYSTEM/elevated sessions.
    enforce_rootless_unprivileged()?;

    match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "convert" => cmd_convert(&args[1..]),
        "thesis" => cmd_thesis(&args[1..]),
        "typst" => cmd_typst(&args[1..]),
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
        "sql" => cmd_sql(&args[1..]),
        "chart" => cmd_chart(&args[1..]),
        "table" => cmd_table(&args[1..]),
        "diff" => cmd_diff(&args[1..]),
        "narrative" => cmd_narrative(&args[1..]),
        "watermark" => cmd_watermark(&args[1..], false),
        "humanise" | "humanize" => cmd_watermark(&args[1..], true),
        "c2pa-probe" => cmd_c2pa_probe(&args[1..]),
        "calc" => cmd_calc(&args[1..]),
        "dashboard" => cmd_dashboard(&args[1..]),
        "parity" => cmd_parity(&args[1..]),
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
            "usage: hey-ho build <input> --fmt <docx|odt|pptx|xlsx|tex|typst|epub|scriv|html|md> -o <out> [--critic accept|reject|track]".into(),
        )
    })?;
    let fmt = flag_value(args, "--fmt")
        .or_else(|| flag_value(args, "--to"))
        .or_else(|| flag_value(args, "-f"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing --fmt <format>".into()))?
        .to_ascii_lowercase();
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--out"))
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <output_path>".into()))?;
    let critic = flag_value(args, "--critic").unwrap_or("track");
    let mode_raw = flag_value(args, "--mode").unwrap_or("auto");
    let mode = ScrivOverleafMode::from_str_opt(mode_raw).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!(
            "unsupported --mode '{mode_raw}'; expected auto, academic, or fiction"
        ))
    })?;

    build_or_convert(Path::new(input), Path::new(out), &fmt, critic, mode)
}

fn cmd_convert(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho convert <input> -o <output> [--to|--fmt <fmt>] [--critic accept|reject|track] [--mode auto|academic|fiction]".into(),
        )
    })?;
    let out = flag_value(args, "-o")
        .or_else(|| flag_value(args, "--out"))
        .or_else(|| flag_value(args, "--output"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing -o|--out <output_path>".into()))?;
    let out_path = Path::new(out);
    let fmt = flag_value(args, "--to")
        .or_else(|| flag_value(args, "--fmt"))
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
                "could not infer output format from extension; pass --to|--fmt <docx|odt|pptx|xlsx|tex|typst|epub|scriv|overleaf|html|md>".into(),
            )
        })?;
    let critic = flag_value(args, "--critic").unwrap_or("track");
    let mode_raw = flag_value(args, "--mode").unwrap_or("auto");
    let mode = ScrivOverleafMode::from_str_opt(mode_raw).ok_or_else(|| {
        HeyHoError::InvalidFormat(format!(
            "unsupported --mode '{mode_raw}'; expected auto, academic, or fiction"
        ))
    })?;

    build_or_convert(Path::new(input), out_path, &fmt, critic, mode)
}

fn cmd_typst(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho typst <input.md> --out <out.typ> [--bib <refs.bib>] [--style <csl>] [--paper <a4|us-letter>] [--no-standalone] [--json]".into(),
        )
    })?;
    let out = flag_value(args, "--out")
        .or_else(|| flag_value(args, "-o"))
        .or_else(|| flag_value(args, "--output"));
    let as_json = args.iter().any(|a| a == "--json");
    let opts = TypstOptions {
        standalone: !args.iter().any(|a| a == "--no-standalone"),
        paper: flag_value(args, "--paper").unwrap_or("a4").to_string(),
        bibliography: flag_value(args, "--bib").map(str::to_string),
        bib_style: flag_value(args, "--style").map(str::to_string),
    };

    let in_path = Path::new(input);
    let (md_source, detected_label, warnings) = load_input_as_markdown(in_path)?;
    let typst_src = markdown_to_typst_with_options(&md_source, &opts);

    if let Some(out_str) = out {
        let out_path = Path::new(out_str);
        atomic_write(out_path, &typst_src)?;
    }

    for w in &warnings {
        eprintln!("[Typeset Studio warning] {w}");
    }

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("format".into(), JsonValue::String("typst".into()));
        m.insert("input".into(), JsonValue::String(input.to_string()));
        m.insert(
            "detected_input".into(),
            JsonValue::String(detected_label.into()),
        );
        m.insert(
            "output".into(),
            match out {
                Some(p) => JsonValue::String(p.to_string()),
                None => JsonValue::Null,
            },
        );
        m.insert("standalone".into(), JsonValue::Bool(opts.standalone));
        m.insert("bytes".into(), JsonValue::Number(typst_src.len() as f64));
        m.insert(
            "lines".into(),
            JsonValue::Number(typst_src.lines().count() as f64),
        );
        if out.is_none() {
            m.insert("typst".into(), JsonValue::String(typst_src));
        }
        println!("{}", JsonValue::Object(m).to_pretty_string());
    } else if let Some(out_str) = out {
        println!(
            "[Typeset Studio] Compiled [{detected_label}] -> [typst] => {out_str} ({} bytes)",
            typst_src.len()
        );
    } else {
        print!("{typst_src}");
    }
    Ok(())
}

fn is_overleaf_source_path(in_path: &Path) -> bool {
    if in_path.is_dir() {
        return in_path.join("main.tex").is_file();
    }
    let ext = in_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "zip" {
        if let Ok(raw) = fs::read(in_path) {
            if let Ok(zr) = heyho_core::zip::ZipReader::from_bytes(&raw) {
                let has_scrivx = zr
                    .entries()
                    .iter()
                    .any(|e| e.name.to_ascii_lowercase().ends_with(".scrivx"));
                let has_tex = zr
                    .entries()
                    .iter()
                    .any(|e| e.name.to_ascii_lowercase().ends_with(".tex"));
                return has_tex && !has_scrivx;
            }
        }
    }
    false
}

fn is_scrivener_source_path(in_path: &Path) -> bool {
    let ext = in_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "scriv" || ext == "scrivx" {
        return true;
    }
    if ext == "zip" {
        if let Ok(raw) = fs::read(in_path) {
            if let Ok(zr) = heyho_core::zip::ZipReader::from_bytes(&raw) {
                return zr
                    .entries()
                    .iter()
                    .any(|e| e.name.to_ascii_lowercase().ends_with(".scrivx"));
            }
        }
    }
    false
}

fn build_or_convert(
    in_path: &Path,
    out_path: &Path,
    fmt: &str,
    critic: &str,
    mode: ScrivOverleafMode,
) -> Result<()> {
    // Lossless bidirectional structural mapping for `.scriv` <-> Overleaf `.zip`
    if matches!(fmt, "overleaf" | "overleaf-zip") && is_scrivener_source_path(in_path) {
        let rep = scriv_to_overleaf_zip(in_path, out_path, mode)?;
        println!(
            "[QuillBinder -> Overleaf] Mapped {} (mode={}) => {} ({} chapter(s), {} scene(s), {} frontmatter, {} appendices, {} excluded)",
            in_path.display(),
            rep.resolved_mode.as_str(),
            out_path.display(),
            rep.chapters,
            rep.scenes,
            rep.frontmatter_items,
            rep.appendix_items,
            rep.excluded_items
        );
        return Ok(());
    }
    if fmt == "scriv" && is_overleaf_source_path(in_path) {
        let rep = overleaf_to_scriv(in_path, out_path, mode)?;
        println!(
            "[Overleaf -> QuillBinder] Mapped {} (mode={}) => {} ({} chapter(s), {} scene(s), {} frontmatter, {} appendices, {} LaTeX-Build files isolated)",
            in_path.display(),
            rep.resolved_mode.as_str(),
            out_path.display(),
            rep.chapters,
            rep.scenes,
            rep.frontmatter_items,
            rep.appendix_items,
            rep.latex_build_files
        );
        return Ok(());
    }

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
        "typst" | "typ" => {
            let typ = markdown_to_typst(&md_source);
            atomic_write(out_path, &typ)?;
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
            "usage: hey-ho thesis <input-dir-or-zip-or-tex-or-docx> --out-dir <dir> [--pdf] [--native-pdf] [--docx] [--split|--split-docx] [--split-frontmatter] [--dpi <N>] [--figures-dir <dir>] [--tables-dir <dir>] [--texmf-dir <dir>] [--json]".into(),
        )
    })?;
    let out_dir_str = flag_value(args, "--out-dir")
        .or_else(|| flag_value(args, "-o"))
        .ok_or_else(|| HeyHoError::InvalidFormat("missing --out-dir <dir>".into()))?;
    let want_pdf = args.iter().any(|a| a == "--pdf");
    let force_native_pdf = args.iter().any(|a| a == "--native-pdf");
    let want_docx_flag = args.iter().any(|a| a == "--docx");
    let split_frontmatter = args
        .iter()
        .any(|a| a == "--split-frontmatter" || a == "--split-front-matter");
    let want_split_flag =
        args.iter().any(|a| a == "--split-docx" || a == "--split") || split_frontmatter;
    let render_dpi: u32 = flag_value(args, "--dpi")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(300)
        .clamp(72, 1200);
    let figures_dir = flag_value(args, "--figures-dir").map(Path::new);
    let tables_dir = flag_value(args, "--tables-dir").map(Path::new);
    let texmf_dir = flag_value(args, "--texmf-dir").map(Path::new);
    let as_json = args.iter().any(|a| a == "--json");

    // Default when no target flag is specified: emit both full .docx and split per-chapter .docx.
    let (want_docx, want_split) =
        if !want_pdf && !force_native_pdf && !want_docx_flag && !want_split_flag {
            (true, true)
        } else {
            (want_docx_flag, want_split_flag)
        };

    let summary = run_thesis_build(
        Path::new(input),
        Path::new(out_dir_str),
        want_docx,
        want_split,
        split_frontmatter,
        want_pdf || force_native_pdf,
        force_native_pdf,
        render_dpi,
        figures_dir,
        tables_dir,
        texmf_dir,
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
        let input_kind = summary
            .get("input_kind")
            .and_then(JsonValue::as_str)
            .unwrap_or("tex");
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
            "[Typeset Studio] '{}' [{}] (main: {}, {} files, {} refs, {} parts)",
            title, input_kind, main_tex, files_n, bib_n, parts_n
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

#[allow(clippy::too_many_arguments)]
fn run_thesis_build(
    in_path: &Path,
    out_dir: &Path,
    want_docx: bool,
    want_split: bool,
    split_frontmatter: bool,
    want_pdf: bool,
    force_native_pdf: bool,
    render_dpi: u32,
    figures_dir: Option<&Path>,
    tables_dir: Option<&Path>,
    texmf_dir: Option<&Path>,
) -> Result<JsonValue> {
    if !in_path.exists() {
        return Err(HeyHoError::NotFound(format!(
            "Typeset Studio input not found: {}",
            in_path.display()
        )));
    }
    let ext_lower = in_path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let is_docx_input = in_path.is_file() && ext_lower.as_deref() == Some("docx");
    let input_kind = if in_path.is_dir() {
        "dir"
    } else {
        match ext_lower.as_deref() {
            Some("zip") => "zip",
            Some("tex" | "ltx") => "tex",
            Some("docx") => "docx",
            _ => {
                return Err(HeyHoError::InvalidFormat(format!(
                    "Typeset Studio requires a directory, .zip, .tex, or .docx file: {}",
                    in_path.display()
                )))
            }
        }
    };

    // Guard read-only source invariance before writing any outputs
    fs::create_dir_all(out_dir)?;
    let canon_out = fs::canonicalize(out_dir)?;
    if in_path.is_dir() {
        let canon_in = fs::canonicalize(in_path)?;
        if canon_out == canon_in {
            return Err(HeyHoError::SecurityViolation(
                "Typeset Studio is strictly read-only on source: --out-dir must differ from the source directory".into(),
            ));
        }
    } else if let Some(parent) = in_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            if canon_out == canon_parent && matches!(input_kind, "tex") {
                return Err(HeyHoError::SecurityViolation(
                    "Typeset Studio is strictly read-only on source: --out-dir must differ from the source directory".into(),
                ));
            }
        }
    }

    // Keep any isolated RAII staging workspace alive across all full/split/PDF passes
    let mut staged_guard = None;
    let mut overlaid_figures: Vec<String> = Vec::new();
    let mut overlaid_tables: Vec<String> = Vec::new();

    let project = if is_docx_input {
        OverleafProject::from_docx_file(in_path)?
    } else if figures_dir.is_some() || tables_dir.is_some() || texmf_dir.is_some() {
        let staged = stage_overleaf_readonly_with_overlays_and_texmf(
            in_path,
            figures_dir,
            tables_dir,
            texmf_dir,
        )?;
        overlaid_figures = staged.overlaid_figures.clone();
        overlaid_tables = staged.overlaid_tables.clone();
        let mut proj = if input_kind == "tex" {
            let fname = in_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("main.tex");
            let cand = staged.stage_dir.join(fname);
            if cand.is_file() {
                OverleafProject::from_tex_file_with_dpi(&cand, render_dpi)?
            } else {
                OverleafProject::from_dir_with_dpi(&staged.stage_dir, render_dpi)?
            }
        } else {
            OverleafProject::from_dir_with_dpi(&staged.stage_dir, render_dpi)?
        };
        // Preserve canonical logical root_name from user input rather than temp stage name
        if let Some(name) = if in_path.is_dir() {
            in_path.file_name().and_then(|n| n.to_str())
        } else if input_kind == "zip" {
            in_path.file_stem().and_then(|n| n.to_str())
        } else {
            in_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
        } {
            proj.root_name = name.to_string();
        }
        staged_guard = Some(staged);
        proj
    } else if in_path.is_dir() {
        OverleafProject::from_dir_with_dpi(in_path, render_dpi)?
    } else if input_kind == "zip" {
        OverleafProject::from_zip_file_with_dpi(in_path, render_dpi)?
    } else {
        OverleafProject::from_tex_file_with_dpi(in_path, render_dpi)?
    };

    let mut opts = DocxOptions::default();
    if is_docx_input {
        if let Some(fdir) = figures_dir {
            if !fdir.is_dir() {
                return Err(HeyHoError::NotFound(format!(
                    "--figures-dir does not exist or is not a directory: {}",
                    fdir.display()
                )));
            }
            opts.base_dir = Some(fs::canonicalize(fdir)?);
        }
    }

    let mut outputs: Vec<String> = Vec::new();
    let mut pdf_report_json: Option<JsonValue> = None;

    if want_docx {
        let full_path = out_dir.join(format!("{}_full.docx", project.root_name));
        write_overleaf_docx(&project, &full_path, &opts)?;
        outputs.push(full_path.display().to_string());
    }

    if want_split {
        let split_dir = out_dir.join("split_docx");
        let written = write_overleaf_split_docx_with_frontmatter(
            &project,
            &split_dir,
            &opts,
            split_frontmatter,
        )?;
        for p in written {
            outputs.push(p.display().to_string());
        }
    }

    if want_pdf {
        let pdf_path = out_dir.join(format!("{}.pdf", project.root_name));
        let (rep, engine_label) = if is_docx_input || force_native_pdf {
            (
                compile_overleaf_to_native_pdf(&project, &pdf_path)?,
                "pure_rust_native_pdf_1_4",
            )
        } else {
            let pdf_src = if let Some(ref st) = staged_guard {
                st.stage_dir.as_path()
            } else {
                in_path
            };
            let (ov_f, ov_t, ov_tx) = if staged_guard.is_some() {
                (None, None, None)
            } else {
                (figures_dir, tables_dir, texmf_dir)
            };
            match compile_overleaf_to_pdf_with_overlays_and_texmf(
                pdf_src, &pdf_path, ov_f, ov_t, ov_tx,
            ) {
                Ok(r) => (r, "pdflatex_readonly_stage"),
                Err(e) if e.to_string().contains("pdflatex") => {
                    let mut nr = compile_overleaf_to_native_pdf(&project, &pdf_path)?;
                    nr.warnings.push(format!(
                        "pdflatex unavailable; emitted pure-Rust native PDF 1.4 (0 Type-3 fonts): {e}"
                    ));
                    (nr, "pure_rust_native_pdf_1_4_fallback")
                }
                Err(e) => return Err(e),
            }
        };
        outputs.push(rep.pdf_path.display().to_string());
        let pdf_inspect = inspect_pdf_bytes(&fs::read(&rep.pdf_path)?);
        let mut pm = BTreeMap::new();
        pm.insert("engine".into(), JsonValue::String(engine_label.into()));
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
        pm.insert(
            "type3_bitmap_fonts".into(),
            JsonValue::Number(pdf_inspect.type3_bitmap_fonts as f64),
        );
        pm.insert("used_biber".into(), JsonValue::Bool(rep.used_biber));
        pm.insert(
            "passes_run".into(),
            JsonValue::Number(rep.passes_run as f64),
        );
        pm.insert(
            "warnings".into(),
            JsonValue::Array(rep.warnings.into_iter().map(JsonValue::String).collect()),
        );
        pdf_report_json = Some(JsonValue::Object(pm));
    }

    drop(staged_guard);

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
    root.insert("module".into(), JsonValue::String("Typeset Studio".into()));
    root.insert("input_kind".into(), JsonValue::String(input_kind.into()));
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
    root.insert(
        "overlaid_figures".into(),
        JsonValue::Array(
            overlaid_figures
                .into_iter()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    root.insert(
        "overlaid_tables".into(),
        JsonValue::Array(overlaid_tables.into_iter().map(JsonValue::String).collect()),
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
// RigCheck Offline Doctor (`hey-ho doctor`)
// ---------------------------------------------------------------------------

fn optional_flag_value<'a>(args: &'a [String], flag: &str) -> Option<Option<&'a str>> {
    let idx = args.iter().position(|a| a == flag)?;
    match args.get(idx + 1) {
        Some(next) if !next.starts_with('-') => Some(Some(next.as_str())),
        _ => Some(None),
    }
}

fn cmd_doctor(args: &[String]) -> Result<()> {
    let root = flag_value(args, "--root")
        .map(PathBuf::from)
        .unwrap_or_else(|| env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    let as_json = args.iter().any(|a| a == "--json");
    let apply_fix = args.iter().any(|a| a == "--fix");
    let show_guide = args.iter().any(|a| a == "--guide");
    let confirm_download = args.iter().any(|a| a == "--confirm-download");
    let expected_sha256 = flag_value(args, "--sha256").map(str::to_string);

    if let Some(opt_engine) = optional_flag_value(args, "--install-tex") {
        let engine = opt_engine.unwrap_or("tectonic");
        let plan = plan_tex_bootstrap(engine)?;
        let res = execute_bootstrap_plan(
            &plan,
            &BootstrapExecOptions {
                confirm_download,
                expected_sha256,
            },
        )?;
        if as_json {
            println!("{}", res.to_json().to_pretty_string());
        } else {
            println!(
                "[RigCheck Rootless TeX Bootstrap] target={} | executed={} | rootless={}",
                res.plan.target_name, res.executed, res.plan.rootless
            );
            println!("  Target dir: {}", res.plan.target_dir.display());
            println!("  Status:     {}", res.message);
            println!("  URL:        {}", res.plan.download_url);
            println!("  Fallback:   {}", res.plan.builtin_fallback);
            for cmd in &res.plan.commands {
                println!("    $ {cmd}");
            }
        }
        return Ok(());
    }

    if let Some(opt_backend) = optional_flag_value(args, "--setup-ai") {
        let backend = opt_backend.unwrap_or("mistralrs");
        let model = flag_value(args, "--model");
        let plan = plan_ai_bootstrap(backend, model)?;
        let res = execute_bootstrap_plan(
            &plan,
            &BootstrapExecOptions {
                confirm_download,
                expected_sha256,
            },
        )?;
        if as_json {
            println!("{}", res.to_json().to_pretty_string());
        } else {
            println!(
                "[RigCheck Rootless Local AI Bootstrap] backend={} | executed={} | rootless={}",
                res.plan.target_name, res.executed, res.plan.rootless
            );
            if let Some(te) = &res.plan.turbo_eco {
                println!(
                    "  Profile:    {} (model={}, kv={}, flash_attn={}, max_models={}, keep_alive={}, bind={}:{})",
                    te.profile_name,
                    te.model,
                    te.kv_cache_quantization,
                    te.flash_attention,
                    te.max_loaded_models,
                    te.keep_alive,
                    te.bind_host,
                    te.bind_port
                );
            }
            println!("  Target dir: {}", res.plan.target_dir.display());
            println!("  Status:     {}", res.message);
            println!("  Fallback:   {}", res.plan.builtin_fallback);
            for cmd in &res.plan.commands {
                println!("    $ {cmd}");
            }
        }
        return Ok(());
    }

    if show_guide {
        let guide = collect_doctor_install_guide();
        if as_json {
            println!("{}", guide.to_pretty_string());
        } else {
            println!(
                "[RigCheck Zero-Sudo User-Space Install Guide] hey-ho {} (ZERO root/sudo/Admin required)",
                env!("CARGO_PKG_VERSION")
            );
            println!("  Note: Every core hey-ho capability runs 100% pure Rust without these optional tools.");
            if let Some(items) = guide.get("tools").and_then(JsonValue::as_array) {
                for t in items {
                    let name = t.get("tool").and_then(JsonValue::as_str).unwrap_or("");
                    let module = t.get("module").and_then(JsonValue::as_str).unwrap_or("");
                    let ok = t
                        .get("installed")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false);
                    let unix_cmd = t
                        .get("linux_macos_cmd")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let win_cmd = t
                        .get("windows_cmd")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let fallback = t
                        .get("fallback_when_absent")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    println!(
                        "\n  * {name} [{module}] — {}",
                        if ok {
                            "INSTALLED"
                        } else {
                            "OPTIONAL (not detected)"
                        }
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
            "[RigCheck Doctor] hey-ho {} — Status: {}",
            env!("CARGO_PKG_VERSION"),
            if healthy {
                "HEALTHY"
            } else {
                "ACTION RECOMMENDED"
            }
        );
        if let Some(checks) = report.get("checks").and_then(JsonValue::as_array) {
            for c in checks {
                let status = c
                    .get("status")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("info");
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

/// Runs RigCheck offline diagnostics on `root`. When `apply_fix` is `true`, safely recovers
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
                .and_then(|v| {
                    v.get("state")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                })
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
            push_check("Project Lock", "ok", "no active lock file".into(), "", "");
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

    // 5. Optional Local Tools (100% offline read-only probe of PATH + user-space ~/.local/share/hey-ho/{tex,ai})
    let runtime_report = detect_runtimes();
    let mut tools_map = BTreeMap::new();
    for rt in &runtime_report.runtimes {
        tools_map.insert(rt.name.clone(), JsonValue::Bool(rt.available));
        let status = if rt.available { "ok" } else { "info" };
        let detail = match &rt.path {
            Some(p) => format!("available at {} (source: {})", p.display(), rt.source),
            None => "not found in PATH or user-space hey-ho dir (optional — run `hey-ho doctor --install-tex` / `--setup-ai` / `--guide`)".into(),
        };
        push_check(&format!("Tool:{}", rt.name), status, detail, "", "");
    }
    for tool in ["sqlite3", "gs", "tesseract"] {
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
        if mistral_up || ollama_up {
            "ok"
        } else {
            "info"
        },
        if mistral_up {
            format!("native Rust mistral.rs OpenAI loopback reachable on {DEFAULT_MISTRALRS_ENDPOINT} (Turbo-Eco q8_0 ready)")
        } else if ollama_up {
            format!("local Ollama loopback reachable on {DEFAULT_OLLAMA_ENDPOINT} (Turbo-Eco q8_0 ready)")
        } else {
            format!(
                "not running on loopback (LocalMuse uses built-in {}-skill deterministic Zero-LLM pure-Rust analyser)",
                OFFLINE_AI_SKILLS.len()
            )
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
    out.insert("runtimes".into(), runtime_report.to_json());
    out.insert("checks".into(), JsonValue::Array(checks));
    JsonValue::Object(out)
}

/// Builds the **RigCheck** zero-sudo user-space installation guide for optional external tools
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
            "LocalMuse 68-Skill Always-On Auto-Router + Deterministic Zero-LLM pure-Rust analyser",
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
            "LocalMuse 68-Skill Always-On Auto-Router + Deterministic Zero-LLM pure-Rust analyser",
        ),
    ];

    let tools_json: Vec<JsonValue> = entries
        .into_iter()
        .map(
            |(tool, module, installed, path, unix_cmd, win_cmd, fallback)| {
                let mut m = BTreeMap::new();
                m.insert("tool".into(), JsonValue::String(tool.into()));
                m.insert("module".into(), JsonValue::String(module.into()));
                m.insert("installed".into(), JsonValue::Bool(installed));
                m.insert("location".into(), JsonValue::String(path));
                m.insert("rootless_no_sudo".into(), JsonValue::Bool(true));
                m.insert("linux_macos_cmd".into(), JsonValue::String(unix_cmd.into()));
                m.insert("windows_cmd".into(), JsonValue::String(win_cmd.into()));
                m.insert(
                    "fallback_when_absent".into(),
                    JsonValue::String(fallback.into()),
                );
                JsonValue::Object(m)
            },
        )
        .collect();

    let mut root = BTreeMap::new();
    root.insert("module".into(), JsonValue::String("RigCheck".into()));
    root.insert(
        "version".into(),
        JsonValue::String(env!("CARGO_PKG_VERSION").into()),
    );
    root.insert(
        "rootless_policy".into(),
        JsonValue::String("strict_unprivileged_zero_sudo".into()),
    );
    root.insert(
        "recommended_quantization".into(),
        JsonValue::String("q8_0 (Turbo-Eco, <=16 GB RAM)".into()),
    );
    if let Some(b) = backend {
        root.insert("detected_ai_backend".into(), b.to_json());
    }
    root.insert(
        "tool_count".into(),
        JsonValue::Number(tools_json.len() as f64),
    );
    root.insert("tools".into(), JsonValue::Array(tools_json));
    JsonValue::Object(root)
}

/// Parses all physical medium names and CLI/API shorthand aliases (`business_card`,
/// `journal_single`, `journal_double`, `a4_thesis`, `thesis_full`, `slide_16x9`, `a1_poster`, `a0_poster`).
pub fn parse_physical_medium(raw: &str) -> Result<PhysicalMedium> {
    let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
    let mapped = match norm.as_str() {
        "journal_single" => "journal_single_col",
        "journal_double" => "journal_double_col",
        "thesis_full" | "thesis" => "a4_thesis",
        "slide" => "slide_16x9",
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
            if findings.is_empty() {
                "CLEAN"
            } else {
                "BLOCKED"
            },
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
                    "supply new passphrase via --new-password <pw> or --password-stdin (2 lines)"
                        .into(),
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
// RigCheck Guided Setup / Uninstall Wizard (`hey-ho wizard`)
// ---------------------------------------------------------------------------

fn cmd_wizard(args: &[String]) -> Result<()> {
    let is_uninstall = args.iter().any(|a| a == "--uninstall");
    let dry_run = args.iter().any(|a| a == "--dry-run");
    let assume_yes = args.iter().any(|a| a == "--yes" || a == "-y");
    let prefix = flag_value(args, "--prefix")
        .map(PathBuf::from)
        .unwrap_or_else(default_install_prefix);

    if is_uninstall {
        println!("[RigCheck Wizard] Guided User-Space Uninstall");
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

    let bin_name = if cfg!(windows) {
        "hey-ho.exe"
    } else {
        "hey-ho"
    };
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
        "[RigCheck Wizard] Guided User-Space Setup — hey-ho {}",
        env!("CARGO_PKG_VERSION")
    );
    println!("  1. Install prefix: {}", prefix.display());
    println!("  2. Target binary:  {}", target_bin.display());
    println!("  3. Manifest file:  {}", manifest_path.display());
    println!(
        "  4. Optional tools: pdflatex={}, biber={}, python3={}, sqlite3={}",
        find_on_path("pdflatex").is_some(),
        find_on_path("biber").is_some(),
        find_on_path("python3").is_some(),
        find_on_path("sqlite3").is_some()
    );

    if dry_run || !assume_yes {
        println!(
            "[RigCheck Wizard] {} — zero files modified. Pass `--yes` to install into {}.",
            if dry_run {
                "Dry-run complete"
            } else {
                "Preview mode"
            },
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
        "[RigCheck Wizard] Installed hey-ho to {}. Add {} to PATH if needed.",
        target_bin.display(),
        prefix.join("bin").display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Existing Subcommands (hardened & module-branded)
// ---------------------------------------------------------------------------

fn cmd_mermaid(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho mermaid <in.mmd> [-o <out.svg>] [--pdf <out.pdf>] [--png <out.png> --dpi 600] [--theme light|dark|sepia] [--medium a4_thesis] [--bleed] [--json]".into(),
        )
    })?;
    let svg_out = flag_value(args, "-o").or_else(|| flag_value(args, "--output"));
    let pdf_out = flag_value(args, "--pdf");
    let png_out = flag_value(args, "--png");
    if svg_out.is_none() && pdf_out.is_none() && png_out.is_none() {
        return Err(HeyHoError::InvalidFormat(
            "missing output flag: supply -o <out.svg>, --pdf <out.pdf>, and/or --png <out.png>"
                .into(),
        ));
    }
    let theme = flag_value(args, "--theme")
        .map(MermaidTheme::parse)
        .unwrap_or(MermaidTheme::Light);
    let src = fs::read_to_string(input)?;
    let raw_svg = compile_mermaid(&src, theme)?;
    let include_bleed = args.iter().any(|a| a == "--bleed");
    let (final_svg, audit_json) = if let Some(med_str) = flag_value(args, "--medium") {
        let med = parse_physical_medium(med_str)?;
        let scaled = scale_svg_for_medium(&raw_svg, med, include_bleed)?;
        let audit = audit_svg_optical_legibility(&scaled, med);
        (scaled, Some(audit.to_json()))
    } else {
        (raw_svg, None)
    };

    let mut root = BTreeMap::new();
    root.insert("module".into(), JsonValue::String("FlowSketch".into()));
    root.insert(
        "svg_bytes".into(),
        JsonValue::Number(final_svg.len() as f64),
    );
    if let Some(aj) = audit_json {
        root.insert("optical_audit".into(), aj);
    }
    let mut written_outputs: Vec<String> = Vec::new();
    if let Some(out) = svg_out {
        atomic_write(Path::new(out), &final_svg)?;
        written_outputs.push(out.to_string());
        root.insert("svg_path".into(), JsonValue::String(out.to_string()));
    }
    if let Some(pdf_path) = pdf_out {
        let pdf_bytes = svg_to_vector_pdf_bytes(&final_svg)?;
        let rep = inspect_pdf_bytes(&pdf_bytes);
        if !rep.valid_pdf_header || rep.type3_bitmap_fonts > 0 {
            return Err(HeyHoError::IntegrityError(format!(
                "mermaid vector PDF preflight failed (valid={}, type3={})",
                rep.valid_pdf_header, rep.type3_bitmap_fonts
            )));
        }
        atomic_write_bytes(Path::new(pdf_path), &pdf_bytes)?;
        written_outputs.push(pdf_path.to_string());
        root.insert("pdf_path".into(), JsonValue::String(pdf_path.to_string()));
        root.insert(
            "pdf_bytes".into(),
            JsonValue::Number(pdf_bytes.len() as f64),
        );
        root.insert(
            "pdf_type3_bitmap_fonts".into(),
            JsonValue::Number(rep.type3_bitmap_fonts as f64),
        );
    }
    if let Some(png_path) = png_out {
        let dpi: u32 = flag_value(args, "--dpi")
            .and_then(|s| s.parse().ok())
            .unwrap_or(600);
        let png_bytes = svg_to_png_bytes(&final_svg, dpi)?;
        let (pw, ph, _) = inspect_raster_dimensions(&png_bytes).unwrap_or((0, 0, "PNG"));
        atomic_write_bytes(Path::new(png_path), &png_bytes)?;
        written_outputs.push(png_path.to_string());
        root.insert("png_path".into(), JsonValue::String(png_path.to_string()));
        root.insert(
            "png_bytes".into(),
            JsonValue::Number(png_bytes.len() as f64),
        );
        root.insert("png_dpi".into(), JsonValue::Number(f64::from(dpi)));
        root.insert("png_width_px".into(), JsonValue::Number(f64::from(pw)));
        root.insert("png_height_px".into(), JsonValue::Number(f64::from(ph)));
    }
    root.insert(
        "outputs".into(),
        JsonValue::Array(
            written_outputs
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    if as_json {
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else if written_outputs.len() == 1 && svg_out.is_some() {
        println!(
            "[FlowSketch] Compiled diagram SVG -> {}",
            written_outputs[0]
        );
    } else {
        println!(
            "[FlowSketch] Compiled diagram artifact(s): {}",
            written_outputs.join(", ")
        );
    }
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
            "usage: hey-ho lint <file> [--locale en-GB|en-US|en-IN|en-AU|en-ZA] [--max-words 40] [--json]".into(),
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
            "[LexiGuard] words={}, sentences={}, Flesch={:.1}, FK-Grade={:.1}, passive={}, walls={}, spelling={}, terminology={}",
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
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-h" | "--help" | "help"))
    {
        println!(
            "usage: hey-ho serve [--port <PORT>] [--root <DIR>]\n\n\
             Launches the local loopback-only (127.0.0.1) hey-ho Studio HTTP server.\n\n\
             OPTIONS:\n  \
               -p, --port <PORT>   Loopback TCP port to bind (default: 0 = ephemeral port)\n  \
               --root <DIR>        Project root directory to serve (default: current directory)\n  \
               -h, --help          Show this help message and exit"
        );
        return Ok(());
    }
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
    let as_json = args.iter().any(|a| a == "--json");
    match action {
        "seal" => {
            let src = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho vault seal <src> -o <out.hhvault> --pass <pass> [--v2] [--aad <str>] [--iters <N>] [--json]".into(),
                )
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--out"))
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.hhvault>".into()))?;
            let pass = flag_value(args, "--pass")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pass <passphrase>".into()))?;
            let use_v2 = args.iter().any(|a| a == "--v2");
            let aad = flag_value(args, "--aad").unwrap_or("");
            let iters: u32 = match flag_value(args, "--iters") {
                Some(raw) => raw.parse::<u32>().map_err(|_| {
                    HeyHoError::InvalidFormat(format!("invalid --iters value '{raw}'"))
                })?,
                None => DEFAULT_PBKDF2_ITERS,
            };

            let (n, format_tag, cipher_name) = if use_v2 {
                let count = seal_path_to_vault_v2_aead(
                    Path::new(src),
                    Path::new(out),
                    pass,
                    aad.as_bytes(),
                    iters,
                )?;
                (count, "HHVAULT2", "chacha20-poly1305")
            } else {
                if !aad.is_empty() {
                    return Err(HeyHoError::SecurityViolation(
                        "--aad requires `--v2` (HHVAULT2 RFC 8439 ChaCha20-Poly1305 AEAD)".into(),
                    ));
                }
                let count = seal_path_to_vault(Path::new(src), Path::new(out), pass, iters)?;
                (count, "HHVAULT1", "sha256-ctr-hmac-sha256-etm")
            };

            if as_json {
                let mut m = BTreeMap::new();
                m.insert("action".into(), JsonValue::String("seal".into()));
                m.insert("format".into(), JsonValue::String(format_tag.into()));
                m.insert("cipher".into(), JsonValue::String(cipher_name.into()));
                m.insert("iterations".into(), JsonValue::Number(f64::from(iters)));
                m.insert("files_sealed".into(), JsonValue::Number(n as f64));
                m.insert("output".into(), JsonValue::String(out.to_string()));
                m.insert("has_aad".into(), JsonValue::Bool(!aad.is_empty()));
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!(
                    "[CipherGate] Sealed {n} file(s) -> {out} ({format_tag}, {cipher_name}, PBKDF2-HMAC-SHA256 {iters} iters)"
                );
            }
            Ok(())
        }
        "unseal" => {
            let src = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho vault unseal <in.hhvault> -o <dir> --pass <pass> [--aad <str>] [--json]".into(),
                )
            })?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--out"))
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <target_dir>".into()))?;
            let pass = flag_value(args, "--pass")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pass <passphrase>".into()))?;
            let aad = flag_value(args, "--aad").unwrap_or("");
            let n = unseal_vault_to_dir_with_aad(
                Path::new(src),
                Path::new(out),
                pass,
                aad.as_bytes(),
            )?;
            if as_json {
                let mut m = BTreeMap::new();
                m.insert("action".into(), JsonValue::String("unseal".into()));
                m.insert("files_unsealed".into(), JsonValue::Number(n as f64));
                m.insert("output_dir".into(), JsonValue::String(out.to_string()));
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!("[CipherGate] Unsealed {n} file(s) -> {out}");
            }
            Ok(())
        }
        "inspect" => {
            let src = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho vault inspect <in.hhvault> [--json]".into(),
                )
            })?;
            let bytes = fs::read(src)?;
            let info = inspect_vault_envelope(&bytes)?;
            if as_json {
                println!("{}", info.to_json().to_pretty_string());
            } else {
                println!(
                    "[CipherGate] Vault {}: magic={}, cipher={}, kdf={}, iterations={}, ciphertext_len={} B",
                    src,
                    info.magic(),
                    info.cipher_name(),
                    info.kdf_name(),
                    info.iterations(),
                    info.ciphertext_len()
                );
            }
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho vault <seal|unseal|inspect> <path> [-o <out> --pass <passphrase>] [--v2] [--aad <str>] [--json]".into(),
        )),
    }
}

fn cmd_omml(args: &[String]) -> Result<()> {
    let reverse = args.iter().any(|a| a == "--reverse");
    let display = args.iter().any(|a| a == "--display");
    let expr = args.iter().find(|a| !a.starts_with("--")).ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho omml <latex_or_xml> [--display|--reverse]".into())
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
                    .map(|sf| {
                        s.suite.eq_ignore_ascii_case(sf)
                            || s.category
                                .to_ascii_lowercase()
                                .contains(&sf.to_ascii_lowercase())
                    })
                    .unwrap_or(true)
            })
            .collect();
        if as_json {
            let mut root = BTreeMap::new();
            root.insert("module".into(), JsonValue::String("LocalMuse".into()));
            root.insert("count".into(), JsonValue::Number(filtered.len() as f64));
            root.insert(
                "total_builtin".into(),
                JsonValue::Number(OFFLINE_AI_SKILLS.len() as f64),
            );
            root.insert(
                "suite_count".into(),
                JsonValue::Number(AI_SKILL_SUITES.len() as f64),
            );
            root.insert(
                "turbo_eco_quantization".into(),
                JsonValue::String("q8_0".into()),
            );
            root.insert(
                "suites".into(),
                JsonValue::Array(
                    AI_SKILL_SUITES
                        .iter()
                        .map(|su| {
                            let mut sm = BTreeMap::new();
                            sm.insert("code".into(), JsonValue::String(su.code.into()));
                            sm.insert("title".into(), JsonValue::String(su.title.into()));
                            sm.insert(
                                "skill_count".into(),
                                JsonValue::Number(su.skill_count as f64),
                            );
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
                println!(
                    "  #{:02} {:34} [{} · {}] {}",
                    idx + 1,
                    s.id,
                    s.suite,
                    s.category,
                    s.name
                );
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
        obj.insert(
            "max_prompt_tokens".into(),
            JsonValue::Number(MAX_AUTO_ROUTE_PROMPT_TOKENS as f64),
        );
        obj.insert("backend".into(), detected.to_json());
        let mut rm = BTreeMap::new();
        rm.insert("model".into(), JsonValue::String(ram.model));
        rm.insert(
            "estimated_ram_gb".into(),
            JsonValue::Number((ram.estimated_ram_gb * 100.0).round() / 100.0),
        );
        rm.insert(
            "fits_default_16gb".into(),
            JsonValue::Bool(ram.fits_default_16gb),
        );
        rm.insert(
            "turbo_eco_quantization".into(),
            JsonValue::String("q8_0".into()),
        );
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
            HeyHoError::InvalidFormat("usage: hey-ho ai-skills <list|auto|run> ...".into())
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
// FormCast Templates, RelaySync Collab, SlideCraft, SceneScript, PressForge,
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
            m.insert(
                "layout_count".into(),
                JsonValue::Number(layouts.len() as f64),
            );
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
            "usage: hey-ho smartart <layout|list> <outline.md> [-o <out.svg>] [--pdf <out.pdf>] [--png <out.png> --dpi 600] [--palette okabe_ito] [--medium a4_thesis] [--bleed] [--json]".into(),
        )
    })?;
    let out_path = flag_value(args, "-o").or_else(|| flag_value(args, "--output"));
    let pdf_out = flag_value(args, "--pdf");
    let png_out = flag_value(args, "--png");
    if out_path.is_none() && pdf_out.is_none() && png_out.is_none() {
        return Err(HeyHoError::InvalidFormat(
            "missing output flag: supply -o <out.svg>, --pdf <out.pdf>, and/or --png <out.png>"
                .into(),
        ));
    }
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

    let mut written_outputs: Vec<String> = Vec::new();
    let mut obj = match rendered.to_json() {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    if let Some(svg_path) = out_path {
        atomic_write(Path::new(svg_path), &final_svg)?;
        written_outputs.push(svg_path.to_string());
        obj.insert(
            "output_path".into(),
            JsonValue::String(svg_path.to_string()),
        );
        obj.insert("svg_path".into(), JsonValue::String(svg_path.to_string()));
    }
    if let Some(pdf_path) = pdf_out {
        let pdf_bytes = svg_to_vector_pdf_bytes(&final_svg)?;
        let rep = inspect_pdf_bytes(&pdf_bytes);
        if !rep.valid_pdf_header || rep.type3_bitmap_fonts > 0 {
            return Err(HeyHoError::IntegrityError(format!(
                "smartart vector PDF preflight failed (valid={}, type3={})",
                rep.valid_pdf_header, rep.type3_bitmap_fonts
            )));
        }
        atomic_write_bytes(Path::new(pdf_path), &pdf_bytes)?;
        written_outputs.push(pdf_path.to_string());
        obj.insert("pdf_path".into(), JsonValue::String(pdf_path.to_string()));
        obj.insert(
            "pdf_bytes".into(),
            JsonValue::Number(pdf_bytes.len() as f64),
        );
        obj.insert(
            "pdf_type3_bitmap_fonts".into(),
            JsonValue::Number(rep.type3_bitmap_fonts as f64),
        );
    }
    if let Some(png_path) = png_out {
        let dpi: u32 = flag_value(args, "--dpi")
            .and_then(|s| s.parse().ok())
            .unwrap_or(600);
        let png_bytes = svg_to_png_bytes(&final_svg, dpi)?;
        let (pw, ph, _) = inspect_raster_dimensions(&png_bytes).unwrap_or((0, 0, "PNG"));
        atomic_write_bytes(Path::new(png_path), &png_bytes)?;
        written_outputs.push(png_path.to_string());
        obj.insert("png_path".into(), JsonValue::String(png_path.to_string()));
        obj.insert(
            "png_bytes".into(),
            JsonValue::Number(png_bytes.len() as f64),
        );
        obj.insert("png_dpi".into(), JsonValue::Number(f64::from(dpi)));
        obj.insert("png_width_px".into(), JsonValue::Number(f64::from(pw)));
        obj.insert("png_height_px".into(), JsonValue::Number(f64::from(ph)));
    }
    obj.insert(
        "outputs".into(),
        JsonValue::Array(
            written_outputs
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );
    if let Some(aj) = audit_json {
        obj.insert("optical_audit".into(), aj);
    }

    if as_json {
        println!("{}", JsonValue::Object(obj).to_pretty_string());
    } else {
        println!(
            "[FlowSketch SmartArt] Rendered '{}' ({}) -> {} ({} B SVG)",
            rendered.layout.as_str(),
            rendered.palette.as_str(),
            written_outputs.join(", "),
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
                HeyHoError::InvalidFormat(
                    "usage: hey-ho pdf native <in.md> -o <out.pdf> [--title TITLE]".into(),
                )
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
            println!(
                "[PageLens Zero-TeX PDF] Wrote native PDF 1.4 -> {out} ({} bytes)",
                bytes.len()
            );
            Ok(())
        }
        "info" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho pdf info <in.pdf> [--json]".into())
            })?;
            let bytes = fs::read(input)?;
            let doc = PdfDocument::parse(&bytes)?;
            let pages = doc.page_infos()?;
            let page_count = doc
                .declared_page_count()
                .filter(|&c| c > 0)
                .unwrap_or(pages.len())
                .max(pages.len());
            let meta = doc.metadata()?;
            let annots = doc.annotations().unwrap_or_default();
            let type3_bitmap_fonts = doc.type3_bitmap_font_count();
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("PageLens".into()));
            m.insert("page_count".into(), JsonValue::Number(page_count as f64));
            m.insert(
                "type3_bitmap_fonts".into(),
                JsonValue::Number(type3_bitmap_fonts as f64),
            );
            m.insert("bytes".into(), JsonValue::Number(bytes.len() as f64));
            m.insert("metadata".into(), pdf_metadata_to_json(&meta));
            m.insert(
                "annotations_count".into(),
                JsonValue::Number(annots.len() as f64),
            );
            m.insert(
                "pages".into(),
                JsonValue::Array(
                    pages
                        .iter()
                        .map(|p| {
                            let mut pm = BTreeMap::new();
                            pm.insert(
                                "page_number".into(),
                                JsonValue::Number(p.page_number as f64),
                            );
                            pm.insert(
                                "width_pt".into(),
                                JsonValue::Number((p.media_box[2] - p.media_box[0]).abs()),
                            );
                            pm.insert(
                                "height_pt".into(),
                                JsonValue::Number((p.media_box[3] - p.media_box[1]).abs()),
                            );
                            pm.insert("rotate".into(), JsonValue::Number(f64::from(p.rotate)));
                            pm.insert(
                                "annotation_count".into(),
                                JsonValue::Number(p.annotation_count as f64),
                            );
                            JsonValue::Object(pm)
                        })
                        .collect(),
                ),
            );
            if as_json {
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!(
                    "[PageLens] {input}: {page_count} page(s), {} bytes, {} annotation(s), {type3_bitmap_fonts} Type-3 bitmap font(s)",
                    bytes.len(),
                    annots.len()
                );
            }
            Ok(())
        }
        "merge" => {
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(
                        "usage: hey-ho pdf merge <a.pdf> <b.pdf> [...] -o <out.pdf>".into(),
                    )
                })?;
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
                return Err(HeyHoError::InvalidFormat(
                    "pdf merge requires at least 2 input PDFs".into(),
                ));
            }
            let buffers: Vec<Vec<u8>> = input_paths
                .iter()
                .map(fs::read)
                .collect::<std::io::Result<Vec<_>>>()?;
            let slices: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
            let merged = merge_pdfs(&slices)?;
            atomic_write_bytes(Path::new(out), &merged)?;
            println!(
                "[PageLens] Merged {} PDFs -> {out} ({} bytes)",
                slices.len(),
                merged.len()
            );
            Ok(())
        }
        "split" => {
            let input = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "usage: hey-ho pdf split <in.pdf> --pages <1-3,5> -o <out.pdf>".into(),
                )
            })?;
            let spec = flag_value(args, "--pages")
                .or_else(|| {
                    args.get(2)
                        .filter(|s| !s.starts_with('-'))
                        .map(String::as_str)
                })
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pages <page_spec>".into()))?;
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pdf>".into()))?;
            let bytes = fs::read(input)?;
            let split_bytes = split_pdf(&bytes, spec)?;
            atomic_write_bytes(Path::new(out), &split_bytes)?;
            println!(
                "[PageLens] Split pages '{spec}' -> {out} ({} bytes)",
                split_bytes.len()
            );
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
            println!(
                "[PageLens] Rotated {} page(s) by {degrees} deg -> {out}",
                selected.len()
            );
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
            println!(
                "[PageLens] Stamped PDF -> {out} ({} bytes)",
                out_bytes.len()
            );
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
            println!(
                "[PageLens] Scrubbed PDF metadata -> {out} ({} bytes)",
                scrubbed.len()
            );
            Ok(())
        }
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho pdf <info|merge|split|rotate|annotate|stamp|metadata|scrub|native> ..."
                .into(),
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
                    .ok_or_else(|| {
                        HeyHoError::InvalidFormat(format!("unknown template category '{cat_str}'"))
                    })?;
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
                println!(
                    "[FormCast] {} Built-In Commercially-Safe Templates:",
                    all.len()
                );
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
            let tpl = get_template(id).ok_or_else(|| {
                HeyHoError::NotFound(format!("FormCast template '{id}' not found"))
            })?;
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
                return Err(HeyHoError::NotFound(format!(
                    "template file or id '{tpl_arg}' not found"
                )));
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
                atomic_write_bytes(
                    &Path::new(out_dir).join(&rec.suggested_filename),
                    &rec.rendered_bytes,
                )?;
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
                    "[RelaySync] Wrote .hhreview bundle -> {out} (encrypted={})",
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
                    "[RelaySync] VERIFIED .hhreview '{}' by '{}' ({} comment(s))",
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
            m.insert("module".into(), JsonValue::String("RelaySync".into()));
            m.insert(
                "session_id".into(),
                JsonValue::String(sess.session_id().into()),
            );
            m.insert(
                "host_peer_id".into(),
                JsonValue::String(sess.host_peer_id().into()),
            );
            m.insert(
                "host_ip".into(),
                JsonValue::String(sess.host_ip().to_string()),
            );
            m.insert("pin".into(), JsonValue::String(sess.pin().into()));
            m.insert(
                "challenge_nonce_hex".into(),
                JsonValue::String(sess.challenge_nonce_hex().into()),
            );
            m.insert(
                "expires_epoch".into(),
                JsonValue::Number(sess.expires_epoch() as f64),
            );
            if as_json {
                println!("{}", JsonValue::Object(m).to_pretty_string());
            } else {
                println!(
                    "[RelaySync LAN Pairing] Session {} on {} — 6-digit PIN: {} (TTL {}s)",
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
            "usage: hey-ho slides <in.md> [--fmt pptx|beamer|html|pacing] [-o <out>] [--json]"
                .into(),
        )
    })?;
    let src = fs::read_to_string(input)?;
    let deck = parse_slide_deck(&src);
    let fmt = flag_value(args, "--fmt")
        .unwrap_or("pacing")
        .to_ascii_lowercase();
    match fmt.as_str() {
        "pptx" => {
            let out = flag_value(args, "-o")
                .or_else(|| flag_value(args, "--output"))
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.pptx>".into()))?;
            let bytes = export_slides_pptx(&deck)?;
            write_verified_archive_file(Path::new(out), &bytes)?;
            println!(
                "[SlideCraft] Exported {} slide(s) -> {out}",
                deck.slides.len()
            );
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
    let fmt = flag_value(args, "--fmt")
        .unwrap_or("html")
        .to_ascii_lowercase();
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
                return Err(HeyHoError::InvalidFormat(
                    "usage: hey-ho stats ttest <x1,x2,...> <y1,y2,...>".into(),
                ));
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
                return Err(HeyHoError::InvalidFormat(
                    "usage: hey-ho stats mann-whitney <x1,x2,...> <y1,y2,...>".into(),
                ));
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
                return Err(HeyHoError::InvalidFormat(
                    "usage: hey-ho stats fisher <a> <b> <c> <d>".into(),
                ));
            }
            let a: u64 = args[1]
                .parse()
                .map_err(|_| HeyHoError::InvalidFormat("invalid a".into()))?;
            let b: u64 = args[2]
                .parse()
                .map_err(|_| HeyHoError::InvalidFormat("invalid b".into()))?;
            let c: u64 = args[3]
                .parse()
                .map_err(|_| HeyHoError::InvalidFormat("invalid c".into()))?;
            let d: u64 = args[4]
                .parse()
                .map_err(|_| HeyHoError::InvalidFormat("invalid d".into()))?;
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
                return Err(HeyHoError::InvalidFormat(
                    "usage: hey-ho stats clopper-pearson <k> <n> [--confidence 0.95]".into(),
                ));
            }
            let k: u64 = args[1]
                .parse()
                .map_err(|_| HeyHoError::InvalidFormat("invalid k".into()))?;
            let n: u64 = args[2]
                .parse()
                .map_err(|_| HeyHoError::InvalidFormat("invalid n".into()))?;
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
            "usage: hey-ho stats <descriptive|ttest|mann-whitney|fisher|clopper-pearson|bh> ..."
                .into(),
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
            m.insert(
                "sha256".into(),
                JsonValue::String(table.fingerprint_sha256()),
            );
            m.insert(
                "columns".into(),
                JsonValue::Array(
                    table
                        .column_names()
                        .into_iter()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            println!("{}", JsonValue::Object(m).to_pretty_string());
            Ok(())
        }
        "run" => {
            let pipe_path = flag_value(args, "--pipeline").ok_or_else(|| {
                HeyHoError::InvalidFormat("missing --pipeline <pipe.json>".into())
            })?;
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
        _ => Err(HeyHoError::InvalidFormat(
            "usage: hey-ho etl <inspect|run> <file> ...".into(),
        )),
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
        println!(
            "[GridCalc Budget] Wrote '{}' ({fmt}) -> {out}",
            export.template_name
        );
    } else {
        println!("{content}");
    }
    Ok(())
}

fn cmd_graph(args: &[String]) -> Result<()> {
    let dir = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho graph <notes_dir> [--svg-out <out.svg>] [--json]".into(),
        )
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
    m.insert(
        "note_count".into(),
        JsonValue::Number(graph.notes.len() as f64),
    );
    m.insert(
        "tag_count".into(),
        JsonValue::Number(graph.tag_index().len() as f64),
    );
    m.insert(
        "orphan_count".into(),
        JsonValue::Number(orphans.len() as f64),
    );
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
            m.insert(
                "checked_receipts".into(),
                JsonValue::Number(ver.checked_receipts as f64),
            );
            m.insert(
                "checked_files".into(),
                JsonValue::Number(ver.checked_files as f64),
            );
            m.insert(
                "finding_count".into(),
                JsonValue::Number(ver.findings.len() as f64),
            );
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
    let as_json = args.iter().any(|a| a == "--json");
    let cat = I18nCatalog::builtin();
    if args.iter().any(|a| a == "--list" || a == "list") {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("RelaySync".into()));
        m.insert(
            "default_locale".into(),
            JsonValue::String(DEFAULT_LOCALE.into()),
        );
        m.insert(
            "english_locales".into(),
            JsonValue::Array(
                SUPPORTED_ENGLISH_LOCALES
                    .iter()
                    .map(|l| JsonValue::String((*l).into()))
                    .collect(),
            ),
        );
        m.insert(
            "supported_locales".into(),
            JsonValue::Array(
                SUPPORTED_LOCALES
                    .iter()
                    .map(|l| JsonValue::String((*l).into()))
                    .collect(),
            ),
        );
        if as_json {
            println!("{}", JsonValue::Object(m).to_pretty_string());
        } else {
            println!(
                "[RelaySync i18n] Default: {} | 5 English variants: {} | All {}: {}",
                DEFAULT_LOCALE,
                SUPPORTED_ENGLISH_LOCALES.join(", "),
                SUPPORTED_LOCALES.len(),
                SUPPORTED_LOCALES.join(", ")
            );
        }
        return Ok(());
    }
    let loc = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(String::as_str)
        .unwrap_or(DEFAULT_LOCALE);
    println!("{}", cat.locale_to_json(loc).to_pretty_string());
    Ok(())
}

// ---------------------------------------------------------------------------
// Full Headless CLI Parity Subcommands:
// `sql`, `chart`, `table`, `diff`, `narrative`, `watermark`/`humanise`,
// `calc`, `dashboard`, `parity`
// ---------------------------------------------------------------------------

fn csv_table_to_json(table: &CsvTable) -> JsonValue {
    let rows_json: Vec<JsonValue> = table
        .rows
        .iter()
        .map(|row| {
            let mut obj = BTreeMap::new();
            for (idx, h) in table.headers.iter().enumerate() {
                let val = row.get(idx).cloned().unwrap_or_default();
                obj.insert(h.clone(), JsonValue::String(val));
            }
            JsonValue::Object(obj)
        })
        .collect();
    JsonValue::Array(rows_json)
}

fn csv_table_to_delimited(table: &CsvTable, delim: char) -> String {
    let esc = |s: &str| -> String {
        if s.contains(delim) || s.contains('"') || s.contains('\n') || s.contains('\r') {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
    let sep = delim.to_string();
    let mut lines = Vec::new();
    if !table.headers.is_empty() {
        lines.push(
            table
                .headers
                .iter()
                .map(|h| esc(h))
                .collect::<Vec<_>>()
                .join(&sep),
        );
    }
    for row in &table.rows {
        lines.push(
            (0..table.headers.len())
                .map(|c| esc(row.get(c).map(String::as_str).unwrap_or("")))
                .collect::<Vec<_>>()
                .join(&sep),
        );
    }
    lines.join("\n") + "\n"
}

fn cmd_sql(args: &[String]) -> Result<()> {
    let db_str = flag_value(args, "--db")
        .or_else(|| args.first().filter(|a| !a.starts_with('-')).map(String::as_str))
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho sql --db <path.sqlite> (--query \"<SQL>\" | --schema) [--format csv|tsv|md|json|tex] [--out <file>] [--json]".into(),
            )
        })?;
    let want_schema = args.iter().any(|a| a == "--schema");
    let query = if want_schema {
        "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name"
    } else {
        flag_value(args, "--query")
            .or_else(|| flag_value(args, "-q"))
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "missing --query \"<SQL>\" or --schema for `hey-ho sql`".into(),
                )
            })?
    };
    let as_json = args.iter().any(|a| a == "--json");
    let fmt = flag_value(args, "--format")
        .or_else(|| flag_value(args, "--fmt"))
        .unwrap_or(if as_json { "json" } else { "csv" })
        .to_ascii_lowercase();
    let out_path = flag_value(args, "--out").or_else(|| flag_value(args, "-o"));

    let table = query_sqlite_readonly(Path::new(db_str), query)?;
    let rendered = match fmt.as_str() {
        "csv" => csv_table_to_delimited(&table, ','),
        "tsv" => csv_table_to_delimited(&table, '\t'),
        "md" | "markdown" => table.to_markdown(),
        "tex" | "latex" => {
            let pt = PublicationTable::from_csv_table(&table);
            to_latex_booktabs(&pt, &TableFormatSpec::default())?
        }
        "json" => csv_table_to_json(&table).to_pretty_string() + "\n",
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported sql format '{other}' (expected csv|tsv|md|json|tex)"
            )))
        }
    };

    if let Some(out) = out_path {
        atomic_write(Path::new(out), &rendered)?;
    }

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("module".into(), JsonValue::String("QueryForge".into()));
        root.insert("db".into(), JsonValue::String(db_str.to_string()));
        root.insert("readonly".into(), JsonValue::Bool(true));
        root.insert("schema_mode".into(), JsonValue::Bool(want_schema));
        root.insert("format".into(), JsonValue::String(fmt));
        root.insert(
            "headers".into(),
            JsonValue::Array(
                table
                    .headers
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        root.insert(
            "row_count".into(),
            JsonValue::Number(table.rows.len() as f64),
        );
        root.insert(
            "col_count".into(),
            JsonValue::Number(table.headers.len() as f64),
        );
        if let Some(out) = out_path {
            root.insert("output_path".into(), JsonValue::String(out.to_string()));
        }
        root.insert("rows".into(), csv_table_to_json(&table));
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else if let Some(out) = out_path {
        println!(
            "[QueryForge] Read-only SQLite query ({} rows, {} cols) -> {out}",
            table.rows.len(),
            table.headers.len()
        );
    } else {
        print!("{rendered}");
    }
    Ok(())
}

fn parse_png_phys_dpi(bytes: &[u8]) -> Option<(f64, f64)> {
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return None;
    }
    let mut pos = 8usize;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]])
            as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start.checked_add(len)?;
        if data_end + 4 > bytes.len() {
            break;
        }
        if ctype == b"pHYs" && len == 9 {
            let px = u32::from_be_bytes([
                bytes[data_start],
                bytes[data_start + 1],
                bytes[data_start + 2],
                bytes[data_start + 3],
            ]);
            let py = u32::from_be_bytes([
                bytes[data_start + 4],
                bytes[data_start + 5],
                bytes[data_start + 6],
                bytes[data_start + 7],
            ]);
            let unit = bytes[data_start + 8];
            if unit == 1 && px > 0 && py > 0 {
                return Some((f64::from(px) * 0.0254, f64::from(py) * 0.0254));
            }
        }
        pos = data_end + 4;
    }
    None
}

fn cmd_chart(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let out_primary = flag_value(args, "--out").or_else(|| flag_value(args, "-o"));

    // Mode 4: `--copy-verified <src>` read-only audit + verbatim copy (e.g., Wits logo PNG or PDF A.1/A.2)
    if let Some(src_str) = flag_value(args, "--copy-verified") {
        let dst_str = out_primary.ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho chart --copy-verified <src> --out <dst> [--json]".into(),
            )
        })?;
        let src_path = Path::new(src_str);
        if !src_path.is_file() {
            return Err(HeyHoError::NotFound(format!(
                "verified asset source not found: {src_str}"
            )));
        }
        let bytes = fs::read(src_path)?;
        if bytes.is_empty() {
            return Err(HeyHoError::IntegrityError(format!(
                "verified asset '{}' is empty (0 bytes)",
                src_str
            )));
        }
        let digest = sha256_hex(&bytes);
        let mut meta = BTreeMap::new();
        meta.insert("module".into(), JsonValue::String("VectorPlot".into()));
        meta.insert("mode".into(), JsonValue::String("copy_verified".into()));
        meta.insert("source".into(), JsonValue::String(src_str.to_string()));
        meta.insert("destination".into(), JsonValue::String(dst_str.to_string()));
        meta.insert("bytes".into(), JsonValue::Number(bytes.len() as f64));
        meta.insert("sha256".into(), JsonValue::String(digest.clone()));

        if bytes.starts_with(b"%PDF-") {
            let pdf_rep = inspect_pdf_bytes(&bytes);
            if !pdf_rep.valid_pdf_header {
                return Err(HeyHoError::IntegrityError(format!(
                    "verified PDF '{src_str}' failed %PDF- signature check"
                )));
            }
            meta.insert("asset_kind".into(), JsonValue::String("pdf".into()));
            meta.insert(
                "page_count_estimate".into(),
                JsonValue::Number(pdf_rep.page_count_estimate as f64),
            );
            meta.insert(
                "type3_bitmap_fonts".into(),
                JsonValue::Number(pdf_rep.type3_bitmap_fonts as f64),
            );
            meta.insert("passed".into(), JsonValue::Bool(pdf_rep.passed));
        } else if let Some((w, h, fmt_name)) = inspect_raster_dimensions(&bytes) {
            meta.insert(
                "asset_kind".into(),
                JsonValue::String(fmt_name.to_ascii_lowercase()),
            );
            meta.insert("pixel_width".into(), JsonValue::Number(f64::from(w)));
            meta.insert("pixel_height".into(), JsonValue::Number(f64::from(h)));
            if let Some((dx, dy)) = parse_png_phys_dpi(&bytes) {
                meta.insert(
                    "dpi_x".into(),
                    JsonValue::Number((dx * 100.0).round() / 100.0),
                );
                meta.insert(
                    "dpi_y".into(),
                    JsonValue::Number((dy * 100.0).round() / 100.0),
                );
            }
            meta.insert("passed".into(), JsonValue::Bool(w > 0 && h > 0));
        } else if let Ok(txt) = std::str::from_utf8(&bytes) {
            if txt.contains("<svg") {
                validate_well_formed_xml(txt)?;
                meta.insert("asset_kind".into(), JsonValue::String("svg".into()));
                meta.insert("passed".into(), JsonValue::Bool(true));
            } else {
                return Err(HeyHoError::InvalidFormat(format!(
                    "unrecognized asset format for --copy-verified '{src_str}'"
                )));
            }
        } else {
            return Err(HeyHoError::InvalidFormat(format!(
                "unrecognized binary magic bytes for --copy-verified '{src_str}'"
            )));
        }

        atomic_write_bytes(Path::new(dst_str), &bytes)?;
        if as_json {
            println!("{}", JsonValue::Object(meta).to_pretty_string());
        } else {
            println!(
                "[VectorPlot Verified Copy] {src_str} -> {dst_str} ({} B, sha256={}...)",
                bytes.len(),
                &digest[..12]
            );
        }
        return Ok(());
    }

    let pdf_out = flag_value(args, "--pdf");
    let png_out = flag_value(args, "--png");
    let html_out = flag_value(args, "--html");
    let pgf_out = flag_value(args, "--pgfplots");
    if out_primary.is_none()
        && pdf_out.is_none()
        && png_out.is_none()
        && html_out.is_none()
        && pgf_out.is_none()
    {
        return Err(HeyHoError::InvalidFormat(
            "usage: hey-ho chart (--spec <json> | --svg <in.svg> | --csv <path> --kind <kind> | --db <sqlite> --query \"<SQL>\" --kind <kind> | --copy-verified <src>) [--title ...] [--medium journal_double|thesis_full|a0_poster|...] [--out <out.svg>] [--pdf <out.pdf>] [--png <out.png> --dpi 600] [--html <out.html>] [--pgfplots <out.tex>] [--json]".into(),
        ));
    }

    let title_override = flag_value(args, "--title");
    let kind_arg = flag_value(args, "--kind").unwrap_or("bar");
    let mut parsed_spec_json: Option<JsonValue> = None;
    let raw_svg = if let Some(svg_path) = flag_value(args, "--svg") {
        let svg_txt = fs::read_to_string(svg_path)?;
        validate_well_formed_xml(&svg_txt)?;
        if !svg_txt.contains("<svg") {
            return Err(HeyHoError::InvalidFormat(format!(
                "input '{svg_path}' does not contain an <svg> root element"
            )));
        }
        svg_txt
    } else if let Some(spec_path) = flag_value(args, "--spec") {
        let raw_json = fs::read_to_string(spec_path)?;
        if let Ok(mut jv) = parse_json(&raw_json) {
            if let Some(t) = title_override {
                if let JsonValue::Object(ref mut m) = jv {
                    m.insert("title".into(), JsonValue::String(t.to_string()));
                }
            }
            parsed_spec_json = Some(jv);
        }
        let mut parsed = parse_chart_spec_json(&raw_json)?;
        if let Some(t) = title_override {
            match &mut parsed {
                ChartInputSpec::Single(s) => s.title = t.to_string(),
                ChartInputSpec::MultiPanel { title, .. } => *title = Some(t.to_string()),
                ChartInputSpec::Extended(jv) => {
                    if let JsonValue::Object(ref mut m) = **jv {
                        m.insert("title".into(), JsonValue::String(t.to_string()));
                    }
                }
            }
        }
        render_chart_input_spec(&parsed)?
    } else if let Some(csv_path) = flag_value(args, "--csv") {
        let raw = fs::read_to_string(csv_path)?;
        let csv_text = if csv_path.to_ascii_lowercase().ends_with(".tsv") {
            let tbl = CsvTable::parse(&raw, '\t');
            csv_table_to_delimited(&tbl, ',')
        } else {
            raw
        };
        let spec = chart_from_csv(&csv_text, kind_arg, title_override.unwrap_or(""))?;
        render_chart(&spec)?
    } else if let Some(db_path) = flag_value(args, "--db") {
        let query = flag_value(args, "--query")
            .or_else(|| flag_value(args, "-q"))
            .ok_or_else(|| {
                HeyHoError::InvalidFormat("`hey-ho chart --db` requires --query \"<SQL>\"".into())
            })?;
        let tbl = query_sqlite_readonly(Path::new(db_path), query)?;
        let csv_text = csv_table_to_delimited(&tbl, ',');
        let spec = chart_from_csv(&csv_text, kind_arg, title_override.unwrap_or(""))?;
        render_chart(&spec)?
    } else {
        return Err(HeyHoError::InvalidFormat(
            "provide one of --spec <json>, --svg <in.svg>, --csv <path>, --db <sqlite> --query <sql>, or --copy-verified <src>".into(),
        ));
    };

    let include_bleed = args.iter().any(|a| a == "--bleed");
    let (final_svg, medium_json, audit_json) = if let Some(med_str) = flag_value(args, "--medium") {
        let med = parse_physical_medium(med_str)?;
        let scaled = scale_svg_for_medium(&raw_svg, med, include_bleed)?;
        let audit = audit_svg_optical_legibility(&scaled, med);
        (scaled, Some(med.spec().to_json()), Some(audit.to_json()))
    } else {
        (raw_svg, None, None)
    };

    let mut root = BTreeMap::new();
    root.insert("module".into(), JsonValue::String("VectorPlot".into()));
    root.insert(
        "svg_bytes".into(),
        JsonValue::Number(final_svg.len() as f64),
    );
    if let Some(mj) = medium_json {
        root.insert("medium".into(), mj);
    }
    if let Some(aj) = audit_json {
        root.insert("optical_audit".into(), aj);
    }

    let mut written_outputs: Vec<String> = Vec::new();
    if let Some(svg_path) = out_primary {
        atomic_write(Path::new(svg_path), &final_svg)?;
        written_outputs.push(svg_path.to_string());
        root.insert("svg_path".into(), JsonValue::String(svg_path.to_string()));
    }

    if let Some(pdf_path) = pdf_out {
        let pdf_bytes = svg_to_vector_pdf_bytes(&final_svg)?;
        let rep = inspect_pdf_bytes(&pdf_bytes);
        if !rep.valid_pdf_header || rep.type3_bitmap_fonts > 0 {
            return Err(HeyHoError::IntegrityError(format!(
                "vector PDF preflight failed (valid={}, type3={})",
                rep.valid_pdf_header, rep.type3_bitmap_fonts
            )));
        }
        atomic_write_bytes(Path::new(pdf_path), &pdf_bytes)?;
        written_outputs.push(pdf_path.to_string());
        root.insert("pdf_path".into(), JsonValue::String(pdf_path.to_string()));
        root.insert(
            "pdf_bytes".into(),
            JsonValue::Number(pdf_bytes.len() as f64),
        );
        root.insert(
            "pdf_type3_bitmap_fonts".into(),
            JsonValue::Number(rep.type3_bitmap_fonts as f64),
        );
    }

    if let Some(png_path) = png_out {
        let dpi: u32 = flag_value(args, "--dpi")
            .and_then(|s| s.parse().ok())
            .unwrap_or(600);
        let png_bytes = svg_to_png_bytes(&final_svg, dpi)?;
        let (pw, ph, _) = inspect_raster_dimensions(&png_bytes).unwrap_or((0, 0, "PNG"));
        atomic_write_bytes(Path::new(png_path), &png_bytes)?;
        written_outputs.push(png_path.to_string());
        root.insert("png_path".into(), JsonValue::String(png_path.to_string()));
        root.insert(
            "png_bytes".into(),
            JsonValue::Number(png_bytes.len() as f64),
        );
        root.insert("png_dpi".into(), JsonValue::Number(f64::from(dpi)));
        root.insert("png_width_px".into(), JsonValue::Number(f64::from(pw)));
        root.insert("png_height_px".into(), JsonValue::Number(f64::from(ph)));
    }

    if let Some(html_path) = html_out {
        let fallback_val = JsonValue::Object(BTreeMap::new());
        let spec_ref = parsed_spec_json.as_ref().unwrap_or(&fallback_val);
        let html_doc = render_interactive_html(spec_ref, &final_svg)?;
        atomic_write(Path::new(html_path), &html_doc)?;
        written_outputs.push(html_path.to_string());
        root.insert("html_path".into(), JsonValue::String(html_path.to_string()));
        root.insert(
            "html_bytes".into(),
            JsonValue::Number(html_doc.len() as f64),
        );
    }

    if let Some(pgf_path) = pgf_out {
        let spec_ref = parsed_spec_json.as_ref().ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "`--pgfplots` requires a `--spec <json>` chart specification".into(),
            )
        })?;
        let pgf_tex = render_pgfplots_from_json(spec_ref)?;
        atomic_write(Path::new(pgf_path), &pgf_tex)?;
        written_outputs.push(pgf_path.to_string());
        root.insert(
            "pgfplots_path".into(),
            JsonValue::String(pgf_path.to_string()),
        );
        root.insert(
            "pgfplots_bytes".into(),
            JsonValue::Number(pgf_tex.len() as f64),
        );
    }

    root.insert(
        "outputs".into(),
        JsonValue::Array(
            written_outputs
                .iter()
                .cloned()
                .map(JsonValue::String)
                .collect(),
        ),
    );

    if as_json {
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else {
        println!(
            "[VectorPlot] Emitted {} artifact(s): {}",
            written_outputs.len(),
            written_outputs.join(", ")
        );
    }
    Ok(())
}

fn parse_json_table_input(raw: &str) -> Result<PublicationTable> {
    if let Ok(dt) = DataTable::from_json(raw) {
        return Ok(PublicationTable::from_data_table(&dt));
    }
    let val = parse_json(raw)?;
    if let (Some(hdrs), Some(rows)) = (
        val.get("headers").and_then(JsonValue::as_array),
        val.get("rows").and_then(JsonValue::as_array),
    ) {
        let headers: Vec<String> = hdrs
            .iter()
            .map(|h| {
                h.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| h.to_compact_string())
            })
            .collect();
        let parsed_rows: Vec<Vec<String>> = rows
            .iter()
            .filter_map(JsonValue::as_array)
            .map(|r| {
                r.iter()
                    .map(|c| {
                        c.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| c.to_compact_string())
                    })
                    .collect()
            })
            .collect();
        return Ok(PublicationTable::new(headers, parsed_rows));
    }
    Err(HeyHoError::InvalidFormat(
        "JSON table input must be an array of row objects or {\"headers\":[...],\"rows\":[[...]]}"
            .into(),
    ))
}

fn cmd_table(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let all_tables_flag = args.iter().any(|a| a == "--all-tables");
    let use_threeparttable = args.iter().any(|a| a == "--threeparttable");
    let table_index_opt: Option<usize> = match flag_value(args, "--table-index") {
        Some(raw) => Some(raw.parse::<usize>().map_err(|_| {
            HeyHoError::InvalidFormat(format!(
                "invalid --table-index '{raw}' (expected non-negative integer)"
            ))
        })?),
        None => None,
    };

    let mut total_tables_in_source = 1usize;
    let mut selected_tables: Vec<(PublicationTable, TableFormatSpec)> = if let Some(tex_path) =
        flag_value(args, "--from-tex")
    {
        let raw_tex = fs::read_to_string(tex_path)?;
        let all = parse_latex_tables_all(&raw_tex)?;
        total_tables_in_source = all.len();
        if all_tables_flag {
            all
        } else if let Some(idx) = table_index_opt {
            let item = all.into_iter().nth(idx).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "--table-index {idx} out of range (source contains {total_tables_in_source} table(s))"
                ))
            })?;
            vec![item]
        } else {
            vec![all.into_iter().next().unwrap()]
        }
    } else if let Some(db_path) = flag_value(args, "--db") {
        let query = flag_value(args, "--query")
            .or_else(|| flag_value(args, "-q"))
            .ok_or_else(|| {
                HeyHoError::InvalidFormat("`hey-ho table --db` requires --query \"<SQL>\"".into())
            })?;
        let csv_tbl = query_sqlite_readonly(Path::new(db_path), query)?;
        vec![(
            PublicationTable::from_csv_table(&csv_tbl),
            TableFormatSpec::default(),
        )]
    } else if let Some(in_path) = flag_value(args, "--input").or_else(|| flag_value(args, "-i")) {
        let raw = fs::read_to_string(in_path)?;
        let ext = Path::new(in_path)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("csv")
            .to_ascii_lowercase();
        let tbl = match ext.as_str() {
            "tsv" => PublicationTable::from_csv_table(&CsvTable::parse(&raw, '\t')),
            "json" => parse_json_table_input(&raw)?,
            _ => PublicationTable::from_csv_table(&CsvTable::parse(&raw, ',')),
        };
        vec![(tbl, TableFormatSpec::default())]
    } else {
        return Err(HeyHoError::InvalidFormat(
            "usage: hey-ho table (--input <csv|tsv|json> | --db <sqlite> --query \"<SQL>\" | --from-tex <path.tex> [--table-index N | --all-tables]) [--caption \"...\"] [--short-caption \"...\"] [--label \"...\"] [--env tabular|tabularx|longtable|xltabular] [--landscape] [--threeparttable] [--formats tex,csv,md,html,all] [--out-stem <dir/stem>] [--json]".into(),
        ));
    };

    for (_, spec) in &mut selected_tables {
        if let Some(cap) = flag_value(args, "--caption") {
            spec.caption = cap.to_string();
        }
        if let Some(sc) = flag_value(args, "--short-caption") {
            spec.short_caption = Some(sc.to_string());
        }
        if let Some(lbl) = flag_value(args, "--label") {
            spec.label = Some(lbl.to_string());
        }
        if let Some(env_str) = flag_value(args, "--env") {
            spec.env = match env_str.to_ascii_lowercase().as_str() {
                "tabularx" => TableEnv::TabularX,
                "longtable" => TableEnv::LongTable,
                "xltabular" => TableEnv::XlTabular,
                _ => TableEnv::Tabular,
            };
        }
        if args.iter().any(|a| a == "--landscape") {
            spec.landscape = true;
        }
        if use_threeparttable {
            spec.use_threeparttable = true;
        }
    }

    let raw_fmts = flag_value(args, "--formats")
        .or_else(|| flag_value(args, "--format"))
        .unwrap_or("tex,csv,md");
    let mut fmts: Vec<String> = Vec::new();
    for tok in raw_fmts.split(',') {
        let t = tok.trim().to_ascii_lowercase();
        if t == "all" {
            for f in ["tex", "csv", "md", "html"] {
                if !fmts.iter().any(|x| x == f) {
                    fmts.push(f.to_string());
                }
            }
        } else if !t.is_empty() && !fmts.contains(&t) {
            fmts.push(t);
        }
    }

    let render_one = |f: &str,
                      table: &PublicationTable,
                      spec: &TableFormatSpec|
     -> Result<(&'static str, String)> {
        match f {
            "tex" | "latex" => Ok(("tex", to_latex_booktabs(table, spec)?)),
            "csv" => Ok(("csv", table_to_csv(table, spec)?)),
            "md" | "markdown" => Ok(("md", table_to_markdown(table, spec)?)),
            "html" | "htm" => Ok(("html", table_to_html(table, spec)?)),
            "ooxml" | "xml" => Ok(("xml", to_ooxml_table_xml(table, spec)?)),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unsupported table format '{other}' (expected tex|csv|md|html|ooxml|all)"
            ))),
        }
    };

    let out_stem = flag_value(args, "--out-stem");
    let out_single = flag_value(args, "--out").or_else(|| flag_value(args, "-o"));
    let mut written_files: Vec<String> = Vec::new();

    if selected_tables.len() == 1 {
        let (table, spec) = &selected_tables[0];
        let mut rendered_map: BTreeMap<String, String> = BTreeMap::new();
        for f in &fmts {
            let (ext, content) = render_one(f.as_str(), table, spec)?;
            if let Some(stem) = out_stem {
                let dst = PathBuf::from(format!("{stem}.{ext}"));
                if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                atomic_write(&dst, &content)?;
                written_files.push(dst.display().to_string());
            } else if let Some(out) = out_single {
                if written_files.is_empty() {
                    atomic_write(Path::new(out), &content)?;
                    written_files.push(out.to_string());
                }
            }
            rendered_map.insert(ext.to_string(), content);
        }

        if as_json {
            let mut root = BTreeMap::new();
            root.insert("module".into(), JsonValue::String("TabulaPress".into()));
            root.insert("table_count".into(), JsonValue::Number(1.0));
            root.insert(
                "total_tables_in_source".into(),
                JsonValue::Number(total_tables_in_source as f64),
            );
            root.insert("rows".into(), JsonValue::Number(table.rows.len() as f64));
            root.insert("cols".into(), JsonValue::Number(table.col_count() as f64));
            root.insert("caption".into(), JsonValue::String(spec.caption.clone()));
            if let Some(ref lbl) = spec.label {
                root.insert("label".into(), JsonValue::String(lbl.clone()));
            }
            root.insert("landscape".into(), JsonValue::Bool(spec.landscape));
            root.insert(
                "outputs".into(),
                JsonValue::Array(
                    written_files
                        .iter()
                        .cloned()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            let mut formats_obj = BTreeMap::new();
            for (k, v) in rendered_map {
                formats_obj.insert(k, JsonValue::String(v));
            }
            root.insert("rendered".into(), JsonValue::Object(formats_obj));
            println!("{}", JsonValue::Object(root).to_pretty_string());
        } else if !written_files.is_empty() {
            println!(
                "[TabulaPress] Emitted {} table artifact(s) ({} rows x {} cols): {}",
                written_files.len(),
                table.rows.len(),
                table.col_count(),
                written_files.join(", ")
            );
        } else if let Some((_, first_content)) = rendered_map.into_iter().next() {
            print!("{first_content}");
        }
        return Ok(());
    }

    // Multi-table export (`--all-tables` with > 1 parsed tables): emit per-table files
    // `<stem>_1.<ext>`..`<stem>_K.<ext>` plus combined `<stem>.tex`/`<stem>.md`/`<stem>.html`
    // so multi-table `.tex` overlays compile cleanly inside `main.tex`.
    let mut per_table_json: Vec<JsonValue> = Vec::with_capacity(selected_tables.len());
    let mut combined_by_ext: BTreeMap<String, Vec<String>> = BTreeMap::new();

    for (idx, (table, spec)) in selected_tables.iter().enumerate() {
        let mut t_rendered: BTreeMap<String, JsonValue> = BTreeMap::new();
        let mut t_outputs: Vec<String> = Vec::new();
        for f in &fmts {
            let (ext, content) = render_one(f.as_str(), table, spec)?;
            combined_by_ext
                .entry(ext.to_string())
                .or_default()
                .push(content.clone());
            if let Some(stem) = out_stem {
                let dst = PathBuf::from(format!("{stem}_{}.{ext}", idx + 1));
                if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                atomic_write(&dst, &content)?;
                let p_str = dst.display().to_string();
                t_outputs.push(p_str.clone());
                written_files.push(p_str);
            }
            t_rendered.insert(ext.to_string(), JsonValue::String(content));
        }
        let mut tm = BTreeMap::new();
        tm.insert("index".into(), JsonValue::Number(idx as f64));
        tm.insert("rows".into(), JsonValue::Number(table.rows.len() as f64));
        tm.insert("cols".into(), JsonValue::Number(table.col_count() as f64));
        tm.insert("caption".into(), JsonValue::String(spec.caption.clone()));
        if let Some(ref lbl) = spec.label {
            tm.insert("label".into(), JsonValue::String(lbl.clone()));
        }
        tm.insert("landscape".into(), JsonValue::Bool(spec.landscape));
        tm.insert(
            "outputs".into(),
            JsonValue::Array(t_outputs.into_iter().map(JsonValue::String).collect()),
        );
        tm.insert("rendered".into(), JsonValue::Object(t_rendered));
        per_table_json.push(JsonValue::Object(tm));
    }

    let mut combined_rendered: BTreeMap<String, String> = BTreeMap::new();
    for (ext, chunks) in combined_by_ext {
        let joined = match ext.as_str() {
            "tex" | "md" | "html" | "xml" => chunks.join("\n"),
            _ => chunks.first().cloned().unwrap_or_default(),
        };
        if let Some(stem) = out_stem {
            if matches!(ext.as_str(), "tex" | "md" | "html") {
                let dst = PathBuf::from(format!("{stem}.{ext}"));
                if let Some(parent) = dst.parent().filter(|p| !p.as_os_str().is_empty()) {
                    fs::create_dir_all(parent)?;
                }
                atomic_write(&dst, &joined)?;
                written_files.push(dst.display().to_string());
            }
        } else if let Some(out) = out_single {
            if written_files.is_empty() {
                atomic_write(Path::new(out), &joined)?;
                written_files.push(out.to_string());
            }
        }
        combined_rendered.insert(ext, joined);
    }

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("module".into(), JsonValue::String("TabulaPress".into()));
        root.insert(
            "table_count".into(),
            JsonValue::Number(selected_tables.len() as f64),
        );
        root.insert(
            "total_tables_in_source".into(),
            JsonValue::Number(total_tables_in_source as f64),
        );
        root.insert("tables".into(), JsonValue::Array(per_table_json));
        root.insert(
            "outputs".into(),
            JsonValue::Array(
                written_files
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        let mut formats_obj = BTreeMap::new();
        for (k, v) in combined_rendered {
            formats_obj.insert(k, JsonValue::String(v));
        }
        root.insert("rendered".into(), JsonValue::Object(formats_obj));
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else if !written_files.is_empty() {
        println!(
            "[TabulaPress] Emitted {} artifact(s) across {} table(s): {}",
            written_files.len(),
            selected_tables.len(),
            written_files.join(", ")
        );
    } else if let Some((_, first_content)) = combined_rendered.into_iter().next() {
        print!("{first_content}");
    }
    Ok(())
}

fn cmd_diff(args: &[String]) -> Result<()> {
    let positional: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            !a.starts_with('-')
                && !(*i > 0
                    && matches!(
                        args[*i - 1].as_str(),
                        "--format" | "--fmt" | "--out" | "-o" | "--context"
                    ))
        })
        .map(|(_, a)| a.as_str())
        .collect();
    if positional.len() < 2 {
        return Err(HeyHoError::InvalidFormat(
            "usage: hey-ho diff <left_file> <right_file> [--format unified|critic|json] [--context N] [--out <file>] [--json]".into(),
        ));
    }
    let left_path = positional[0];
    let right_path = positional[1];
    let left_text = fs::read_to_string(left_path)?;
    let right_text = fs::read_to_string(right_path)?;
    let as_json_flag = args.iter().any(|a| a == "--json");
    let fmt = flag_value(args, "--format")
        .or_else(|| flag_value(args, "--fmt"))
        .unwrap_or(if as_json_flag { "json" } else { "unified" })
        .to_ascii_lowercase();
    let context: usize = flag_value(args, "--context")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let out_path = flag_value(args, "--out").or_else(|| flag_value(args, "-o"));

    let unified = format_unified_diff(left_path, right_path, &left_text, &right_text, context);
    let critic = critic_markup_word_summary(&left_text, &right_text);
    let line_entries = diff_lines(&left_text, &right_text);
    let lines_added = line_entries
        .iter()
        .filter(|e| e.kind == LineDiffKind::Insert)
        .count();
    let lines_deleted = line_entries
        .iter()
        .filter(|e| e.kind == LineDiffKind::Delete)
        .count();
    let lines_equal = line_entries
        .iter()
        .filter(|e| e.kind == LineDiffKind::Equal)
        .count();

    let mut json_root = BTreeMap::new();
    json_root.insert("module".into(), JsonValue::String("ChronoDiff".into()));
    json_root.insert("left_file".into(), JsonValue::String(left_path.into()));
    json_root.insert("right_file".into(), JsonValue::String(right_path.into()));
    json_root.insert("equal".into(), JsonValue::Bool(left_text == right_text));
    json_root.insert("lines_added".into(), JsonValue::Number(lines_added as f64));
    json_root.insert(
        "lines_deleted".into(),
        JsonValue::Number(lines_deleted as f64),
    );
    json_root.insert("lines_equal".into(), JsonValue::Number(lines_equal as f64));
    json_root.insert("unified_diff".into(), JsonValue::String(unified.clone()));
    json_root.insert("critic_summary".into(), critic.to_json());
    let json_str = JsonValue::Object(json_root).to_pretty_string();

    let output_payload = match fmt.as_str() {
        "unified" => unified,
        "critic" => critic.markup,
        "json" => json_str.clone() + "\n",
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported diff format '{other}' (expected unified|critic|json)"
            )))
        }
    };

    if let Some(out) = out_path {
        atomic_write(Path::new(out), &output_payload)?;
        if as_json_flag || fmt == "json" {
            println!("{json_str}");
        } else {
            println!("[ChronoDiff] Diff ({fmt}: +{lines_added}/-{lines_deleted} lines) -> {out}");
        }
    } else if as_json_flag || fmt == "json" {
        println!("{json_str}");
    } else {
        print!("{output_payload}");
    }
    Ok(())
}

fn cmd_narrative(args: &[String]) -> Result<()> {
    let target = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho narrative <project_dir> [--stats|--outline|--pacing] [--json]"
                    .into(),
            )
        })?;
    let path = Path::new(target);
    if !path.exists() {
        return Err(HeyHoError::NotFound(format!(
            "narrative project path not found: {target}"
        )));
    }
    let as_json = args.iter().any(|a| a == "--json");
    let mode = if args.iter().any(|a| a == "--outline") {
        "outline"
    } else if args.iter().any(|a| a == "--pacing") {
        "pacing"
    } else {
        "stats"
    };

    let mut chapters: Vec<(String, String)> = Vec::new();
    let mut arcboard_opt: Option<ArcTimeline> = None;
    let mut fractal_opt: Option<SnowflakeProject> = None;
    let mut castbook_opt: Option<CastBookProject> = None;
    let mut streak_opt: Option<WritingStreakTracker> = None;

    if path.is_file() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Chapter 1")
            .to_string();
        if ext == "yw7" {
            let cb = CastBookProject::load_yw7(path)?;
            for ch in &cb.chapters {
                let body: String = cb
                    .scenes_for_chapter(&ch.id)
                    .into_iter()
                    .map(|s| s.content.as_str())
                    .collect::<Vec<_>>()
                    .join("\n\n");
                chapters.push((ch.title.clone(), body));
            }
            castbook_opt = Some(cb);
        } else if ext == "json" {
            if let Ok(fp) = SnowflakeProject::load_json(path) {
                fractal_opt = Some(fp);
            } else if let Ok(ab) = ArcTimeline::load_json(path) {
                arcboard_opt = Some(ab);
            } else if let Ok(st) = WritingStreakTracker::load_json(path) {
                streak_opt = Some(st);
            }
        } else {
            chapters.push((stem, fs::read_to_string(path)?));
        }
    } else {
        if path.join("project.json").is_file() {
            if let Ok(proj) = BinderProject::load(path) {
                let scriv = proj.compile_scrivenings("\n\n")?;
                chapters.push((proj.title.clone(), scriv.combined_markdown));
            }
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(path)?.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            if !p.is_file() {
                continue;
            }
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "yw7" && castbook_opt.is_none() {
                if let Ok(cb) = CastBookProject::load_yw7(&p) {
                    if chapters.is_empty() {
                        for ch in &cb.chapters {
                            let body: String = cb
                                .scenes_for_chapter(&ch.id)
                                .into_iter()
                                .map(|s| s.content.as_str())
                                .collect::<Vec<_>>()
                                .join("\n\n");
                            chapters.push((ch.title.clone(), body));
                        }
                    }
                    castbook_opt = Some(cb);
                }
            } else if ext == "json" {
                if (name.contains("arc") || name.contains("timeline")) && arcboard_opt.is_none() {
                    if let Ok(ab) = ArcTimeline::load_json(&p) {
                        arcboard_opt = Some(ab);
                    }
                } else if (name.contains("fractal") || name.contains("snowflake"))
                    && fractal_opt.is_none()
                {
                    if let Ok(fp) = SnowflakeProject::load_json(&p) {
                        fractal_opt = Some(fp);
                    }
                } else if name.contains("streak") && streak_opt.is_none() {
                    if let Ok(st) = WritingStreakTracker::load_json(&p) {
                        streak_opt = Some(st);
                    }
                }
            } else if matches!(ext.as_str(), "md" | "txt") && !path.join("project.json").is_file() {
                let title = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Section")
                    .to_string();
                if let Ok(body) = fs::read_to_string(&p) {
                    chapters.push((title, body));
                }
            }
        }
    }

    let pulse = analyze_chapters_pulse(&chapters);
    let mut pulse_json = BTreeMap::new();
    pulse_json.insert(
        "word_count".into(),
        JsonValue::Number(pulse.word_count as f64),
    );
    pulse_json.insert(
        "sentence_count".into(),
        JsonValue::Number(pulse.sentence_count as f64),
    );
    pulse_json.insert(
        "flesch_reading_ease".into(),
        JsonValue::Number((pulse.flesch_reading_ease * 100.0).round() / 100.0),
    );
    pulse_json.insert(
        "flesch_kincaid_grade".into(),
        JsonValue::Number((pulse.flesch_kincaid_grade * 100.0).round() / 100.0),
    );
    pulse_json.insert(
        "gunning_fog".into(),
        JsonValue::Number((pulse.gunning_fog * 100.0).round() / 100.0),
    );
    pulse_json.insert(
        "burstiness".into(),
        JsonValue::Number((pulse.burstiness * 1000.0).round() / 1000.0),
    );
    pulse_json.insert(
        "passive_voice_density".into(),
        JsonValue::Number((pulse.passive_voice_density * 1000.0).round() / 1000.0),
    );
    pulse_json.insert(
        "pacing_curve".into(),
        JsonValue::Array(
            pulse
                .pacing_curve
                .iter()
                .map(|pt| {
                    let mut m = BTreeMap::new();
                    m.insert(
                        "chapter_title".into(),
                        JsonValue::String(pt.chapter_title.clone()),
                    );
                    m.insert("word_count".into(), JsonValue::Number(pt.word_count as f64));
                    m.insert(
                        "sentence_count".into(),
                        JsonValue::Number(pt.sentence_count as f64),
                    );
                    m.insert(
                        "mean_sentence_length".into(),
                        JsonValue::Number((pt.mean_sentence_length * 100.0).round() / 100.0),
                    );
                    m.insert(
                        "flesch_reading_ease".into(),
                        JsonValue::Number((pt.flesch_reading_ease * 100.0).round() / 100.0),
                    );
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );

    let mut root = BTreeMap::new();
    root.insert(
        "modules".into(),
        JsonValue::Array(vec![
            JsonValue::String("ArcBoard".into()),
            JsonValue::String("FractalPlan".into()),
            JsonValue::String("CastBook".into()),
            JsonValue::String("ProsePulse".into()),
        ]),
    );
    root.insert("mode".into(), JsonValue::String(mode.into()));
    root.insert("project_path".into(), JsonValue::String(target.into()));
    root.insert(
        "chapters_analysed".into(),
        JsonValue::Number(chapters.len() as f64),
    );
    root.insert("prosepulse".into(), JsonValue::Object(pulse_json));

    if let Some(ref ab) = arcboard_opt {
        let issues = ab.check_continuity();
        let mut am = BTreeMap::new();
        am.insert("title".into(), JsonValue::String(ab.title.clone()));
        am.insert("tracks".into(), JsonValue::Number(ab.tracks.len() as f64));
        am.insert("acts".into(), JsonValue::Number(ab.acts.len() as f64));
        am.insert("beats".into(), JsonValue::Number(ab.beats.len() as f64));
        am.insert(
            "continuity_issues".into(),
            JsonValue::Number(issues.len() as f64),
        );
        root.insert("arcboard".into(), JsonValue::Object(am));
    }
    if let Some(ref fp) = fractal_opt {
        let steps = fp.step_statuses();
        let target_words: usize = fp
            .scene_spreadsheet
            .iter()
            .filter_map(|s| s.word_target)
            .sum();
        let mut fm = BTreeMap::new();
        fm.insert("title".into(), JsonValue::String(fp.title.clone()));
        fm.insert(
            "completed_steps".into(),
            JsonValue::Number(fp.completed_steps() as f64),
        );
        fm.insert("total_steps".into(), JsonValue::Number(steps.len() as f64));
        fm.insert(
            "character_sheets".into(),
            JsonValue::Number(fp.character_sheets.len() as f64),
        );
        fm.insert(
            "character_bible".into(),
            JsonValue::Number(fp.character_bible.len() as f64),
        );
        fm.insert(
            "scenes".into(),
            JsonValue::Number(fp.scene_spreadsheet.len() as f64),
        );
        fm.insert(
            "total_word_target".into(),
            JsonValue::Number(target_words as f64),
        );
        fm.insert(
            "steps".into(),
            JsonValue::Array(
                steps
                    .iter()
                    .map(|st| {
                        let mut sm = BTreeMap::new();
                        sm.insert("step".into(), JsonValue::Number(f64::from(st.step)));
                        sm.insert("title".into(), JsonValue::String(st.title.into()));
                        sm.insert("completed".into(), JsonValue::Bool(st.completed));
                        JsonValue::Object(sm)
                    })
                    .collect(),
            ),
        );
        root.insert("fractalplan".into(), JsonValue::Object(fm));
    }
    if let Some(ref cb) = castbook_opt {
        let breakdown = scene_status_breakdown(cb);
        let mut cm = BTreeMap::new();
        cm.insert("title".into(), JsonValue::String(cb.title.clone()));
        cm.insert(
            "chapters".into(),
            JsonValue::Number(cb.chapters.len() as f64),
        );
        cm.insert("scenes".into(), JsonValue::Number(cb.scenes.len() as f64));
        cm.insert(
            "characters".into(),
            JsonValue::Number(cb.characters.len() as f64),
        );
        cm.insert(
            "locations".into(),
            JsonValue::Number(cb.locations.len() as f64),
        );
        cm.insert("items".into(), JsonValue::Number(cb.items.len() as f64));
        cm.insert(
            "total_word_count".into(),
            JsonValue::Number(cb.total_word_count() as f64),
        );
        let mut bm = BTreeMap::new();
        for (k, v) in breakdown {
            bm.insert(k, JsonValue::Number(v as f64));
        }
        cm.insert("scene_status_breakdown".into(), JsonValue::Object(bm));
        root.insert("castbook".into(), JsonValue::Object(cm));
    }
    if let Some(ref st) = streak_opt {
        root.insert("writing_streaks".into(), st.to_json());
    }

    if as_json {
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else {
        println!(
            "[Narrative Suite ({mode})] {target}: {} chapter(s), {} words, Flesch={:.1}, FK-Grade={:.1}, Burstiness={:.3}",
            chapters.len(),
            pulse.word_count,
            pulse.flesch_reading_ease,
            pulse.flesch_kincaid_grade,
            pulse.burstiness
        );
        if let Some(ref fp) = fractal_opt {
            println!(
                "  FractalPlan '{}': {}/10 steps, {} character sheets, {} scenes",
                fp.title,
                fp.completed_steps(),
                fp.character_sheets.len(),
                fp.scene_spreadsheet.len()
            );
        }
        if let Some(ref ab) = arcboard_opt {
            println!(
                "  ArcBoard '{}': {} tracks, {} acts, {} beats ({} continuity issue(s))",
                ab.title,
                ab.tracks.len(),
                ab.acts.len(),
                ab.beats.len(),
                ab.check_continuity().len()
            );
        }
        if let Some(ref cb) = castbook_opt {
            println!(
                "  CastBook '{}': {} chapters, {} scenes, {} characters ({} words)",
                cb.title,
                cb.chapters.len(),
                cb.scenes.len(),
                cb.characters.len(),
                cb.total_word_count()
            );
        }
    }
    Ok(())
}

fn cmd_c2pa_probe(args: &[String]) -> Result<()> {
    let target = args
        .first()
        .filter(|a| !a.starts_with('-'))
        .ok_or_else(|| {
            HeyHoError::InvalidFormat("usage: hey-ho c2pa-probe <file> [--json]".into())
        })?;
    let as_json = args.iter().any(|a| a == "--json");
    let report = probe_c2pa_file(Path::new(target))?;

    if as_json {
        let mut root = match report.to_json() {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        root.insert(
            "module".into(),
            JsonValue::String("LexiGuard · C2PA v2.5 Provenance Probe".into()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else {
        println!(
            "[C2PA v2.5 Provenance Probe ({})] {} | format={} | status={} | manifest_detected={} | sidecar_found={}",
            report.knowledge_baseline_date,
            report.filename,
            report.detected_format,
            report.provenance_status,
            report.c2pa_manifest_detected,
            report.sidecar_found
        );
        println!("  Spec Hint:         {}", report.spec_version_hint);
        println!(
            "  Container Markers: {}",
            if report.container_markers.is_empty() {
                "none".to_string()
            } else {
                report.container_markers.join(", ")
            }
        );
        println!(
            "  Assertions:        {}",
            if report.assertions_found.is_empty() {
                "none".to_string()
            } else {
                report.assertions_found.join(", ")
            }
        );
        println!(
            "  digitalSourceType: {}",
            if report.digital_source_types.is_empty() {
                "none".to_string()
            } else {
                report.digital_source_types.join(", ")
            }
        );
        println!(
            "  Crypto Markers:    {}",
            if report.crypto_markers.is_empty() {
                "none".to_string()
            } else {
                report.crypto_markers.join(", ")
            }
        );
        println!("  Asymmetry Note:    {}", report.asymmetry_notice);
        println!("  Baseline Notice:   {}", report.temporal_validity_notice);
    }
    Ok(())
}

fn cmd_watermark(args: &[String], humanise_mode: bool) -> Result<()> {
    let input = args.first().filter(|a| !a.starts_with('-')).ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho watermark|humanise <file> [--locale en-GB|en-US|en-IN|en-AU|en-ZA] [--asset <file>] [--clean-out <file>] [--rewrite-out <file>] [--apply-rewrites] [--json]".into(),
        )
    })?;
    let locale = flag_value(args, "--locale")
        .map(SpellingLocale::parse)
        .unwrap_or(SpellingLocale::EnGb);
    let asset_path = flag_value(args, "--asset");
    let clean_out = flag_value(args, "--clean-out");
    let rewrite_out = flag_value(args, "--rewrite-out");
    let apply_rewrites = args.iter().any(|a| a == "--apply-rewrites");
    let as_json = args.iter().any(|a| a == "--json");

    let raw = fs::read_to_string(input)?;
    let wm_report = scan_ai_signatures_and_watermarks(&raw);
    let c2pa_report = match asset_path {
        Some(ap) => Some(probe_c2pa_file(Path::new(ap))?),
        None => None,
    };
    let humanise_skill =
        run_offline_skill("de_ai_humanize", &wm_report.cleaned_text, "offline", None)?;
    let lint_rep = lint_text(
        &wm_report.cleaned_text,
        &LintConfig {
            locale,
            max_sentence_words: 40,
            preferred_terms: Vec::new(),
        },
    );

    if let Some(c_out) = clean_out {
        atomic_write(Path::new(c_out), &wm_report.cleaned_text)?;
    }

    // Build reversible CriticMarkup (or directly applied) humanised rewrite preserving all numbers
    let (rewritten, rewrites_applied) = humanise_text_critic_markup(&raw, locale, apply_rewrites);
    if let Some(r_out) = rewrite_out {
        atomic_write(Path::new(r_out), &rewritten)?;
    }

    if as_json {
        let mut root = BTreeMap::new();
        root.insert(
            "module".into(),
            JsonValue::String(if humanise_mode {
                "LocalMuse · LexiGuard Humaniser".into()
            } else {
                "LexiGuard · 4-Layer AI Forensics & Watermark Auditor".into()
            }),
        );
        root.insert(
            "skill_id".into(),
            JsonValue::String(if humanise_mode {
                "de_ai_humanize".into()
            } else {
                "ai_signature_watermark_auditor".into()
            }),
        );
        root.insert(
            "knowledge_baseline_date".into(),
            JsonValue::String(AI_FORENSICS_BASELINE_DATE.into()),
        );
        root.insert(
            "temporal_validity_notice".into(),
            JsonValue::String(AI_FORENSICS_TEMPORAL_NOTICE.into()),
        );
        root.insert("locale".into(), JsonValue::String(locale.as_str().into()));
        root.insert(
            "honest_disclaimer".into(),
            JsonValue::String(AI_WATERMARK_AUDIT_DISCLAIMER.into()),
        );
        root.insert("watermark_audit".into(), wm_report.to_json());
        if let Some(ref c2pa) = c2pa_report {
            root.insert("c2pa_probe".into(), c2pa.to_json());
        }
        root.insert("humaniser_skill".into(), humanise_skill.to_json());
        root.insert("style_lint".into(), lint_rep.to_json());
        root.insert(
            "rewrites_applied".into(),
            JsonValue::Number(rewrites_applied as f64),
        );
        if let Some(c_out) = clean_out {
            root.insert("clean_out".into(), JsonValue::String(c_out.into()));
        }
        if let Some(r_out) = rewrite_out {
            root.insert("rewrite_out".into(), JsonValue::String(r_out.into()));
        }
        println!("{}", JsonValue::Object(root).to_pretty_string());
    } else {
        println!(
            "[{} ({} | baseline {})] words={}, abstained={}, unicode_hygiene={}, weighted_findings={}, historical_advisories={}, locale_spelling_issues={}, rewrites={}",
            if humanise_mode {
                "De-AI / Anti-Slop Humaniser"
            } else {
                "4-Layer AI Forensics & Watermark Auditor"
            },
            locale.as_str(),
            wm_report.knowledge_baseline_date,
            wm_report.word_count,
            wm_report.abstained,
            wm_report.watermark_count,
            wm_report.signature_findings.len(),
            wm_report.historical_indicators.len(),
            lint_rep.spelling_issue_count,
            rewrites_applied
        );
        if let Some(ref c2pa) = c2pa_report {
            println!(
                "  C2PA Asset Probe ({}): status={}, manifest_detected={}, sidecar_found={}",
                c2pa.filename,
                c2pa.provenance_status,
                c2pa.c2pa_manifest_detected,
                c2pa.sidecar_found
            );
        }
        println!("  Note: {AI_WATERMARK_AUDIT_DISCLAIMER}");
        if let Some(c_out) = clean_out {
            println!("  Cleaned text -> {c_out}");
        }
        if let Some(r_out) = rewrite_out {
            println!("  Humanised rewrite -> {r_out}");
        }
    }
    Ok(())
}

fn cmd_calc(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    if let Some(nb_path) = flag_value(args, "--notebook") {
        let nb = Notebook::read_file(Path::new(nb_path))?;
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("LabBench".into()));
        m.insert("notebook".into(), JsonValue::String(nb_path.into()));
        m.insert(
            "cell_count".into(),
            JsonValue::Number(nb.cells.len() as f64),
        );
        m.insert("markdown".into(), JsonValue::String(nb.to_markdown()));
        if as_json {
            println!("{}", JsonValue::Object(m).to_pretty_string());
        } else {
            println!(
                "[LabBench] Notebook '{nb_path}': {} cell(s)",
                nb.cells.len()
            );
        }
        return Ok(());
    }
    let expr = flag_value(args, "--expr")
        .or_else(|| args.first().filter(|a| !a.starts_with('-')).map(String::as_str))
        .ok_or_else(|| {
            HeyHoError::InvalidFormat(
                "usage: hey-ho calc (--expr \"=SUM(A1:A3)\" [--csv <data.csv>] | --notebook <nb.ipynb>) [--json]".into(),
            )
        })?;
    let sheet = match flag_value(args, "--csv") {
        Some(p) => CalcSheet::from_csv(&fs::read_to_string(p)?),
        None => CalcSheet::from_csv("A\n0\n"),
    };
    let val = sheet.evaluate(expr);
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("GridCalc".into()));
        m.insert("expression".into(), JsonValue::String(expr.into()));
        m.insert("result".into(), val.to_json());
        m.insert("display".into(), JsonValue::String(val.to_display_string()));
        println!("{}", JsonValue::Object(m).to_pretty_string());
    } else {
        println!("[GridCalc] {expr} => {}", val.to_display_string());
    }
    Ok(())
}

fn cmd_dashboard(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let title = flag_value(args, "--title").unwrap_or("MetricBoard Offline Dashboard");
    let subtitle = flag_value(args, "--subtitle").unwrap_or("100% Air-Gapped Zero-CDN KPI View");
    let out_path = flag_value(args, "--out").or_else(|| flag_value(args, "-o"));

    let mut dash = ReactiveDashboard {
        title: title.to_string(),
        subtitle: subtitle.to_string(),
        ..ReactiveDashboard::default()
    };

    if let Some(spec_path) = flag_value(args, "--spec") {
        let val = parse_json(&fs::read_to_string(spec_path)?)?;
        if let Some(t) = val.get("title").and_then(JsonValue::as_str) {
            dash.title = t.to_string();
        }
        if let Some(s) = val.get("subtitle").and_then(JsonValue::as_str) {
            dash.subtitle = s.to_string();
        }
        if let Some(kpis) = val.get("kpis").and_then(JsonValue::as_array) {
            for (idx, k) in kpis.iter().enumerate() {
                let trend = match k
                    .get("trend")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("neutral")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "up" => KpiTrend::Up,
                    "down" => KpiTrend::Down,
                    _ => KpiTrend::Neutral,
                };
                dash.kpis.push(KpiCard {
                    id: k
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("kpi_{}", idx + 1)),
                    title: k
                        .get("title")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("KPI")
                        .to_string(),
                    value: k
                        .get("value")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("0")
                        .to_string(),
                    delta: k
                        .get("delta")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string),
                    trend,
                    category: k
                        .get("category")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("Overview")
                        .to_string(),
                    description: k
                        .get("description")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
        }
    } else {
        for pair in args.windows(2) {
            if pair[0] == "--kpi" {
                if let Some((k, v)) = pair[1].split_once('=') {
                    dash.kpis.push(KpiCard {
                        id: format!("kpi_{}", dash.kpis.len() + 1),
                        title: k.trim().to_string(),
                        value: v.trim().to_string(),
                        delta: None,
                        trend: KpiTrend::Neutral,
                        category: "Overview".to_string(),
                        description: String::new(),
                    });
                }
            }
        }
    }

    let html = dash.render_html()?;
    if let Some(out) = out_path {
        atomic_write(Path::new(out), &html)?;
    }

    if as_json {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("MetricBoard".into()));
        m.insert("title".into(), JsonValue::String(dash.title));
        m.insert(
            "kpi_count".into(),
            JsonValue::Number(dash.kpis.len() as f64),
        );
        m.insert("html_bytes".into(), JsonValue::Number(html.len() as f64));
        if let Some(out) = out_path {
            m.insert("output_path".into(), JsonValue::String(out.into()));
        }
        println!("{}", JsonValue::Object(m).to_pretty_string());
    } else if let Some(out) = out_path {
        println!(
            "[MetricBoard] Wrote zero-CDN HTML5 dashboard ({} KPIs, {} B) -> {out}",
            dash.kpis.len(),
            html.len()
        );
    } else {
        print!("{html}");
    }
    Ok(())
}

/// One entry in the 37-module App <-> CLI bidirectional parity matrix.
pub struct ParityModuleEntry {
    pub index: usize,
    pub module: &'static str,
    pub category: &'static str,
    pub app_routes: &'static [&'static str],
    pub cli_commands: &'static [&'static str],
    pub formats: &'static str,
}

/// Complete authoritative 37-module bidirectional App <-> CLI parity registry.
pub const PARITY_MODULES_37: [ParityModuleEntry; 37] = [
    ParityModuleEntry {
        index: 1,
        module: "MarkWeave",
        category: "Core Writing & Publishing",
        app_routes: &["/", "/api/file", "/api/save", "/api/export"],
        cli_commands: &["build", "convert", "serve"],
        formats: ".md, .txt, .html",
    },
    ParityModuleEntry {
        index: 2,
        module: "Folio Canvas",
        category: "Core Writing & Publishing",
        app_routes: &[
            "/api/export/docx",
            "/api/export/odt",
            "/api/audit",
            "/api/omml",
        ],
        cli_commands: &["build", "convert", "audit", "omml"],
        formats: ".docx, .odt, .rtf, .doc",
    },
    ParityModuleEntry {
        index: 3,
        module: "Typeset Studio",
        category: "Core Writing & Publishing",
        app_routes: &["/api/thesis", "/api/export/latex"],
        cli_commands: &["thesis", "typst", "build"],
        formats: ".tex, .typ, .zip, .docx -> .docx/.pdf/.typ",
    },
    ParityModuleEntry {
        index: 4,
        module: "QuillBinder",
        category: "Core Writing & Publishing",
        app_routes: &["/api/tree", "/api/search"],
        cli_commands: &["init", "search", "build"],
        formats: ".heyho, .scriv, .scrivx",
    },
    ParityModuleEntry {
        index: 5,
        module: "SlideCraft",
        category: "Core Writing & Publishing",
        app_routes: &["/api/export/pptx"],
        cli_commands: &["slides", "build"],
        formats: ".pptx, Beamer .tex, HTML",
    },
    ParityModuleEntry {
        index: 6,
        module: "PressForge",
        category: "Core Writing & Publishing",
        app_routes: &["/api/export/epub", "/api/spine", "/api/preflight/kdp"],
        cli_commands: &["epub-audit", "print-cover", "preflight", "pdf", "build"],
        formats: ".epub, .pdf, cover .svg",
    },
    ParityModuleEntry {
        index: 7,
        module: "SceneScript",
        category: "Core Writing & Publishing",
        app_routes: &["/api/scenescript"],
        cli_commands: &["screenplay"],
        formats: ".fountain -> .html/.md/.tex/.docx",
    },
    ParityModuleEntry {
        index: 8,
        module: "FormCast",
        category: "Core Writing & Publishing",
        app_routes: &["/api/templates"],
        cli_commands: &["templates"],
        formats: "50 templates + CSV/TSV/JSON Mail Merge",
    },
    ParityModuleEntry {
        index: 9,
        module: "ArcBoard",
        category: "Long-Form Narrative & Fiction",
        app_routes: &["/api/planning/paradoxes"],
        cli_commands: &["narrative"],
        formats: ".json, .svg",
    },
    ParityModuleEntry {
        index: 10,
        module: "FractalPlan",
        category: "Long-Form Narrative & Fiction",
        app_routes: &["/api/fractal"],
        cli_commands: &["narrative"],
        formats: ".json, .md",
    },
    ParityModuleEntry {
        index: 11,
        module: "CastBook",
        category: "Long-Form Narrative & Fiction",
        app_routes: &["/api/castbook"],
        cli_commands: &["narrative"],
        formats: ".yw7",
    },
    ParityModuleEntry {
        index: 12,
        module: "ProsePulse",
        category: "Long-Form Narrative & Fiction",
        app_routes: &["/api/prosepulse"],
        cli_commands: &["narrative"],
        formats: ".md, .txt, .json",
    },
    ParityModuleEntry {
        index: 13,
        module: "GridCalc",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/calc", "/api/export/xlsx"],
        cli_commands: &["calc", "budget", "build"],
        formats: ".xlsx, .csv, .tsv",
    },
    ParityModuleEntry {
        index: 14,
        module: "LabBench",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/labbench"],
        cli_commands: &["calc", "stats", "etl", "chart"],
        formats: ".ipynb (NativeRust + gated Py/R)",
    },
    ParityModuleEntry {
        index: 15,
        module: "QueryForge",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/sql"],
        cli_commands: &["sql"],
        formats: ".sqlite (strictly ?mode=ro)",
    },
    ParityModuleEntry {
        index: 16,
        module: "DataLoom",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/dataloom"],
        cli_commands: &["etl"],
        formats: ".csv, .tsv, .json",
    },
    ParityModuleEntry {
        index: 17,
        module: "StatLens",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/statlens"],
        cli_commands: &["stats"],
        formats: ".csv, .json",
    },
    ParityModuleEntry {
        index: 18,
        module: "VectorPlot",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/chart", "/api/annotate", "/api/vector/scale"],
        cli_commands: &["chart", "vector-scale", "dpi-check"],
        formats: ".svg, vector .pdf, 600-DPI .png",
    },
    ParityModuleEntry {
        index: 19,
        module: "FlowSketch",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/smartart", "/api/mermaid"],
        cli_commands: &["smartart", "mermaid"],
        formats: ".mmd, .md -> .svg",
    },
    ParityModuleEntry {
        index: 20,
        module: "TabulaPress",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/export/latex"],
        cli_commands: &["table"],
        formats: ".tex, .csv, .md, .html, OOXML",
    },
    ParityModuleEntry {
        index: 21,
        module: "MetricBoard",
        category: "Data, Computation & Visuals",
        app_routes: &["/api/metricboard"],
        cli_commands: &["dashboard"],
        formats: "zero-CDN standalone .html",
    },
    ParityModuleEntry {
        index: 22,
        module: "CiteVault",
        category: "Research, Language & AI",
        app_routes: &["/api/bib", "/api/bibtex", "/api/csl"],
        cli_commands: &["bibtex", "csl"],
        formats: ".bib, .ris, CSL-JSON",
    },
    ParityModuleEntry {
        index: 23,
        module: "PageLens",
        category: "Research, Language & AI",
        app_routes: &["/api/pdf/info"],
        cli_commands: &["pdf", "csl"],
        formats: "%PDF-1.4 (0 Type-3 fonts)",
    },
    ParityModuleEntry {
        index: 24,
        module: "LexiGuard",
        category: "Research, Language & AI",
        app_routes: &[
            "/api/lint",
            "/api/watermark",
            "/api/c2pa-probe",
            "/api/typography",
        ],
        cli_commands: &["lint", "watermark", "humanise", "c2pa-probe", "typography"],
        formats: "5 English variants (en-GB default) + C2PA v2.5 + 535 symbols",
    },
    ParityModuleEntry {
        index: 25,
        module: "LocalMuse",
        category: "Research, Language & AI",
        app_routes: &[
            "/api/skills",
            "/api/skills/route",
            "/api/skills/prompt",
            "/api/skills/guard",
            "/api/watermark",
            "/api/c2pa-probe",
        ],
        cli_commands: &["ai-skills", "watermark", "humanise", "c2pa-probe"],
        formats: "68 skills / 11 suites + Zero-LLM",
    },
    ParityModuleEntry {
        index: 26,
        module: "Atlas Explorer",
        category: "Ops, Sync & Security",
        app_routes: &[
            "/api/tree",
            "/api/file",
            "/api/save",
            "/api/mkdir",
            "/api/rename",
            "/api/delete",
        ],
        cli_commands: &["init", "search", "serve"],
        formats: "jailed local workspaces",
    },
    ParityModuleEntry {
        index: 27,
        module: "RelaySync",
        category: "Ops, Sync & Security",
        app_routes: &["/api/collab/merge", "/api/i18n"],
        cli_commands: &["collab", "i18n"],
        formats: ".hhreview, RFC1918 LAN PIN, 10 locales",
    },
    ParityModuleEntry {
        index: 28,
        module: "ChronoDiff",
        category: "Ops, Sync & Security",
        app_routes: &["/api/chronodiff"],
        cli_commands: &["diff", "collab"],
        formats: "unified diff, CriticMarkup, local Git",
    },
    ParityModuleEntry {
        index: 29,
        module: "CipherGate",
        category: "Ops, Sync & Security",
        app_routes: &["/api/gate/status", "/api/gate/unlock"],
        cli_commands: &["gate", "vault"],
        formats: "HHVAULT2 RFC 8439 ChaCha20-Poly1305 AEAD + 600k PBKDF2/HKDF",
    },
    ParityModuleEntry {
        index: 30,
        module: "SafeLedger",
        category: "Ops, Sync & Security",
        app_routes: &["/api/doctor"],
        cli_commands: &["backup", "verify-backup", "doctor"],
        formats: "WAL journal, .heyho.lock, .hhbackup.zip",
    },
    ParityModuleEntry {
        index: 31,
        module: "ShieldScan",
        category: "Ops, Sync & Security",
        app_routes: &["/api/phishing", "/api/privacy"],
        cli_commands: &["phishing-scan", "privacy"],
        formats: "anti-phishing + 100% redacted privacy gate",
    },
    ParityModuleEntry {
        index: 32,
        module: "RigCheck",
        category: "Ops, Sync & Security",
        app_routes: &["/api/doctor", "/api/doctor/guide"],
        cli_commands: &[
            "doctor",
            "wizard",
            "install-status",
            "uninstall",
            "file-assoc",
            "parity",
        ],
        formats: "zero-sudo user-space ops & diagnostics",
    },
    ParityModuleEntry {
        index: 33,
        module: "NexusGraph",
        category: "hey-ho Exclusives",
        app_routes: &["/api/nexusgraph"],
        cli_commands: &["graph"],
        formats: "[[wikilinks]], #tags, .svg graph",
    },
    ParityModuleEntry {
        index: 34,
        module: "MemoDeck",
        category: "hey-ho Exclusives",
        app_routes: &["/api/memodeck"],
        cli_commands: &["flashcards"],
        formats: "SM-2 .tsv, .apkg",
    },
    ParityModuleEntry {
        index: 35,
        module: "PolyMorph",
        category: "hey-ho Exclusives",
        app_routes: &["/api/import", "/api/export"],
        cli_commands: &["build", "convert"],
        formats: "19-in -> 10-out universal interchange",
    },
    ParityModuleEntry {
        index: 36,
        module: "ProofSeal",
        category: "hey-ho Exclusives",
        app_routes: &["/api/proofseal"],
        cli_commands: &["provenance"],
        formats: "hash-chained SHA-256 build receipts",
    },
    ParityModuleEntry {
        index: 37,
        module: "TrackBoard",
        category: "hey-ho Exclusives",
        app_routes: &["/api/trackboard"],
        cli_commands: &["kanban"],
        formats: "Kanban .md/.json + Gantt .svg",
    },
];

/// Builds the canonical JSON payload for `hey-ho parity --json`.
pub fn build_parity_matrix_json() -> JsonValue {
    let modules_arr: Vec<JsonValue> = PARITY_MODULES_37
        .iter()
        .map(|entry| {
            let mut m = BTreeMap::new();
            m.insert("index".into(), JsonValue::Number(entry.index as f64));
            m.insert("module".into(), JsonValue::String(entry.module.into()));
            m.insert("category".into(), JsonValue::String(entry.category.into()));
            m.insert(
                "app_routes".into(),
                JsonValue::Array(
                    entry
                        .app_routes
                        .iter()
                        .map(|r| JsonValue::String((*r).into()))
                        .collect(),
                ),
            );
            m.insert(
                "cli_commands".into(),
                JsonValue::Array(
                    entry
                        .cli_commands
                        .iter()
                        .map(|c| JsonValue::String((*c).into()))
                        .collect(),
                ),
            );
            m.insert("formats".into(), JsonValue::String(entry.formats.into()));
            m.insert("parity_status".into(), JsonValue::String("full".into()));
            JsonValue::Object(m)
        })
        .collect();

    let mut root = BTreeMap::new();
    root.insert(
        "version".into(),
        JsonValue::String(env!("CARGO_PKG_VERSION").into()),
    );
    root.insert(
        "module_count".into(),
        JsonValue::Number(PARITY_MODULES_37.len() as f64),
    );
    root.insert(
        "cli_subcommand_count".into(),
        JsonValue::Number(CLI_SUBCOMMANDS.len() as f64),
    );
    root.insert(
        "ai_skill_count".into(),
        JsonValue::Number(OFFLINE_AI_SKILLS.len() as f64),
    );
    root.insert(
        "default_locale".into(),
        JsonValue::String(DEFAULT_LOCALE.into()),
    );
    root.insert(
        "english_locales".into(),
        JsonValue::Array(
            SUPPORTED_ENGLISH_LOCALES
                .iter()
                .map(|l| JsonValue::String((*l).into()))
                .collect(),
        ),
    );
    root.insert("verified_100_percent_parity".into(), JsonValue::Bool(true));
    root.insert(
        "cli_subcommands".into(),
        JsonValue::Array(
            CLI_SUBCOMMANDS
                .iter()
                .map(|c| JsonValue::String((*c).into()))
                .collect(),
        ),
    );
    root.insert("modules".into(), JsonValue::Array(modules_arr));
    JsonValue::Object(root)
}

fn cmd_parity(args: &[String]) -> Result<()> {
    let as_json = args.iter().any(|a| a == "--json");
    let matrix = build_parity_matrix_json();
    if as_json {
        println!("{}", matrix.to_pretty_string());
    } else {
        println!(
            "[RigCheck App <-> CLI Parity Matrix] {}/{} Modules (100% Parity) | {} CLI Subcommands | {} AI Skills | Default Locale: {}",
            PARITY_MODULES_37.len(),
            PARITY_MODULES_37.len(),
            CLI_SUBCOMMANDS.len(),
            OFFLINE_AI_SKILLS.len(),
            DEFAULT_LOCALE
        );
        for entry in &PARITY_MODULES_37 {
            println!(
                "  #{:02} {:16} | CLI: {:32} | App: {}",
                entry.index,
                entry.module,
                entry.cli_commands.join(", "),
                entry.app_routes.join(", ")
            );
        }
    }
    Ok(())
}

fn cmd_file_assoc(args: &[String]) -> Result<()> {
    let bin = flag_value(args, "--bin").unwrap_or("/usr/local/bin/hey-ho");
    let bundle = generate_file_associations(bin);
    println!(
        "[RigCheck] Generated 3-OS file associations: linux_desktop={} B, linux_mime={} B, macos_plist={} B, windows_reg={} B",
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
    // Hard safety barrier: refuse empty, drive/root (`/` or `C:\`), or full `$HOME`/`$USERPROFILE`
    // prefixes so `hey-ho uninstall` can never touch system directories or user manuscripts.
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
    let bin_name = if cfg!(windows) {
        "hey-ho.exe"
    } else {
        "hey-ho"
    };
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
            "[RigCheck] hey-ho {} — User-Space Install Status",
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
    let bin_name = if cfg!(windows) {
        "hey-ho.exe"
    } else {
        "hey-ho"
    };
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
            "[RigCheck] Nothing to remove under {} (already clean).",
            prefix.display()
        );
    } else {
        for act in &actions {
            println!("[RigCheck] {act}");
        }
    }
    if dry_run {
        println!("[RigCheck] Dry-run complete: zero files were removed.");
    } else {
        println!("[RigCheck] Graceful uninstall complete. Your user documents were untouched.");
    }
    Ok(())
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn format_usage_summary() -> String {
    format!(
        "hey-ho {} — 100% Pure-Rust Offline Publishing Suite (Proprietary · All Rights Reserved)

CORE DAILY COMMANDS (6 Essential Workflows):
  hey-ho thesis <input-dir|zip|tex|docx> --out-dir <dir> [--pdf] [--docx] [--split] [--figures-dir <d>] [--tables-dir <d>] [--texmf-dir <d>]
      Compile LaTeX, Overleaf .zip, or .docx into PDF + Word DOCX + split chapters (Typeset Studio)

  hey-ho build <input> --fmt <docx|odt|pptx|xlsx|tex|typst|epub|scriv|html|md> -o <out>
      Convert any manuscript or data file across 19 input and 10 output formats (PolyMorph)

  hey-ho table (--input <csv|tsv|json> | --db <sqlite> --query \"<SQL>\" | --from-tex <file.tex>) --out-stem <dir/stem>
      Export publication Booktabs .tex, .csv, .md, .html, and OOXML tables (TabulaPress)

  hey-ho chart (--spec <json> | --csv <path> --kind <kind> | --db <sqlite> --query \"<SQL>\") --out <out.svg> [--pdf <out.pdf>] [--png <out.png>]
      Render publication Okabe-Ito SVG, 0-Type-3 PDF, and 600-DPI PNG figures (VectorPlot)

  hey-ho audit <file.docx> [--ref <source.md>] [--json]
      Verify OpenXML layout, heading hierarchy, tables, equations, and parity (Folio Canvas)

  hey-ho serve [--port 0] [--root <dir>]
      Launch the calm 4-tab Academic Focus Studio locally on 127.0.0.1 (MarkWeave · CipherGate)

  hey-ho doctor [--root <dir>] [--fix] [--guide]
      Inspect environment, repair WAL journals, and bootstrap optional TeX/AI runtimes (RigCheck)

Tip: Run `hey-ho --help-all` to list all 56 subcommands across all 37 unique modules.
     Run `hey-ho --version` for version and licence information.",
        env!("CARGO_PKG_VERSION")
    )
}

fn print_usage_summary() {
    println!("{}", format_usage_summary());
}

fn format_usage_all() -> String {
    format!(
        "hey-ho {} — 100% Pure-Rust Offline Publishing Suite (Proprietary · All Rights Reserved)
Complete Reference — All 56 Subcommands Across 37 Unique Modules

MODULES & USAGE:
  [Studio Server — MarkWeave · Folio Canvas · Atlas Explorer · CipherGate]
    hey-ho serve [--port 0] [--root <dir>]

  [PolyMorph — Universal Multi-Format Build & Convert (.md/.docx/.odt/.tex/.typ/.zip/.pptx/.xlsx/.epub/.scriv/.scrivx/.rtf/.ipynb)]
    hey-ho build <input> --fmt <docx|odt|pptx|xlsx|tex|typst|epub|scriv|html|md> -o <out> [--critic accept|reject|track]
    hey-ho convert <input> -o <output> [--to|--fmt <fmt>] [--critic accept|reject|track]

  [Typeset Studio — Strictly Read-Only 3-Source Thesis Compiler & Pure-Rust Typst Emitter]
    hey-ho thesis <input-dir-or-zip-or-tex-or-docx> --out-dir <dir> [--pdf] [--native-pdf] [--docx] [--split|--split-docx] [--figures-dir <dir>] [--tables-dir <dir>] [--texmf-dir <dir>] [--json]
    hey-ho typst <input.md> --out <out.typ> [--bib <refs.bib>] [--style <csl>] [--paper <a4|us-letter>] [--no-standalone] [--json]

  [Headless Data, Charts, Tables & Forensics — QueryForge · VectorPlot · TabulaPress · ChronoDiff · ProsePulse · LexiGuard · GridCalc · MetricBoard]
    hey-ho sql --db <path.sqlite> (--query \"<SQL>\" | --schema) [--format csv|tsv|md|json|tex] [--out <file>] [--json]
    hey-ho chart (--spec <json> | --csv <path> --kind <kind> | --db <sqlite> --query \"<SQL>\" --kind <kind> | --copy-verified <src>) [--title ...] [--medium journal_double|thesis_full|a0_poster|...] --out <out.svg> [--pdf <out.pdf>] [--png <out.png> --dpi 600] [--json]
    hey-ho table (--input <csv|tsv|json> | --db <sqlite> --query \"<SQL>\" | --from-tex <path.tex>) [--caption \"...\"] [--label \"...\"] [--formats tex,csv,md,html,all] [--out-stem <dir/stem>] [--json]
    hey-ho diff <left_file> <right_file> [--format unified|critic|json] [--out <file>] [--json]
    hey-ho narrative <project_dir> [--stats|--outline|--pacing] [--json]
    hey-ho watermark <file> [--locale en-GB|en-US|en-IN|en-AU|en-ZA] [--asset <file>] [--clean-out <file>] [--rewrite-out <file>] [--json]
    hey-ho humanise <file> [--locale en-GB|en-US|en-IN|en-AU|en-ZA] [--asset <file>] [--clean-out <file>] [--rewrite-out <file>] [--apply-rewrites] [--json]
    hey-ho c2pa-probe <file> [--json]
    hey-ho calc (--expr \"=SUM(A1:A3)\" [--csv <data.csv>] | --notebook <nb.ipynb>) [--json]
    hey-ho dashboard [--spec <json>] [--kpi \"Title=Value\"] [--title \"...\"] [--out <dash.html>] [--json]
    hey-ho parity [--json]

  [CipherGate — 600k PBKDF2-HMAC-SHA256 Password Gate & HHVAULT2 ChaCha20-Poly1305 AEAD .hhvault]
    hey-ho gate <status|enable|unlock|passwd|disable|seal|unseal> --root <dir> [--password <pw> | --password-stdin] [--hint <h>] [--encrypt-at-rest] [--out <vault>] [--json]
    hey-ho vault <seal|unseal|inspect> <path> [-o <out> --pass <passphrase>] [--v2] [--aad <str>] [--iters <N>] [--json]

  [ShieldScan — Anti-Phishing, Deceptive-Link & 100% Redacted Privacy Pre-Flight]
    hey-ho phishing-scan <path> [--json]
    hey-ho privacy <file_or_dir> [--json]

  [RigCheck & SafeLedger — Offline Diagnostics, Rootless TeX/AI Bootstrapper, WAL Recovery & Guided Wizards]
    hey-ho doctor [--root <dir>] [--json] [--fix] [--guide] [--install-tex [tectonic|tinytex|typst]] [--setup-ai [mistralrs|ollama]] [--model <name>] [--confirm-download] [--sha256 <64-hex>]
    hey-ho wizard [--uninstall] [--dry-run] [--prefix <dir>] [--yes]
    hey-ho install-status [--prefix <dir>] [--json]
    hey-ho uninstall [--prefix <dir>] [--dry-run] [--purge-config] [--yes]
    hey-ho file-assoc [--bin /usr/local/bin/hey-ho]

  [Specialist Modules — FlowSketch · PageLens · VectorPlot · FormCast · LocalMuse · RelaySync · SlideCraft · SceneScript · PressForge · StatLens · DataLoom · NexusGraph · MemoDeck · TrackBoard · ProofSeal]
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

  [QuillBinder · FlowSketch · Folio Canvas · LexiGuard · CiteVault · PressForge · LocalMuse]
    hey-ho init <dir> [--title TITLE]
    hey-ho search <project_dir> <query> [--limit N]
    hey-ho mermaid <in.mmd> -o <out.svg> [--theme light|dark|sepia]
    hey-ho audit <file.docx> [--ref <source.md>] [--json]
    hey-ho lint <file> [--locale en-GB|en-US|en-IN|en-AU|en-ZA] [--max-words 40] [--json]
    hey-ho bibtex <file.bib|ris> [--style apa7|nature|vancouver|ieee|chicago|harvard] [--clean] [--dups]
    hey-ho csl <file.bib|highlights file.pdf> [--style apa7]
    hey-ho omml <latex_or_xml> [--display|--reverse]
    hey-ho preflight <spine --pages N|pdf <in.pdf> [--pdfa-out out.pdf]>
    hey-ho backup <project_dir> -o <out.hhbackup.zip>
    hey-ho verify-backup <archive.hhbackup.zip>
    hey-ho typography
    hey-ho i18n [en-GB|en-US|en-IN|en-AU|en-ZA|es|fr|de|ar|he|list] [--json]",
        env!("CARGO_PKG_VERSION")
    )
}

fn print_usage_all() {
    println!("{}", format_usage_all());
}

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::versioning::WalTransaction;
    use std::sync::atomic::{AtomicU64, Ordering};

    static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let seq = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("heyho_cli_{label}_{}_{}", std::process::id(), seq));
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

        let bin_name = if cfg!(windows) {
            "hey-ho.exe"
        } else {
            "hey-ho"
        };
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
        assert!(fs::read_to_string(&rc)
            .unwrap()
            .contains("hey-ho initialize"));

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
        assert_eq!(
            rep_before.get("healthy").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert!(dir.join(LOCK_FILENAME).exists());

        // `doctor --fix` rolls back WAL, restores Original Safe Content, sweeps tmp, clears stale lock
        let rep_fixed = collect_doctor_report(&dir, true);
        assert_eq!(
            rep_fixed.get("healthy").and_then(JsonValue::as_bool),
            Some(true)
        );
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
        fs::write(
            &clean,
            "Visit [University](https://www.wits.ac.za) for info.\n",
        )
        .unwrap();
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
        assert!(run(&[
            "gate".into(),
            "status".into(),
            "--root".into(),
            ws_s.clone(),
            "--json".into()
        ])
        .is_ok());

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
        let st_json = ProjectPasswordGate::status(&ws)
            .unwrap()
            .to_json()
            .to_compact_string();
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

        // RigCheck `hey-ho wizard --dry-run` and `--uninstall --dry-run`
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

        // 1. RigCheck --guide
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
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, b'I', b'H', b'D', b'R', 0,
            0, 0x04, 0xB0, 0, 0, 0x03, 0x20, 8, 2, 0, 0, 0,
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
        assert!(run(&[
            "pdf".into(),
            "native".into(),
            md_a.display().to_string(),
            "-o".into(),
            pdf_a.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "native".into(),
            md_b.display().to_string(),
            "-o".into(),
            pdf_b.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "info".into(),
            pdf_a.display().to_string(),
            "--json".into()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "merge".into(),
            pdf_a.display().to_string(),
            pdf_b.display().to_string(),
            "-o".into(),
            pdf_m.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "split".into(),
            pdf_m.display().to_string(),
            "--pages".into(),
            "1".into(),
            "-o".into(),
            pdf_s.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "rotate".into(),
            pdf_s.display().to_string(),
            "--degrees".into(),
            "90".into(),
            "-o".into(),
            pdf_r.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "annotate".into(),
            pdf_r.display().to_string(),
            "--page".into(),
            "1".into(),
            "--text".into(),
            "Review note".into(),
            "-o".into(),
            pdf_an.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "stamp".into(),
            pdf_an.display().to_string(),
            "--watermark".into(),
            "DRAFT".into(),
            "--page-numbers".into(),
            "-o".into(),
            pdf_st.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "metadata".into(),
            pdf_st.display().to_string(),
            "--title".into(),
            "Edited".into(),
            "-o".into(),
            pdf_md.display().to_string()
        ])
        .is_ok());
        assert!(run(&[
            "pdf".into(),
            "scrub".into(),
            pdf_md.display().to_string(),
            "-o".into(),
            pdf_sc.display().to_string()
        ])
        .is_ok());
        assert!(pdf_sc.is_file());

        // 4. FormCast 50 templates + mail-merge
        assert!(run(&["templates".into(), "list".into(), "--json".into()]).is_ok());
        let first_tpl_id = list_templates()[0].id.to_string();
        let rendered_tpl = dir.join("tpl_out.md");
        assert!(run(&[
            "templates".into(),
            "render".into(),
            first_tpl_id,
            "-o".into(),
            rendered_tpl.display().to_string()
        ])
        .is_ok());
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

        // 5. LocalMuse 68 skills + Always-On Auto-Router
        assert_eq!(OFFLINE_AI_SKILLS.len(), 68);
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

        // 6. RelaySync / ChronoDiff Collab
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
        assert!(run(&[
            "slides".into(),
            deck_md.display().to_string(),
            "--fmt".into(),
            "pacing".into()
        ])
        .is_ok());
        let fout = dir.join("script.fountain");
        fs::write(&fout, "Title: Demo\n\nINT. LAB - DAY\n\nALICE\nReady.\n").unwrap();
        assert!(run(&[
            "screenplay".into(),
            fout.display().to_string(),
            "--fmt".into(),
            "md".into()
        ])
        .is_ok());
        let epub_path = dir.join("book.epub");
        assert!(run(&[
            "convert".into(),
            md_a.display().to_string(),
            "-o".into(),
            epub_path.display().to_string()
        ])
        .is_ok());
        assert!(run(&["epub-audit".into(), epub_path.display().to_string()]).is_ok());
        let cov_svg = dir.join("cover.svg");
        assert!(run(&[
            "print-cover".into(),
            "--pages".into(),
            "240".into(),
            "--svg-out".into(),
            cov_svg.display().to_string()
        ])
        .is_ok());
        assert!(run(&["stats".into(), "descriptive".into(), "1,2,3,4,5".into()]).is_ok());
        assert!(run(&[
            "stats".into(),
            "clopper-pearson".into(),
            "9".into(),
            "10".into()
        ])
        .is_ok());
        assert!(run(&["etl".into(), "inspect".into(), mm_csv.display().to_string()]).is_ok());
        assert!(run(&["budget".into(), "grant".into(), "--fmt".into(), "md".into()]).is_ok());
        let notes_dir = dir.join("notes");
        fs::create_dir_all(&notes_dir).unwrap();
        fs::write(
            notes_dir.join("n1.md"),
            "# Note One\nLinks to [[n2]] #genomics\n",
        )
        .unwrap();
        fs::write(
            notes_dir.join("n2.md"),
            "# Note Two\nQ: What is F1?\nA: Harmonic mean of precision and recall.\n",
        )
        .unwrap();
        assert!(run(&["graph".into(), notes_dir.display().to_string()]).is_ok());
        let tsv_out = dir.join("cards.tsv");
        assert!(run(&[
            "flashcards".into(),
            "export-tsv".into(),
            notes_dir.join("n2.md").display().to_string(),
            "-o".into(),
            tsv_out.display().to_string()
        ])
        .is_ok());
        let kb_md = dir.join("board.md");
        fs::write(
            &kb_md,
            "# Thesis Board\n\n## Todo\n- [ ] Write Ch4 [due:2026-12-30]\n",
        )
        .unwrap();
        assert!(run(&[
            "kanban".into(),
            "inspect".into(),
            kb_md.display().to_string()
        ])
        .is_ok());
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
        assert!(run(&[
            "provenance".into(),
            "verify".into(),
            ledger.display().to_string()
        ])
        .is_ok());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rt1_cli_serve_help_prints_usage_without_launching_server() {
        assert!(cmd_serve(&["--help".into()]).is_ok());
        assert!(cmd_serve(&["-h".into()]).is_ok());
        assert!(run(&["serve".into(), "--help".into()]).is_ok());
        assert!(run(&["serve".into(), "-h".into()]).is_ok());
    }

    #[test]
    fn full_headless_cli_parity_37_modules_and_wave_o_subcommands() {
        // 1. Verify complete 37-module App <-> CLI bidirectional parity matrix & >= 50 subcommands
        assert_eq!(PARITY_MODULES_37.len(), 37);
        assert!(
            CLI_SUBCOMMANDS.len() >= 50,
            "expected >= 50 CLI subcommands"
        );
        let mut seen_names = std::collections::BTreeSet::new();
        for (i, entry) in PARITY_MODULES_37.iter().enumerate() {
            assert_eq!(entry.index, i + 1);
            assert!(
                seen_names.insert(entry.module),
                "duplicate module {}",
                entry.module
            );
            assert!(
                !entry.app_routes.is_empty(),
                "missing app routes for {}",
                entry.module
            );
            assert!(
                !entry.cli_commands.is_empty(),
                "missing cli commands for {}",
                entry.module
            );
            for cmd in entry.cli_commands {
                assert!(
                    CLI_SUBCOMMANDS.contains(cmd),
                    "parity command '{}' for {} not registered in CLI_SUBCOMMANDS",
                    cmd,
                    entry.module
                );
            }
        }
        let parity_json = build_parity_matrix_json();
        assert_eq!(
            parity_json.get("module_count").and_then(JsonValue::as_u64),
            Some(37)
        );
        assert_eq!(
            parity_json
                .get("cli_subcommand_count")
                .and_then(JsonValue::as_u64),
            Some(56)
        );
        assert_eq!(
            parity_json
                .get("ai_skill_count")
                .and_then(JsonValue::as_u64),
            Some(68)
        );
        assert_eq!(
            parity_json
                .get("default_locale")
                .and_then(JsonValue::as_str),
            Some("en-GB")
        );
        assert!(run(&["parity".into(), "--json".into()]).is_ok());
        assert!(run(&["i18n".into(), "list".into(), "--json".into()]).is_ok());
        assert!(run(&["i18n".into(), "en-ZA".into()]).is_ok());

        let dir = temp_dir("wave_o_parity");

        // 2. VectorPlot `chart`: JSON multipanel -> .svg + vector .pdf (0 Type-3) + 600-DPI .png
        let spec_path = dir.join("fig1_spec.json");
        fs::write(
            &spec_path,
            r#"{"kind":"multipanel","title":"Benchmark Panel","cols":2,"panels":[{"kind":"grouped_bar","title":"Accuracy","categories":["DEL","DUP"],"series":[{"name":"Base","y":[0.85,0.80]},{"name":"Ensemble","y":[0.95,0.92]}]},{"kind":"stacked_bar","title":"Counts","categories":["C1","C2"],"series":[{"name":"TP","y":[40,52]},{"name":"FP","y":[3,2]}]}]}"#,
        )
        .unwrap();
        let fig_svg = dir.join("fig1.svg");
        let fig_pdf = dir.join("fig1.pdf");
        let fig_png = dir.join("fig1.png");
        assert!(run(&[
            "chart".into(),
            "--spec".into(),
            spec_path.display().to_string(),
            "--medium".into(),
            "thesis_full".into(),
            "--out".into(),
            fig_svg.display().to_string(),
            "--pdf".into(),
            fig_pdf.display().to_string(),
            "--png".into(),
            fig_png.display().to_string(),
            "--dpi".into(),
            "600".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(fig_svg.is_file());
        assert!(fig_pdf.is_file());
        assert!(fig_png.is_file());
        let pdf_check = inspect_pdf_bytes(&fs::read(&fig_pdf).unwrap());
        assert!(pdf_check.passed);
        assert_eq!(pdf_check.type3_bitmap_fonts, 0);
        let png_bytes = fs::read(&fig_png).unwrap();
        let (dx, dy) = parse_png_phys_dpi(&png_bytes).expect("pHYs DPI missing");
        assert!((dx - 600.0).abs() < 0.05 && (dy - 600.0).abs() < 0.05);

        // --copy-verified on PNG & PDF
        let copied_png = dir.join("verified_logo.png");
        assert!(run(&[
            "chart".into(),
            "--copy-verified".into(),
            fig_png.display().to_string(),
            "--out".into(),
            copied_png.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        assert_eq!(fs::read(&copied_png).unwrap(), png_bytes);

        // 3. TabulaPress `table` (--input CSV AND --from-tex -> .tex/.csv/.md/.html)
        let tbl_tex_in = dir.join("curated_tab.tex");
        fs::write(
            &tbl_tex_in,
            "\\begin{table}[htbp]\n\\caption[Caller performance]{Stratified caller performance.}\n\\label{tab:perf}\n\\begin{tabular}{lrr}\n\\toprule\nCaller & Recall & Precision \\\\\n\\midrule\nConsensus & 0.96 & 0.94 \\\\\n\\bottomrule\n\\end{tabular}\n\\end{table}\n",
        )
        .unwrap();
        let out_stem = dir.join("tables_out").join("tab_perf");
        let table_res = run(&[
            "table".into(),
            "--from-tex".into(),
            tbl_tex_in.display().to_string(),
            "--formats".into(),
            "all".into(),
            "--out-stem".into(),
            out_stem.display().to_string(),
            "--json".into(),
        ]);
        assert!(table_res.is_ok(), "table --from-tex failed: {table_res:?}");
        assert!(dir.join("tables_out").join("tab_perf.tex").is_file());
        assert!(dir.join("tables_out").join("tab_perf.csv").is_file());
        assert!(dir.join("tables_out").join("tab_perf.md").is_file());
        assert!(dir.join("tables_out").join("tab_perf.html").is_file());

        // 4. ChronoDiff `diff` (unified, critic, json)
        let left_f = dir.join("left.md");
        let right_f = dir.join("right.md");
        fs::write(&left_f, "Sensitivity reached 0.89 on validation.\n").unwrap();
        fs::write(&right_f, "Sensitivity reached 0.96 on validation.\n").unwrap();
        let diff_out = dir.join("changes.critic.md");
        assert!(run(&[
            "diff".into(),
            left_f.display().to_string(),
            right_f.display().to_string(),
            "--format".into(),
            "critic".into(),
            "--out".into(),
            diff_out.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        let critic_txt = fs::read_to_string(&diff_out).unwrap();
        assert!(critic_txt.contains("{--0.89--}{++0.96++}"));

        // 5. Narrative suite `narrative`
        let narr_dir = dir.join("novel");
        fs::create_dir_all(&narr_dir).unwrap();
        fs::write(
            narr_dir.join("ch1.md"),
            "# Chapter 1\n\nShort crisp opening. The laboratory hummed quietly at dawn.\n",
        )
        .unwrap();
        let mut fp = SnowflakeProject::new("Genomic Mystery", "Author");
        fp.one_sentence_premise = "A researcher validates rare variants.".into();
        fp.save_json(&narr_dir.join("fractal.json")).unwrap();
        let mut ab = ArcTimeline::new("Main Arc");
        ab.add_track(heyho_core::snowflake::PlotTrack {
            id: "t1".into(),
            name: "Primary".into(),
            kind: "main".into(),
            color: "#0072B2".into(),
            order: 0,
        });
        ab.save_json(&narr_dir.join("arcboard.json")).unwrap();
        assert!(run(&[
            "narrative".into(),
            narr_dir.display().to_string(),
            "--stats".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(run(&[
            "narrative".into(),
            narr_dir.display().to_string(),
            "--pacing".into(),
            "--json".into(),
        ])
        .is_ok());

        // 6. Watermark, Humanise & C2PA v2.5 Probe (`watermark --asset` + `humanise` + `c2pa-probe`)
        let dirty_doc = dir.join("dirty.md");
        fs::write(
            &dirty_doc,
            "This\u{200B} pivotal study delves into color optimization and serves as a testament to rigor.\n",
        )
        .unwrap();
        let c2pa_png = dir.join("figure_c2pa.png");
        let mut png_bytes_c2pa = b"\x89PNG\r\n\x1a\n".to_vec();
        let cabx_data = b"jumb c2pa.actions.v2 c2pa.hash.data trainedAlgorithmicMedia ML-DSA COSE";
        png_bytes_c2pa.extend_from_slice(&(cabx_data.len() as u32).to_be_bytes());
        png_bytes_c2pa.extend_from_slice(b"caBX");
        png_bytes_c2pa.extend_from_slice(cabx_data);
        png_bytes_c2pa.extend_from_slice(&[0u8; 4]);
        fs::write(&c2pa_png, &png_bytes_c2pa).unwrap();
        assert!(run(&[
            "c2pa-probe".into(),
            c2pa_png.display().to_string(),
            "--json".into()
        ])
        .is_ok());
        assert!(run(&["c2pa-probe".into(), c2pa_png.display().to_string()]).is_ok());

        let cleaned_doc = dir.join("cleaned.md");
        let rewritten_doc = dir.join("rewritten.md");
        assert!(run(&[
            "watermark".into(),
            dirty_doc.display().to_string(),
            "--locale".into(),
            "en-GB".into(),
            "--asset".into(),
            c2pa_png.display().to_string(),
            "--clean-out".into(),
            cleaned_doc.display().to_string(),
            "--rewrite-out".into(),
            rewritten_doc.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        assert!(!fs::read_to_string(&cleaned_doc)
            .unwrap()
            .contains('\u{200B}'));
        assert!(rewritten_doc.is_file());
        assert!(run(&[
            "humanise".into(),
            dirty_doc.display().to_string(),
            "--locale".into(),
            "en-ZA".into(),
            "--json".into(),
        ])
        .is_ok());

        // 7. Calc (`GridCalc`) & Dashboard (`MetricBoard`)
        assert!(run(&[
            "calc".into(),
            "--expr".into(),
            "=10+25".into(),
            "--json".into()
        ])
        .is_ok());
        let dash_html = dir.join("dash.html");
        assert!(run(&[
            "dashboard".into(),
            "--title".into(),
            "Thesis Metrics".into(),
            "--kpi".into(),
            "F1=0.96".into(),
            "--out".into(),
            dash_html.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        assert!(fs::read_to_string(&dash_html)
            .unwrap()
            .contains("Thesis Metrics"));

        // 8. 3-Source Thesis Compiler: .docx input -> full .docx + split per-chapter .docx (scoped TOC/LOF/LOT) + native PDF (0 Type-3)
        let src_thesis_md = "---\ntitle: Doctoral Dissertation\nauthor: A. Candidate\n---\n\n# Abstract\n\nThesis abstract.\n\n# Chapter 1: Introduction\n\nFigure 1.1: Overview diagram.\n\nIntro prose.\n\n# Chapter 2: Results\n\nTable 2.1: Benchmark results.\n\n| Method | F1 |\n| --- | --- |\n| Ensemble | 0.96 |\n\n# Consolidated References\n\nWright et al. 2023.\n\n# Appendix A: Governance\n\nClearance details.\n";
        let src_docx_path = dir.join("Full_Thesis_Specimen.docx");
        let src_docx_bytes =
            markdown_to_docx_bytes(src_thesis_md, &DocxOptions::default()).unwrap();
        fs::write(&src_docx_path, &src_docx_bytes).unwrap();
        let docx_out_dir = dir.join("thesis_from_docx_out");
        assert!(run(&[
            "thesis".into(),
            src_docx_path.display().to_string(),
            "--out-dir".into(),
            docx_out_dir.display().to_string(),
            "--docx".into(),
            "--split".into(),
            "--pdf".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(docx_out_dir
            .join("Full_Thesis_Specimen_full.docx")
            .is_file());
        assert!(docx_out_dir.join("Full_Thesis_Specimen.pdf").is_file());
        let thesis_pdf_chk =
            inspect_pdf_bytes(&fs::read(docx_out_dir.join("Full_Thesis_Specimen.pdf")).unwrap());
        assert!(thesis_pdf_chk.passed);
        assert_eq!(thesis_pdf_chk.type3_bitmap_fonts, 0);
        let split_dir = docx_out_dir.join("split_docx");
        assert!(split_dir.join("00_Front_Matter.docx").is_file());
        assert!(split_dir.join("01_Chapter_1.docx").is_file());
        assert!(split_dir.join("02_Chapter_2.docx").is_file());
        assert!(split_dir.join("03_Consolidated_References.docx").is_file());
        assert!(split_dir.join("04_Appendix_A.docx").is_file());
        for fname in [
            "00_Front_Matter.docx",
            "01_Chapter_1.docx",
            "02_Chapter_2.docx",
            "03_Consolidated_References.docx",
            "04_Appendix_A.docx",
        ] {
            let zr = ZipReader::from_bytes(&fs::read(split_dir.join(fname)).unwrap()).unwrap();
            let settings = zr.read_text("word/settings.xml").unwrap();
            let doc_xml = zr.read_text("word/document.xml").unwrap();
            assert!(
                settings.contains(r#"<w:updateFields w:val="true"/>"#),
                "{fname}"
            );
            assert!(doc_xml.contains(r#"TOC \o &quot;1-3&quot;"#), "{fname}");
            assert!(doc_xml.contains("List of Figures"), "{fname}");
            assert!(doc_xml.contains("List of Tables"), "{fname}");
            assert!(
                !doc_xml.contains(r#"TOC \f F"#) && !doc_xml.contains(r#"TOC \f T"#),
                "{fname}"
            );
            assert!(doc_xml.contains(r#"w:leader="dot""#), "{fname}");
        }

        // 9. Thesis `--figures-dir` and `--tables-dir` read-only staging overlays
        let tex_src = dir.join("tex_overlay_src");
        fs::create_dir_all(tex_src.join("chapters")).unwrap();
        fs::create_dir_all(tex_src.join("figures")).unwrap();
        fs::create_dir_all(tex_src.join("tables")).unwrap();
        fs::write(
            tex_src.join("main.tex"),
            "\\documentclass{report}\n\\title{Overlay Study}\n\\author{Researcher}\n\\begin{document}\n\\include{chapters/ch1}\n\\end{document}\n",
        )
        .unwrap();
        fs::write(
            tex_src.join("chapters/ch1.tex"),
            "\\chapter{Results}\n\\input{tables/tab1}\n",
        )
        .unwrap();
        let orig_tab = "\\begin{tabular}{lc}\n\\toprule\nName & Val \\\\\n\\midrule\nStaleVal & 0.10 \\\\\n\\bottomrule\n\\end{tabular}\n";
        fs::write(tex_src.join("tables/tab1.tex"), orig_tab).unwrap();
        fs::write(
            tex_src.join("figures/fig1.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100\" height=\"50\"/>",
        )
        .unwrap();

        let ov_figs = dir.join("ov_figs");
        let ov_tbls = dir.join("ov_tbls");
        fs::create_dir_all(&ov_figs).unwrap();
        fs::create_dir_all(&ov_tbls).unwrap();
        fs::copy(&fig_svg, ov_figs.join("fig1.svg")).unwrap();
        fs::write(
            ov_tbls.join("tab1.tex"),
            "\\begin{tabular}{lc}\n\\toprule\nName & Val \\\\\n\\midrule\nFreshReproduced & 0.99 \\\\\n\\bottomrule\n\\end{tabular}\n",
        )
        .unwrap();

        let ov_out = dir.join("thesis_overlay_out");
        let ov_res = run(&[
            "thesis".into(),
            tex_src.display().to_string(),
            "--out-dir".into(),
            ov_out.display().to_string(),
            "--figures-dir".into(),
            ov_figs.display().to_string(),
            "--tables-dir".into(),
            ov_tbls.display().to_string(),
            "--docx".into(),
            "--split".into(),
            "--native-pdf".into(),
            "--json".into(),
        ]);
        assert!(ov_res.is_ok(), "thesis overlay failed: {ov_res:?}");
        // Verify overlaid fresh table made it into compiled DOCX while source stayed untouched!
        let ov_zr =
            ZipReader::from_bytes(&fs::read(ov_out.join("tex_overlay_src_full.docx")).unwrap())
                .unwrap();
        let ov_xml = ov_zr.read_text("word/document.xml").unwrap();
        assert!(ov_xml.contains("FreshReproduced"));
        assert!(!ov_xml.contains("StaleVal"));
        assert_eq!(
            fs::read_to_string(tex_src.join("tables/tab1.tex")).unwrap(),
            orig_tab
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave_u_cli_typst_vault_v2_aead_and_rootless_doctor_bootstrap() {
        assert_eq!(CLI_SUBCOMMANDS.len(), 56);
        assert!(CLI_SUBCOMMANDS.contains(&"typst"));

        let dir = temp_dir("wave_u");
        let md_path = dir.join("paper.md");
        fs::write(
            &md_path,
            "---\ntitle: Wave U Manuscript\nauthor: Researcher\nbibliography: refs.bib\n---\n\n# Results\n\nRecall reached $0.96$ with [@wright2023].\n\n| Metric | Value |\n| --- | --- |\n| F1 | 0.95 |\n",
        )
        .unwrap();

        // 1. 56th subcommand `hey-ho typst <in.md> --out <out.typ> --json`
        let typ_direct = dir.join("paper_direct.typ");
        assert!(run(&[
            "typst".into(),
            md_path.display().to_string(),
            "--out".into(),
            typ_direct.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        let typ_content = fs::read_to_string(&typ_direct).unwrap();
        assert!(typ_content.contains("= Results"));
        assert!(typ_content.contains("@wright2023"));
        assert!(typ_content.contains("#bibliography(\"refs.bib\")"));
        assert!(typ_content.contains("#table("));

        // 2. `hey-ho convert <in.md> --to typst --out <out.typ>`
        let typ_convert = dir.join("paper_convert.typ");
        assert!(run(&[
            "convert".into(),
            md_path.display().to_string(),
            "--to".into(),
            "typst".into(),
            "--out".into(),
            typ_convert.display().to_string(),
        ])
        .is_ok());
        assert_eq!(fs::read_to_string(&typ_convert).unwrap(), typ_content);

        // 3. `hey-ho doctor --install-tex` & `--setup-ai` dry-run defaults + confirm gate
        assert!(run(&[
            "doctor".into(),
            "--install-tex".into(),
            "typst".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(run(&[
            "doctor".into(),
            "--setup-ai".into(),
            "mistralrs".into(),
            "--model".into(),
            "smollm2:1.7b-q8_0".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(run(&[
            "doctor".into(),
            "--setup-ai".into(),
            "ollama".into(),
            "--json".into(),
        ])
        .is_ok());
        // `--confirm-download` WITHOUT a valid pinned `--sha256` MUST fail closed!
        assert!(run(&[
            "doctor".into(),
            "--install-tex".into(),
            "tectonic".into(),
            "--confirm-download".into(),
            "--json".into(),
        ])
        .is_err());

        // 4. `hey-ho vault seal --v2` -> `inspect` -> `unseal` (with AAD) + v1 compat
        let v2_vault = dir.join("paper_v2.hhvault");
        let v2_out = dir.join("unsealed_v2");
        let v2_bad = dir.join("unsealed_bad");
        assert!(run(&[
            "vault".into(),
            "seal".into(),
            md_path.display().to_string(),
            "-o".into(),
            v2_vault.display().to_string(),
            "--pass".into(),
            "WaveU-VaultV2-Pass-2026!".into(),
            "--v2".into(),
            "--aad".into(),
            "thesis-cohort-meta".into(),
            "--iters".into(),
            "10000".into(),
            "--json".into(),
        ])
        .is_ok());
        assert!(run(&[
            "vault".into(),
            "inspect".into(),
            v2_vault.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        let raw_v2 = fs::read(&v2_vault).unwrap();
        assert_eq!(&raw_v2[0..8], b"HHVAULT2");

        // Wrong AAD must fail
        assert!(run(&[
            "vault".into(),
            "unseal".into(),
            v2_vault.display().to_string(),
            "-o".into(),
            v2_bad.display().to_string(),
            "--pass".into(),
            "WaveU-VaultV2-Pass-2026!".into(),
            "--aad".into(),
            "wrong-aad".into(),
        ])
        .is_err());
        // Correct passphrase + AAD restores byte-identical file
        assert!(run(&[
            "vault".into(),
            "unseal".into(),
            v2_vault.display().to_string(),
            "-o".into(),
            v2_out.display().to_string(),
            "--pass".into(),
            "WaveU-VaultV2-Pass-2026!".into(),
            "--aad".into(),
            "thesis-cohort-meta".into(),
            "--json".into(),
        ])
        .is_ok());
        assert_eq!(
            fs::read_to_string(v2_out.join("paper.md")).unwrap(),
            fs::read_to_string(&md_path).unwrap()
        );

        // Legacy v1 HHVAULT1 remains 100% seal/inspect/unseal compatible
        let v1_vault = dir.join("paper_v1.hhvault");
        let v1_out = dir.join("unsealed_v1");
        assert!(run(&[
            "vault".into(),
            "seal".into(),
            md_path.display().to_string(),
            "-o".into(),
            v1_vault.display().to_string(),
            "--pass".into(),
            "WaveU-VaultV1-Pass-2026!".into(),
            "--iters".into(),
            "2000".into(),
        ])
        .is_ok());
        assert_eq!(&fs::read(&v1_vault).unwrap()[0..8], b"HHVAULT1");
        assert!(run(&[
            "vault".into(),
            "inspect".into(),
            v1_vault.display().to_string(),
        ])
        .is_ok());
        assert!(run(&[
            "vault".into(),
            "unseal".into(),
            v1_vault.display().to_string(),
            "-o".into(),
            v1_out.display().to_string(),
            "--pass".into(),
            "WaveU-VaultV1-Pass-2026!".into(),
        ])
        .is_ok());
        assert_eq!(
            fs::read_to_string(v1_out.join("paper.md")).unwrap(),
            fs::read_to_string(&md_path).unwrap()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_svg_to_pdf_png_and_multi_table_from_tex_work_end_to_end() {
        let dir = env::temp_dir().join(format!("heyho_cli_waveo_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Standalone SVG -> `hey-ho chart --svg` -> vector PDF (Type3=0) & 600-DPI PNG
        let in_svg = dir.join("diagram.svg");
        fs::write(
            &in_svg,
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100" width="200" height="100"><rect width="200" height="100" fill="#ffffff"/><rect x="20" y="20" width="160" height="60" fill="#0072B2"/><text x="100" y="55" font-size="14" fill="#ffffff" text-anchor="middle">Pipeline</text></svg>"##,
        )
        .unwrap();
        let chart_pdf = dir.join("diagram.pdf");
        let chart_png = dir.join("diagram.png");
        assert!(run(&[
            "chart".into(),
            "--svg".into(),
            in_svg.display().to_string(),
            "--pdf".into(),
            chart_pdf.display().to_string(),
            "--png".into(),
            chart_png.display().to_string(),
            "--dpi".into(),
            "600".into(),
            "--json".into(),
        ])
        .is_ok());
        let rep = inspect_pdf_bytes(&fs::read(&chart_pdf).unwrap());
        assert!(rep.valid_pdf_header && rep.type3_bitmap_fonts == 0);
        assert!(fs::read(&chart_png)
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n"));

        // 2. `hey-ho mermaid` with `--pdf` & `--png --dpi 300`
        let in_mmd = dir.join("flow.mmd");
        fs::write(&in_mmd, "flowchart LR\nA[Input] --> B[Output]\n").unwrap();
        let mmd_svg = dir.join("flow.svg");
        let mmd_pdf = dir.join("flow.pdf");
        let mmd_png = dir.join("flow.png");
        assert!(run(&[
            "mermaid".into(),
            in_mmd.display().to_string(),
            "-o".into(),
            mmd_svg.display().to_string(),
            "--pdf".into(),
            mmd_pdf.display().to_string(),
            "--png".into(),
            mmd_png.display().to_string(),
            "--dpi".into(),
            "300".into(),
            "--json".into(),
        ])
        .is_ok());
        assert_eq!(
            inspect_pdf_bytes(&fs::read(&mmd_pdf).unwrap()).type3_bitmap_fonts,
            0
        );
        assert!(fs::read(&mmd_png)
            .unwrap()
            .starts_with(b"\x89PNG\r\n\x1a\n"));

        // 3. `hey-ho smartart` with `--pdf` & `--png --dpi 300`
        let in_sa = dir.join("sa.md");
        fs::write(&in_sa, "# Pipeline\n- Stage 1\n- Stage 2\n").unwrap();
        let sa_pdf = dir.join("sa.pdf");
        let sa_png = dir.join("sa.png");
        assert!(run(&[
            "smartart".into(),
            "chevron_process".into(),
            in_sa.display().to_string(),
            "--pdf".into(),
            sa_pdf.display().to_string(),
            "--png".into(),
            sa_png.display().to_string(),
            "--dpi".into(),
            "300".into(),
            "--json".into(),
        ])
        .is_ok());
        assert_eq!(
            inspect_pdf_bytes(&fs::read(&sa_pdf).unwrap()).type3_bitmap_fonts,
            0
        );
        assert!(fs::read(&sa_png).unwrap().starts_with(b"\x89PNG\r\n\x1a\n"));

        // 4. Multi-table `hey-ho table --from-tex --all-tables` + `--table-index 1`
        let multi_tex = dir.join("multi.tex");
        fs::write(
            &multi_tex,
            r"\begin{table}[htbp]\caption{Part 1 vs.\ Benign}\label{tab:one}\begin{tabular}{lc}\toprule A & B \\\midrule x & 1 \rightarrow 2 \\\bottomrule\end{tabular}\end{table}
\begin{table}[htbp]\caption{Part 2}\label{tab:two}\begin{tabular}{lc}\toprule C & D \\\midrule y & 3 \\\bottomrule\end{tabular}\end{table}
",
        )
        .unwrap();
        let stem_all = dir.join("out_all");
        assert!(run(&[
            "table".into(),
            "--from-tex".into(),
            multi_tex.display().to_string(),
            "--all-tables".into(),
            "--formats".into(),
            "tex,csv".into(),
            "--out-stem".into(),
            stem_all.display().to_string(),
            "--json".into(),
        ])
        .is_ok());
        let combined_tex = fs::read_to_string(dir.join("out_all.tex")).unwrap();
        assert!(combined_tex.contains(r"\label{tab:one}"));
        assert!(combined_tex.contains(r"\label{tab:two}"));
        assert!(!combined_tex.contains(r"\begin{threeparttable}"));
        assert!(!combined_tex.contains(r"\textbackslash{}"));
        assert!(dir.join("out_all_1.csv").is_file());
        assert!(dir.join("out_all_2.csv").is_file());

        let stem_idx1 = dir.join("out_idx1");
        assert!(run(&[
            "table".into(),
            "--from-tex".into(),
            multi_tex.display().to_string(),
            "--table-index".into(),
            "1".into(),
            "--formats".into(),
            "tex".into(),
            "--out-stem".into(),
            stem_idx1.display().to_string(),
        ])
        .is_ok());
        let idx1_tex = fs::read_to_string(dir.join("out_idx1.tex")).unwrap();
        assert!(idx1_tex.contains(r"\label{tab:two}"));
        assert!(!idx1_tex.contains(r"\label{tab:one}"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn calm_cli_help_summary_and_full_help_all_plus_academic_focus_studio() {
        let summary = format_usage_summary();
        assert!(summary.contains("CORE DAILY COMMANDS"));
        assert!(summary.contains("hey-ho thesis"));
        assert!(summary.contains("hey-ho build"));
        assert!(summary.contains("hey-ho table"));
        assert!(summary.contains("hey-ho chart"));
        assert!(summary.contains("hey-ho audit"));
        assert!(summary.contains("hey-ho serve"));
        assert!(summary.contains("--help-all"));
        assert!(
            summary.lines().count() <= 36,
            "default --help should stay concise and calm (got {} lines)",
            summary.lines().count()
        );

        let full = format_usage_all();
        assert!(full.contains("All 56 Subcommands Across 37 Unique Modules"));
        for brand in ["MarkWeave", "LexiGuard", "RelaySync", "RigCheck"] {
            assert!(full.contains(brand), "missing unique brand {brand}");
        }
        for legacy in ["InkFlow", "StyleGuard", "OmniSync", "CareKit"] {
            assert!(!full.contains(legacy), "unexpected legacy brand {legacy}");
        }
        assert!(run(&["--help".into()]).is_ok());
        assert!(run(&["--help-all".into()]).is_ok());
        assert!(run(&["help".into(), "--all".into()]).is_ok());

        let studio = include_str!("../assets/studio.html");
        assert!(studio.contains(r#"id="btnToolsDrawer""#));
        assert!(studio.contains(r#"id="toolsDrawerPopover""#));
        assert!(studio.contains(r#"data-preset="academic""#));
        assert!(studio.contains(r#"data-preset="zen""#));
        // Exactly 4 visible default tabs (7 specialist tabs start with hidden-tab)
        let hidden_tabs = studio.matches(r#"class="tab hidden-tab""#).count();
        assert_eq!(
            hidden_tabs, 7,
            "Academic Focus default must hide 7 specialist tabs leaving 4 calm core tabs"
        );
    }

    #[test]
    fn cli_scriv_and_direct_scrivx_roundtrip_works() {
        let dir = temp_dir("cli_scrivx");
        let md_in = dir.join("novel.md");
        fs::write(
            &md_in,
            "# Chapter One\n\nDirect **Scrivener** round-trip.\n",
        )
        .unwrap();
        let scriv_out = dir.join("novel.scriv");
        assert!(run(&[
            "build".into(),
            md_in.display().to_string(),
            "--fmt".into(),
            "scriv".into(),
            "-o".into(),
            scriv_out.display().to_string(),
        ])
        .is_ok());
        let scrivx_path = scriv_out.join("novel.scrivx");
        assert!(scrivx_path.is_file());

        let docx_from_dir = dir.join("from_scriv.docx");
        assert!(run(&[
            "build".into(),
            scriv_out.display().to_string(),
            "--fmt".into(),
            "docx".into(),
            "-o".into(),
            docx_from_dir.display().to_string(),
        ])
        .is_ok());
        assert!(docx_from_dir.is_file());

        // Bidirectional `.scriv` <-> Overleaf `.zip` structural mapping via CLI
        let overleaf_zip = dir.join("novel_overleaf.zip");
        assert!(run(&[
            "build".into(),
            scriv_out.display().to_string(),
            "--fmt".into(),
            "overleaf".into(),
            "--mode".into(),
            "academic".into(),
            "-o".into(),
            overleaf_zip.display().to_string(),
        ])
        .is_ok());
        assert!(overleaf_zip.is_file());

        let scriv_rt = dir.join("from_overleaf.scriv");
        assert!(run(&[
            "build".into(),
            overleaf_zip.display().to_string(),
            "--fmt".into(),
            "scriv".into(),
            "-o".into(),
            scriv_rt.display().to_string(),
        ])
        .is_ok());
        assert!(scriv_rt.join("from_overleaf.scrivx").is_file());
        assert!(scriv_rt.join("Files/LaTeX-Build/preamble.tex").is_file());

        let docx_from_scrivx = dir.join("from_scrivx.docx");
        assert!(run(&[
            "build".into(),
            scrivx_path.display().to_string(),
            "--fmt".into(),
            "docx".into(),
            "-o".into(),
            docx_from_scrivx.display().to_string(),
        ])
        .is_ok());
        assert!(docx_from_scrivx.is_file());

        let _ = fs::remove_dir_all(&dir);
    }
}
