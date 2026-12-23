//! `hey-ho` CLI entry point (100% pure Rust `std`, zero external dependencies, zero `unsafe`).

#![forbid(unsafe_code)]

mod server;

use heyho_core::binder::BinderProject;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write, atomic_write_bytes};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::lan_i18n::{generate_file_associations, I18nCatalog};
use heyho_core::lock::{is_lock_stale, read_lock_info, LOCK_FILENAME};
use heyho_core::search::Bm25Index;
use heyho_core::vault::{
    scan_phishing_and_scam_links, seal_path_to_vault, unseal_vault_to_dir, GateVerifyOutcome,
    PhishingFinding, PrivacyPreflightScanner, ProjectPasswordGate, DEFAULT_PBKDF2_ITERS,
};
use heyho_core::versioning::{recover_incomplete_wal, WAL_JOURNAL_REL};
use heyho_core::zip::{create_backup_zip, verify_backup_zip, ZipReader};
use heyho_engines::ai_skills::{run_offline_skill, OFFLINE_AI_SKILLS};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, find_duplicates, format_bibliography, parse_bibtex, parse_ris,
    CitationStyle,
};
use heyho_engines::csl_pdf::{extract_pdf_highlights, highlights_to_markdown, render_csl_bundle_json};
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_engines::ollama::OllamaClient;
use heyho_engines::typography::typography_catalog_to_json;
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{markdown_to_docx_bytes, DocxOptions};
use heyho_formats::epub::markdown_to_epub_bytes;
use heyho_formats::html::markdown_to_html;
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::markdown::{accept_critic_markup, parse_markdown, reject_critic_markup};
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::omml::{latex_to_omml, omml_to_latex};
use heyho_formats::overleaf::{
    compile_overleaf_to_pdf, write_overleaf_docx, write_overleaf_split_docx, OverleafPartKind,
    OverleafProject,
};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{
    calculate_kdp_spine, convert_to_pdfa_2b, inspect_pdf_bytes, PaperStock,
};
use heyho_formats::scrivener::export_document_to_scriv;
use heyho_formats::universal_import::{import_any_to_markdown, InputFormat};
use heyho_formats::write_verified_archive_file;
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{self, BufRead};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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

    match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "build" => cmd_build(&args[1..]),
        "convert" => cmd_convert(&args[1..]),
        "thesis" => cmd_thesis(&args[1..]),
        "doctor" => cmd_doctor(&args[1..]),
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

    // 1. Binary & Workspace existence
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
    for tool in ["pdflatex", "biber", "python3", "sqlite3", "gs", "tesseract"] {
        let found = find_on_path(tool);
        tools_map.insert(tool.to_string(), JsonValue::Bool(found.is_some()));
        let status = if found.is_some() { "ok" } else { "info" };
        let detail = match found {
            Some(p) => format!("available at {}", p.display()),
            None => "not found in PATH (optional)".into(),
        };
        push_check(&format!("Tool:{tool}"), status, detail, "", "");
    }

    let ollama_up = OllamaClient::new("http://127.0.0.1:11434", 1)
        .map(|c| c.is_available())
        .unwrap_or(false);
    tools_map.insert("ollama".into(), JsonValue::Bool(ollama_up));
    push_check(
        "LocalMuse Loopback",
        if ollama_up { "ok" } else { "info" },
        if ollama_up {
            "local loopback engine reachable on 127.0.0.1:11434".into()
        } else {
            "not running on 127.0.0.1:11434 (LocalMuse uses built-in deterministic offline fallback)".into()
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
    if args.is_empty() || args[0] == "list" {
        println!("[LocalMuse] 15 Offline AI Skills (16 GB RAM-safe loopback tiers):");
        for s in OFFLINE_AI_SKILLS {
            println!("  {:22} [{}] {}", s.id, s.category, s.name);
        }
        return Ok(());
    }
    let skill_id = &args[0];
    let file = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho ai-skills <list|<skill_id> <file> [--model smollm2:1.7b]>".into(),
        )
    })?;
    let model = flag_value(args, "--model").unwrap_or("smollm2:1.7b");
    let text = fs::read_to_string(file)?;
    let client = OllamaClient::default_loopback();
    let res = run_offline_skill(skill_id, &text, model, Some(&client))?;
    println!("{}", res.to_json().to_pretty_string());
    Ok(())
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

  [CareKit & SafeLedger — Offline Diagnostics, WAL Recovery & Guided Wizards]
    hey-ho doctor [--root <dir>] [--json] [--fix]
    hey-ho wizard [--uninstall] [--dry-run] [--prefix <dir>] [--yes]
    hey-ho install-status [--prefix <dir>] [--json]
    hey-ho uninstall [--prefix <dir>] [--dry-run] [--purge-config] [--yes]
    hey-ho file-assoc [--bin /usr/local/bin/hey-ho]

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
    hey-ho ai-skills <list|<skill_id> <file> [--model smollm2:1.7b]>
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
}
