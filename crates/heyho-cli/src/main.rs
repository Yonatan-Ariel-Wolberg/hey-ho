//! `hey-ho` CLI entry point (100% pure Rust `std`, zero external dependencies).

mod server;

use heyho_core::binder::BinderProject;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write, atomic_write_bytes};
use heyho_core::lan_i18n::{generate_file_associations, I18nCatalog};
use heyho_core::search::Bm25Index;
use heyho_core::vault::{
    seal_path_to_vault, unseal_vault_to_dir, PrivacyPreflightScanner, DEFAULT_PBKDF2_ITERS,
};
use heyho_core::zip::{create_backup_zip, verify_backup_zip};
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
use heyho_formats::docx::{import_docx_to_markdown, markdown_to_docx_bytes, DocxOptions};
use heyho_formats::epub::markdown_to_epub_bytes;
use heyho_formats::html::markdown_to_html;
use heyho_formats::latex::{latex_to_markdown, markdown_to_latex};
use heyho_formats::markdown::{accept_critic_markup, parse_markdown, reject_critic_markup};
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::omml::{latex_to_omml, omml_to_latex};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{
    calculate_kdp_spine, convert_to_pdfa_2b, inspect_pdf_bytes, PaperStock,
};
use heyho_formats::scrivener::{export_document_to_scriv, import_scriv};
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hey-ho error: {e}");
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
        println!("hey-ho {} (MIT OR Apache-2.0, pure Rust std)", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    match args[0].as_str() {
        "init" => cmd_init(&args[1..]),
        "build" => cmd_build(&args[1..]),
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
    let dir = args
        .first()
        .ok_or_else(|| HeyHoError::InvalidFormat("usage: hey-ho init <dir> [--title TITLE]".into()))?;
    let title = flag_value(args, "--title").unwrap_or("Untitled Project");
    let proj = BinderProject::init(Path::new(dir), title)?;
    println!(
        "Initialized Hey-Ho Binder project '{}' at {} ({} starter items).",
        proj.title,
        proj.root.display(),
        proj.items.len()
    );
    Ok(())
}

fn cmd_build(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat(
            "usage: hey-ho build <input> --fmt <docx|odt|pptx|xlsx|latex|epub|scriv|html|md> -o <out>".into(),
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

    let in_path = Path::new(input);
    let mut md_source = load_input_as_markdown(in_path)?;
    match critic {
        "accept" => md_source = accept_critic_markup(&md_source),
        "reject" => md_source = reject_critic_markup(&md_source),
        _ => {}
    }

    let out_path = PathBuf::from(out);
    match fmt.as_str() {
        "docx" => {
            let bytes = markdown_to_docx_bytes(&md_source, &DocxOptions::default())?;
            atomic_write_bytes(&out_path, &bytes)?;
        }
        "odt" => {
            let bytes = markdown_to_odt_bytes(&md_source)?;
            atomic_write_bytes(&out_path, &bytes)?;
        }
        "pptx" => {
            let bytes = markdown_to_pptx_bytes(&md_source)?;
            atomic_write_bytes(&out_path, &bytes)?;
        }
        "xlsx" => {
            let book = spreadsheet_from_markdown_or_csv(&md_source);
            let bytes = export_xlsx_bytes(&book)?;
            atomic_write_bytes(&out_path, &bytes)?;
        }
        "latex" | "tex" => {
            let tex = markdown_to_latex(&md_source, true);
            atomic_write(&out_path, &tex)?;
        }
        "epub" => {
            let bytes = markdown_to_epub_bytes(&md_source)?;
            atomic_write_bytes(&out_path, &bytes)?;
        }
        "scriv" => {
            let doc = parse_markdown(&md_source);
            export_document_to_scriv(&doc, &out_path)?;
        }
        "html" => {
            let html = markdown_to_html(&md_source, true);
            atomic_write(&out_path, &html)?;
        }
        "md" | "markdown" => {
            atomic_write(&out_path, &md_source)?;
        }
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported build format '{other}'"
            )))
        }
    }

    println!("Built {fmt} -> {}", out_path.display());
    Ok(())
}

fn load_input_as_markdown(in_path: &Path) -> Result<String> {
    if in_path.is_dir() {
        if in_path.join("project.json").exists() {
            let proj = BinderProject::load(in_path)?;
            let scriv = proj.compile_scrivenings("\n\n")?;
            return Ok(scriv.combined_markdown);
        }
        if in_path.extension().and_then(|e| e.to_str()) == Some("scriv") {
            let docs = import_scriv(in_path)?;
            let combined: Vec<String> = docs.into_iter().map(|d| d.markdown).collect();
            return Ok(combined.join("\n\n"));
        }
    }

    match in_path.extension().and_then(|e| e.to_str()) {
        Some("docx") => {
            let bytes = fs::read(in_path)?;
            import_docx_to_markdown(&bytes)
        }
        Some("tex") => {
            let raw = fs::read_to_string(in_path)?;
            Ok(latex_to_markdown(&raw))
        }
        _ => Ok(fs::read_to_string(in_path)?),
    }
}

fn cmd_mermaid(args: &[String]) -> Result<()> {
    let input = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho mermaid <in.mmd> -o <out.svg> [--theme light|dark|sepia]".into())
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
    println!("Compiled Mermaid SVG -> {out}");
    Ok(())
}

fn cmd_audit(args: &[String]) -> Result<()> {
    let docx_path = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho audit <file.docx> [--ref <source.md>] [--json]".into())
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
            "Audit {}: xml_parts={}, words={}, tables={}, headings={}, svg_blips={}, pgNumTypes={}, ratio={:.2}",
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
    println!("Searched {indexed} binder document(s) for '{query}': {} hit(s)", hits.len());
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
        HeyHoError::InvalidFormat("usage: hey-ho lint <file> [--locale gb|us] [--max-words 40] [--json]".into())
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
            "Lint: words={}, sentences={}, Flesch={:.1}, FK-Grade={:.1}, passive={}, walls={}, spelling={}, terminology={}",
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
            "usage: hey-ho bibtex <file.bib|ris> [--style apa7|nature|vancouver|ieee|chicago] [--clean] [--dups]".into(),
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
    println!("Created tamper-evident backup {out} ({n} files SHA-256 hashed).");
    Ok(())
}

fn cmd_verify_backup(args: &[String]) -> Result<()> {
    let archive = args.first().ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho verify-backup <archive.hhbackup.zip>".into())
    })?;
    let n = verify_backup_zip(Path::new(archive))?;
    println!("Backup VERIFIED: {n} files match SHA-256 manifest.");
    Ok(())
}

fn cmd_serve(args: &[String]) -> Result<()> {
    let port = flag_value(args, "--port")
        .or_else(|| flag_value(args, "-p"))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    server::run_server(port)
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
            "Privacy Gate {}: files={}, findings={}",
            if report.passed { "CLEAN" } else { "BLOCKED" },
            report.files_scanned,
            report.findings.len()
        );
        for f in &report.findings {
            println!("  [{}] L{}: {} ({})", f.severity, f.line, f.redacted_token, f.redacted_context);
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
                HeyHoError::InvalidFormat("usage: hey-ho vault seal <src> -o <out.hhvault> --pass <pass>".into())
            })?;
            let out = flag_value(args, "-o")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <out.hhvault>".into()))?;
            let pass = flag_value(args, "--pass")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pass <passphrase>".into()))?;
            let n = seal_path_to_vault(Path::new(src), Path::new(out), pass, DEFAULT_PBKDF2_ITERS)?;
            println!("Sealed {n} file(s) -> {out} (PBKDF2-HMAC-SHA256 {DEFAULT_PBKDF2_ITERS} iters)");
            Ok(())
        }
        "unseal" => {
            let src = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho vault unseal <in.hhvault> -o <dir> --pass <pass>".into())
            })?;
            let out = flag_value(args, "-o")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing -o <target_dir>".into()))?;
            let pass = flag_value(args, "--pass")
                .ok_or_else(|| HeyHoError::InvalidFormat("missing --pass <passphrase>".into()))?;
            let n = unseal_vault_to_dir(Path::new(src), Path::new(out), pass)?;
            println!("Unsealed {n} file(s) -> {out}");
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
        .ok_or_else(|| HeyHoError::InvalidFormat("usage: hey-ho omml <latex_or_xml> [--display|--reverse]".into()))?;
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
        "kdp" => {
            let pages: u32 = flag_value(args, "--pages")
                .and_then(|s| s.parse().ok())
                .unwrap_or(200);
            let w: f64 = flag_value(args, "--width").and_then(|s| s.parse().ok()).unwrap_or(6.0);
            let h: f64 = flag_value(args, "--height").and_then(|s| s.parse().ok()).unwrap_or(9.0);
            let stock = flag_value(args, "--stock").map(PaperStock::parse).unwrap_or(PaperStock::White);
            let spec = calculate_kdp_spine(pages, w, h, stock, 0.125)?;
            println!("{}", spec.to_json().to_pretty_string());
            Ok(())
        }
        "pdf" => {
            let pdf_path = args.get(1).ok_or_else(|| {
                HeyHoError::InvalidFormat("usage: hey-ho preflight pdf <in.pdf> [--pdfa-out <out.pdf>]".into())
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
            "usage: hey-ho preflight <kdp --pages N|pdf <in.pdf> [--pdfa-out out.pdf]>".into(),
        )),
    }
}

fn cmd_ai_skills(args: &[String]) -> Result<()> {
    if args.is_empty() || args[0] == "list" {
        for s in OFFLINE_AI_SKILLS {
            println!("  {:22} [{}] {}", s.id, s.category, s.name);
        }
        return Ok(());
    }
    let skill_id = &args[0];
    let file = args.get(1).ok_or_else(|| {
        HeyHoError::InvalidFormat("usage: hey-ho ai-skills <list|<skill_id> <file> [--model smollm2:1.7b]>".into())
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
                HeyHoError::InvalidFormat("usage: hey-ho csl <file.bib|highlights file.pdf> [--style apa7]".into())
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
        "Generated 3-OS file associations: linux_desktop={} B, linux_mime={} B, macos_plist={} B, windows_reg={} B",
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
        prefix.join("share").join("hey-ho").join("install-manifest.json")
    };
    let uninstaller_path = if cfg!(windows) {
        prefix.join("uninstall.ps1")
    } else {
        prefix.join("share").join("hey-ho").join("uninstall.sh")
    };

    if as_json {
        println!(
            "{{\n  \"version\": \"{}\",\n  \"prefix\": \"{}\",\n  \"current_exe\": \"{}\",\n  \"installed_binary_exists\": {},\n  \"manifest_exists\": {},\n  \"uninstaller_exists\": {}\n}}",
            env!("CARGO_PKG_VERSION"),
            prefix.display().to_string().replace('\\', "\\\\").replace('"', "\\\""),
            exe.as_ref().map(|p| p.display().to_string()).unwrap_or_default().replace('\\', "\\\\").replace('"', "\\\""),
            bin_path.exists(),
            manifest_path.exists(),
            uninstaller_path.exists()
        );
    } else {
        println!("hey-ho {} — User-Space Install Status", env!("CARGO_PKG_VERSION"));
        println!("  Prefix:      {}", prefix.display());
        if let Some(p) = exe {
            println!("  Running exe: {}", p.display());
        }
        println!("  Binary:      {} ({})", bin_path.display(), if bin_path.exists() { "installed" } else { "not found" });
        println!("  Manifest:    {} ({})", manifest_path.display(), if manifest_path.exists() { "present" } else { "absent" });
        println!("  Uninstaller: {} ({})", uninstaller_path.display(), if uninstaller_path.exists() { "present" } else { "absent" });
    }
    Ok(())
}

fn uninstall_prefix(prefix: &Path, dry_run: bool, purge_config: bool, rc_files: &[PathBuf]) -> Result<Vec<String>> {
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
        println!("[hey-ho] Nothing to remove under {} (already clean).", prefix.display());
    } else {
        for act in &actions {
            println!("[hey-ho] {act}");
        }
    }
    if dry_run {
        println!("[hey-ho] Dry-run complete: zero files were removed.");
    } else {
        println!("[hey-ho] Graceful uninstall complete. Your user documents were untouched.");
    }
    Ok(())
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn print_usage() {
    println!(
        "hey-ho {} — 100% Pure-Rust Offline Publishing Suite (MIT OR Apache-2.0)

USAGE:
  hey-ho init <dir> [--title TITLE]
  hey-ho build <input> --fmt <docx|odt|pptx|xlsx|latex|epub|scriv|html|md> -o <out> [--critic accept|reject|track]
  hey-ho mermaid <in.mmd> -o <out.svg> [--theme light|dark|sepia]
  hey-ho audit <file.docx> [--ref <source.md>] [--json]
  hey-ho search <project_dir> <query> [--limit N]
  hey-ho lint <file> [--locale gb|us] [--max-words 40] [--json]
  hey-ho bibtex <file.bib|ris> [--style apa7|nature|vancouver|ieee|chicago] [--clean] [--dups]
  hey-ho backup <project_dir> -o <out.hhbackup.zip>
  hey-ho verify-backup <archive.hhbackup.zip>
  hey-ho privacy <file_or_dir> [--json]
  hey-ho vault <seal|unseal> <path> -o <out> --pass <passphrase>
  hey-ho omml <latex_or_xml> [--display|--reverse]
  hey-ho preflight <kdp --pages N|pdf <in.pdf> [--pdfa-out out.pdf]>
  hey-ho ai-skills <list|<skill_id> <file> [--model smollm2:1.7b]>
  hey-ho typography
  hey-ho csl <file.bib|highlights file.pdf> [--style apa7]
  hey-ho i18n [en|es|fr|de|ar|he]
  hey-ho file-assoc [--bin /usr/local/bin/hey-ho]
  hey-ho install-status [--prefix <dir>] [--json]
  hey-ho uninstall [--prefix <dir>] [--dry-run] [--purge-config] [--yes]
  hey-ho serve [--port 0]",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let dir = env::temp_dir().join(format!("heyho_uninst_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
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

        // Dry run touches nothing
        let preview = uninstall_prefix(&prefix, true, false, std::slice::from_ref(&rc)).unwrap();
        assert!(!preview.is_empty());
        assert!(fake_bin.exists());
        assert!(fs::read_to_string(&rc).unwrap().contains("hey-ho initialize"));

        // Real graceful uninstall removes binary/share/PATH block & leaves thesis intact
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
}
