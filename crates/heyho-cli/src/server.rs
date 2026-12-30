//! **`Hey-Ho Studio` Embedded Loopback Server** — Zero-Cloud `127.0.0.1` HTTP/1.1 API & UI Host.
//!
//! - **Crate / Layer:** `heyho-cli` (Embedded Local Studio HTTP/1.1 Server Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core`, `heyho-formats`, `heyho-engines`, and Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; calls
//!   `enforce_rootless_unprivileged()` on startup, binds strictly to `127.0.0.1:<port>`, and enforces:
//!   - **CB-01 (CSRF / DNS-Rebinding / Jail):** exact `Host` & `Origin` loopback checks, 192-bit
//!     OS-CSPRNG `X-HeyHo-Token` verified in constant time (`ct_eq`) on all mutating routes, zero
//!     client-supplied `root` overrides, canonical `safe_join` workspace jail, and hard blocks on
//!     `.git`, `.heyho-gate.json`, `.heyho.lock`, `.heyho-wal`, and hidden dot-paths.
//!   - **CB-10 (DoS / Slowloris):** `MAX_CONCURRENT_CONNECTIONS = 32` atomic RAII slot cap (`503`),
//!     5-second socket & slowloris read deadlines (`408`), 64 KiB header cap (`431`), and 16 MiB
//!     request body ceiling (`413`).
//!   - **`CipherGate` Lock Enforcement:** returns `423 Locked` across protected `/api/*` routes
//!     whenever `ProjectPasswordGate::is_enabled(&root_dir)` is active and the session is locked.
//! - **Key Public APIs:** `MAX_BODY_BYTES`, `MAX_CONCURRENT_CONNECTIONS`, `ServerState`,
//!   `ConnectionGuard`, `run_server`, `handle_connection`, `resolve_safe_workspace_path`,
//!   `build_project_tree_json`.
//!
//! Serves the embedded offline Studio SPA (`assets/studio.html`) and JSON REST routes for every
//! `hey-ho` module without external network dependencies or external CDNs.

use heyho_core::collab::merge_three_way_labeled;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::flashcards::{export_tsv, extract_flashcards, review_card, CardReviewState};
use heyho_core::fs_safe::{atomic_write_bytes, safe_join};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::kanban::{calculate_deadline_countdown, KanbanBoard};
use heyho_core::knowledge_graph::{KnowledgeGraph, NoteInput, SvgGraphOptions};
use heyho_core::lan_i18n::{I18nCatalog, DEFAULT_LOCALE};
use heyho_core::planning::PlanningWorkspace;
use heyho_core::provenance::{
    verify_ledger_chain, verify_receipt, ArtifactFingerprint, BuildReceipt, ProofSealLedger,
    GENESIS_PREV_HASH,
};
use heyho_core::sha256::sha256_hex;
use heyho_core::snowflake::{analyze_prose_pulse, SnowflakeProject};
use heyho_core::vault::{
    csprng_bytes, ct_eq, enforce_rootless_unprivileged, scan_phishing_and_scam_links,
    GateVerifyOutcome, PrivacyPreflightScanner, ProjectPasswordGate,
};
use heyho_core::versioning::WalTransaction;
use heyho_core::xml::{validate_well_formed_xml, xml_escape};
use heyho_core::ywriter::{
    export_yw7_xml, import_yw7_xml, CastBookProject, CharacterSheet, ItemSheet, LocationSheet,
};
use heyho_engines::ai_runtime::{
    estimate_model_ram_gb, OpenAiCompatLoopbackClient, DEFAULT_MISTRALRS_ENDPOINT,
    DEFAULT_OLLAMA_ENDPOINT,
};
use heyho_engines::ai_skills::{
    chunk_manuscript, get_skill, humanise_text_critic_markup, load_custom_skills, probe_c2pa_file,
    probe_c2pa_provenance, run_auto_routed_skill, run_offline_skill,
    scan_ai_signatures_and_watermarks, AI_FORENSICS_BASELINE_DATE, AI_FORENSICS_TEMPORAL_NOTICE,
    AI_SKILL_SUITES, AI_WATERMARK_AUDIT_DISCLAIMER, MAX_AUTO_ROUTE_PROMPT_TOKENS,
    OFFLINE_AI_SKILLS,
};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, find_duplicates, format_bibliography, parse_bibtex, parse_ris,
    CitationStyle,
};
use heyho_engines::calc_notebook::{
    detect_python, detect_rscript, CalcSheet, Notebook, NotebookCell,
};
use heyho_engines::charts::{chart_from_csv, render_chart};
use heyho_engines::csl_pdf::{format_in_text_citation, render_csl_bundle_json};
use heyho_engines::dashboard::{KpiCard, KpiTrend, ReactiveDashboard};
use heyho_engines::data::query_sqlite_readonly;
use heyho_engines::etl::{
    AggOp, AggSpec, CellValue, DataTable, EtlPipeline, EtlStep, FilterOp, SortKey,
};
use heyho_engines::git_diff::{
    critic_markup_word_summary, diff_lines, format_unified_diff, ChronoDiffRepo, LineDiffKind,
};
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_engines::ollama::OllamaClient;
use heyho_engines::smartart::{
    parse_smartart_outline, render_smartart, SmartArtLayout, SmartArtNode, SmartArtPalette,
    SmartArtSpec,
};
use heyho_engines::stats::{
    descriptive_stats, ols_simple, one_way_anova, pearson_correlation, welch_t_test,
};
use heyho_engines::svg_annotator::SvgCanvas;
use heyho_engines::typography::typography_catalog_to_json;
use heyho_engines::vector_scale::{
    audit_svg_optical_legibility, scale_svg_for_medium, PHYSICAL_MEDIUM_SPECS,
};
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{markdown_to_docx_bytes, sanitize_and_validate_svg, DocxOptions};
use heyho_formats::epub::markdown_to_epub_bytes;
use heyho_formats::fountain_quarto::{
    export_fountain_html, export_fountain_latex, export_fountain_markdown, parse_fountain,
    FountainElement,
};
use heyho_formats::html::markdown_to_html;
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::omml::{latex_to_omml, omml_to_latex};
use heyho_formats::overleaf::{
    compile_overleaf_to_docx, compile_overleaf_to_native_pdf,
    compile_overleaf_to_pdf_with_overlays, stage_overleaf_readonly_with_overlays,
    write_overleaf_docx, write_overleaf_split_docx, OverleafPartKind, OverleafProject,
};
use heyho_formats::pdf_native::markdown_to_native_pdf_bytes;
use heyho_formats::pdf_toolkit::PdfDocument;
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{calculate_kdp_spine, inspect_pdf_bytes, PaperStock};
use heyho_formats::scriv_overleaf::{
    overleaf_to_scriv, scriv_files_to_overleaf_zip_bytes, scriv_to_overleaf_zip, ScrivOverleafMode,
};
use heyho_formats::templates::{get_template, templates_catalog_json};
use heyho_formats::universal_import::{
    detect_format, import_any_to_markdown, import_bytes_to_markdown, import_scriv_folder_files,
    InputFormat,
};
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
#[cfg(test)]
use std::net::SocketAddr;
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STUDIO_HTML: &str = include_str!("../assets/studio.html");
const NOTO_RASHI_HEBREW_WOFF: &[u8] = include_bytes!("../../../fonts/NotoRashiHebrew-Regular.woff");
const NOTO_RASHI_HEBREW_TTF: &[u8] = include_bytes!("../../../fonts/NotoRashiHebrew-Regular.ttf");
const GVERET_LEVIN_WOFF: &[u8] = include_bytes!("../../../fonts/GveretLevin-Regular.woff");
const GVERET_LEVIN_TTF: &[u8] = include_bytes!("../../../fonts/GveretLevin-Regular.ttf");
const SOLITREO_WOFF: &[u8] = include_bytes!("../../../fonts/Solitreo-Regular.woff");
const SOLITREO_TTF: &[u8] = include_bytes!("../../../fonts/Solitreo-Regular.ttf");
const TOKEN_MARKER: &str = "<!-- __HEYHO_TOKEN_INJECT__ -->";

/// Hard ceiling on request payload size (16 MiB) — exceeding returns `413 Payload Too Large`.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on HTTP header block size (64 KiB).
const MAX_HEADER_BYTES: usize = 64 * 1024;
/// Hard ceiling on concurrent in-flight HTTP connections (CB-10 thread-exhaustion defense).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;
/// Per-connection read/write timeout (CB-10 slowloris defense).
const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Shared state for a strictly loopback-bound Hey-Ho Studio server instance.
pub struct ServerState {
    pub root_dir: PathBuf,
    pub port: u16,
    pub session_token: String,
    pub session_unlocked: AtomicBool,
    pub active_connections: Arc<AtomicUsize>,
    pub max_connections: usize,
}

impl ServerState {
    /// Initializes jailed server state with a fresh OS CSPRNG 192-bit session token.
    pub fn new(root_dir: PathBuf, port: u16) -> Result<Self> {
        fs::create_dir_all(&root_dir)?;
        let canon_root = fs::canonicalize(&root_dir)?;
        let raw_token: [u8; 24] = csprng_bytes()?;
        let session_token = to_lower_hex(&raw_token);
        Ok(Self {
            root_dir: canon_root,
            port,
            session_token,
            session_unlocked: AtomicBool::new(false),
            active_connections: Arc::new(AtomicUsize::new(0)),
            max_connections: MAX_CONCURRENT_CONNECTIONS,
        })
    }

    /// Returns `true` when `CipherGate` is enabled on `root_dir` and this server session is locked.
    #[must_use]
    pub fn is_gate_blocking(&self) -> bool {
        ProjectPasswordGate::is_enabled(&self.root_dir)
            && !self.session_unlocked.load(Ordering::SeqCst)
    }

    /// Attempts to acquire one bounded concurrency slot (`MAX_CONCURRENT_CONNECTIONS`).
    #[must_use]
    pub fn try_acquire_connection(&self) -> Option<ConnectionGuard> {
        ConnectionGuard::try_acquire(&self.active_connections, self.max_connections)
    }
}

/// RAII concurrency counter guard ensuring connection slots are always released on return or unwind.
pub struct ConnectionGuard {
    counter: Arc<AtomicUsize>,
}

impl ConnectionGuard {
    #[must_use]
    pub fn try_acquire(counter: &Arc<AtomicUsize>, max: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: Arc::clone(counter),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_accept_loop(listener: TcpListener, state: Arc<ServerState>) {
    for incoming in listener.incoming() {
        match incoming {
            Ok(mut stream) => {
                let Some(guard) = state.try_acquire_connection() else {
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let _ = write_response(
                        &mut stream,
                        503,
                        "Service Unavailable",
                        "application/json; charset=utf-8",
                        br#"{"error":"server busy: max concurrent connections reached","code":"HH-E012"}"#,
                    );
                    continue;
                };
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    let _guard = guard;
                    let _ = handle_connection(stream, &st);
                });
            }
            Err(e) => {
                eprintln!("accept error: {e}");
            }
        }
    }
}

/// Spawns the embedded Studio server on a background thread strictly bound to `127.0.0.1:<port>`
/// and returns the actual bound loopback port for native desktop shells (e.g. Tauri WebView).
pub fn spawn_background_server(port: u16, root_dir: PathBuf) -> Result<u16> {
    enforce_rootless_unprivileged()?;
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let state = Arc::new(ServerState::new(root_dir, addr.port())?);
    let bound_port = addr.port();
    thread::spawn(move || {
        serve_accept_loop(listener, state);
    });
    Ok(bound_port)
}

/// Runs the embedded Studio server strictly bound to `127.0.0.1:<port>` jailed to `root_dir`.
pub fn run_server(port: u16, root_dir: Option<PathBuf>) -> Result<()> {
    // Strict Rootless Security Policy: refuse root/sudo/Admin server startup.
    enforce_rootless_unprivileged()?;
    let root = match root_dir {
        Some(p) => p,
        None => std::env::current_dir()?,
    };
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let state = Arc::new(ServerState::new(root, addr.port())?);

    println!("Hey-Ho Studio listening strictly on http://{addr}/ (air-gapped loopback only)");
    println!("Workspace root (jailed): {}", state.root_dir.display());
    if state.is_gate_blocking() {
        println!("CipherGate: LOCKED (unlock in Studio UI or via `hey-ho gate unlock`)");
    }
    println!("Press Ctrl+C to stop.");

    serve_accept_loop(listener, state);
    Ok(())
}

/// Spawns a loopback listener and jailed `ServerState` for automated tests.
#[cfg(test)]
pub fn bind_test_listener(
    root_dir: PathBuf,
) -> Result<(TcpListener, SocketAddr, Arc<ServerState>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    let state = Arc::new(ServerState::new(root_dir, addr.port())?);
    Ok((listener, addr, state))
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

enum ReadRequestError {
    BadRequest(String),
    HeadersTooLarge,
    PayloadTooLarge,
    LengthRequired,
    Timeout,
}

/// Handles a single HTTP/1.1 connection with strict CB-01, CB-10, and CipherGate enforcement.
pub fn handle_connection(mut stream: TcpStream, state: &ServerState) -> Result<()> {
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(ReadRequestError::PayloadTooLarge) => {
            write_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json; charset=utf-8",
                br#"{"error":"request body exceeds 16 MiB limit","code":"HH-E005"}"#,
            )?;
            return Ok(());
        }
        Err(ReadRequestError::HeadersTooLarge) => {
            write_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "application/json; charset=utf-8",
                br#"{"error":"HTTP headers exceed 64 KiB limit","code":"HH-E005"}"#,
            )?;
            return Ok(());
        }
        Err(ReadRequestError::LengthRequired) => {
            write_response(
                &mut stream,
                411,
                "Length Required",
                "application/json; charset=utf-8",
                br#"{"error":"chunked transfer encoding is not supported; supply Content-Length","code":"HH-E009"}"#,
            )?;
            return Ok(());
        }
        Err(ReadRequestError::Timeout) => {
            write_response(
                &mut stream,
                408,
                "Request Timeout",
                "application/json; charset=utf-8",
                br#"{"error":"request timed out after 5 seconds","code":"HH-E004"}"#,
            )?;
            return Ok(());
        }
        Err(ReadRequestError::BadRequest(msg)) => {
            let payload = error_json("HH-E009", &msg);
            write_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                &payload,
            )?;
            return Ok(());
        }
    };

    let (status, reason, ctype, resp_bytes) = process_request(&req, state);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    write_response(&mut stream, status, reason, ctype, &resp_bytes)?;
    Ok(())
}

/// Validates CB-01 headers (`Host`, `Origin`, `X-HeyHo-Token`), CipherGate lock state,
/// and dispatches to the matching route handler.
fn process_request(
    req: &ParsedHttpRequest,
    state: &ServerState,
) -> (u16, &'static str, &'static str, Vec<u8>) {
    // 1. CB-01: Strict Host header validation (DNS-rebinding defense)
    let Some(host) = req.headers.get("host") else {
        return (
            403,
            "Forbidden",
            "application/json; charset=utf-8",
            error_json("HH-E005", "missing Host header"),
        );
    };
    if !is_valid_loopback_host(host, state.port) {
        return (
            403,
            "Forbidden",
            "application/json; charset=utf-8",
            error_json(
                "HH-E005",
                "Host header rejected: only 127.0.0.1:<port> or localhost:<port> permitted",
            ),
        );
    }

    // 2. CB-01: Strict Origin header validation when present (CSRF defense)
    if let Some(origin) = req.headers.get("origin") {
        if !is_valid_loopback_origin(origin, state.port) {
            return (
                403,
                "Forbidden",
                "application/json; charset=utf-8",
                error_json(
                    "HH-E005",
                    "Origin header rejected: only http://127.0.0.1:<port> or http://localhost:<port> permitted",
                ),
            );
        }
    }

    // 3. Method allowlist + CB-01 per-process session token on EVERY mutating request
    let method = req.method.as_str();
    match method {
        "GET" | "HEAD" => {}
        "POST" | "PUT" | "DELETE" => {
            // Constant-time (`ct_eq`) token verification prevents cross-site or timing-side-channel
            // forgery against local loopback endpoints (`X-HeyHo-Token` injected only into `/`).
            let provided = req
                .headers
                .get("x-heyho-token")
                .map(String::as_str)
                .unwrap_or("");
            if provided.is_empty() || !ct_eq(provided.as_bytes(), state.session_token.as_bytes()) {
                return (
                    403,
                    "Forbidden",
                    "application/json; charset=utf-8",
                    error_json("HH-E005", "missing or invalid X-HeyHo-Token session header"),
                );
            }
        }
        _ => {
            return (
                405,
                "Method Not Allowed",
                "application/json; charset=utf-8",
                error_json("HH-E005", "HTTP method not permitted"),
            );
        }
    }

    let clean_path = req.path.split('?').next().unwrap_or(&req.path);

    // 4. CipherGate enforcement: when gated & locked, ONLY /, /index.html, bundled UI fonts,
    //    /api/health, /api/gate/status, and /api/gate/unlock are accessible. Everything else returns 423 Locked.
    if state.is_gate_blocking() {
        let allowed_while_locked = matches!(
            (method, clean_path),
            ("GET", "/")
                | ("GET", "/index.html")
                | ("GET", "/fonts/NotoRashiHebrew-Regular.woff")
                | ("GET", "/fonts/NotoRashiHebrew-Regular.ttf")
                | ("GET", "/fonts/GveretLevin-Regular.woff")
                | ("GET", "/fonts/GveretLevin-Regular.ttf")
                | ("GET", "/fonts/Solitreo-Regular.woff")
                | ("GET", "/fonts/Solitreo-Regular.ttf")
                | ("GET", "/api/health")
                | ("GET", "/api/gate/status")
                | ("POST", "/api/gate/unlock")
        );
        if !allowed_while_locked {
            return locked_response(state);
        }
    }

    dispatch(method, &req.path, &req.body, state)
}

fn is_valid_loopback_host(host: &str, port: u16) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == format!("127.0.0.1:{port}") || h == format!("localhost:{port}")
}

fn is_valid_loopback_origin(origin: &str, port: u16) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    o == format!("http://127.0.0.1:{port}") || o == format!("http://localhost:{port}")
}

fn locked_response(state: &ServerState) -> (u16, &'static str, &'static str, Vec<u8>) {
    let status = ProjectPasswordGate::status(&state.root_dir).ok();
    let mut m = BTreeMap::new();
    m.insert("locked".into(), JsonValue::Bool(true));
    m.insert("enabled".into(), JsonValue::Bool(true));
    m.insert(
        "hint".into(),
        match status.as_ref().and_then(|s| s.hint.as_ref()) {
            Some(h) => JsonValue::String(h.clone()),
            None => JsonValue::Null,
        },
    );
    m.insert(
        "lockout_remaining_secs".into(),
        JsonValue::Number(
            status
                .as_ref()
                .map(|s| s.lockout_remaining_secs as f64)
                .unwrap_or(0.0),
        ),
    );
    m.insert("code".into(), JsonValue::String("HH-E007".into()));
    m.insert(
        "error".into(),
        JsonValue::String("Workspace is locked by CipherGate; unlock via /api/gate/unlock.".into()),
    );
    (
        423,
        "Locked",
        "application/json; charset=utf-8",
        JsonValue::Object(m).to_compact_string().into_bytes(),
    )
}

fn dispatch(
    method: &str,
    full_path: &str,
    body: &[u8],
    state: &ServerState,
) -> (u16, &'static str, &'static str, Vec<u8>) {
    let clean_path = full_path.split('?').next().unwrap_or(full_path);

    match (method, clean_path) {
        // -------------------------------------------------------------------
        // Studio UI & Health
        // -------------------------------------------------------------------
        ("GET", "/") | ("GET", "/index.html") => {
            let script_tag = format!(
                "<script>window.__HEYHO_TOKEN__=\"{}\";</script>",
                state.session_token
            );
            let rendered = if STUDIO_HTML.contains(TOKEN_MARKER) {
                STUDIO_HTML.replacen(TOKEN_MARKER, &script_tag, 1)
            } else {
                STUDIO_HTML.replacen("<head>", &format!("<head>\n{script_tag}"), 1)
            };
            (200, "OK", "text/html; charset=utf-8", rendered.into_bytes())
        }
        ("GET", "/fonts/NotoRashiHebrew-Regular.woff") => {
            (200, "OK", "font/woff", NOTO_RASHI_HEBREW_WOFF.to_vec())
        }
        ("GET", "/fonts/NotoRashiHebrew-Regular.ttf") => {
            (200, "OK", "font/ttf", NOTO_RASHI_HEBREW_TTF.to_vec())
        }
        ("GET", "/fonts/GveretLevin-Regular.woff") => {
            (200, "OK", "font/woff", GVERET_LEVIN_WOFF.to_vec())
        }
        ("GET", "/fonts/GveretLevin-Regular.ttf") => {
            (200, "OK", "font/ttf", GVERET_LEVIN_TTF.to_vec())
        }
        ("GET", "/fonts/Solitreo-Regular.woff") => (200, "OK", "font/woff", SOLITREO_WOFF.to_vec()),
        ("GET", "/fonts/Solitreo-Regular.ttf") => (200, "OK", "font/ttf", SOLITREO_TTF.to_vec()),
        ("GET", "/api/health") => {
            let gate_enabled = ProjectPasswordGate::is_enabled(&state.root_dir);
            let root_name = state
                .root_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace")
                .to_string();
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert(
                "version".into(),
                JsonValue::String(env!("CARGO_PKG_VERSION").into()),
            );
            m.insert("bind".into(), JsonValue::String("127.0.0.1".into()));
            m.insert("port".into(), JsonValue::Number(f64::from(state.port)));
            m.insert("offline".into(), JsonValue::Bool(true));
            m.insert(
                "license".into(),
                JsonValue::String(
                    "Proprietary (All Rights Reserved — Copyright (c) 2026 Yonatan Ariel Wolberg)"
                        .into(),
                ),
            );
            m.insert("root_name".into(), JsonValue::String(root_name));
            m.insert("gate_enabled".into(), JsonValue::Bool(gate_enabled));
            m.insert("locked".into(), JsonValue::Bool(state.is_gate_blocking()));
            json_ok(JsonValue::Object(m))
        }

        // -------------------------------------------------------------------
        // CipherGate Endpoints
        // -------------------------------------------------------------------
        ("GET", "/api/gate/status") => match ProjectPasswordGate::status(&state.root_dir) {
            Ok(st) => {
                let mut obj = match st.to_json() {
                    JsonValue::Object(map) => map,
                    _ => BTreeMap::new(),
                };
                let blocking = state.is_gate_blocking();
                obj.insert("locked".into(), JsonValue::Bool(blocking));
                obj.insert(
                    "session_unlocked".into(),
                    JsonValue::Bool(state.session_unlocked.load(Ordering::SeqCst)),
                );
                json_ok(JsonValue::Object(obj))
            }
            Err(e) => error_response(&e),
        },
        ("POST", "/api/gate/enable") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let password = v
                .get("password")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'password' field".into()))?;
            let hint = v.get("hint").and_then(JsonValue::as_str);
            let encrypt_at_rest = v
                .get("encrypt_at_rest")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let iterations = v
                .get("iterations")
                .and_then(JsonValue::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            let lock_now = v
                .get("lock_now")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let st = ProjectPasswordGate::enable(
                &state.root_dir,
                password,
                hint,
                encrypt_at_rest,
                iterations,
            )?;
            state.session_unlocked.store(!lock_now, Ordering::SeqCst);
            let mut obj = match st.to_json() {
                JsonValue::Object(map) => map,
                _ => BTreeMap::new(),
            };
            obj.insert("locked".into(), JsonValue::Bool(state.is_gate_blocking()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(obj).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/gate/unlock") => handle_json_status_body(body, |v| {
            reject_root_override(v)?;
            let password = v
                .get("password")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'password' field".into()))?;
            let outcome = ProjectPasswordGate::verify(&state.root_dir, password)?;
            let mut obj = match outcome.to_json() {
                JsonValue::Object(map) => map,
                _ => BTreeMap::new(),
            };
            match outcome {
                GateVerifyOutcome::Unlocked | GateVerifyOutcome::NotEnabled => {
                    state.session_unlocked.store(true, Ordering::SeqCst);
                    obj.insert("unlocked".into(), JsonValue::Bool(true));
                    obj.insert("locked".into(), JsonValue::Bool(false));
                    Ok((
                        200,
                        "OK",
                        "application/json; charset=utf-8",
                        JsonValue::Object(obj).to_compact_string().into_bytes(),
                    ))
                }
                GateVerifyOutcome::WrongPassword { .. } => {
                    obj.insert("unlocked".into(), JsonValue::Bool(false));
                    obj.insert("locked".into(), JsonValue::Bool(true));
                    Ok((
                        401,
                        "Unauthorized",
                        "application/json; charset=utf-8",
                        JsonValue::Object(obj).to_compact_string().into_bytes(),
                    ))
                }
                GateVerifyOutcome::LockedOut { .. } => {
                    obj.insert("unlocked".into(), JsonValue::Bool(false));
                    obj.insert("locked".into(), JsonValue::Bool(true));
                    Ok((
                        429,
                        "Too Many Requests",
                        "application/json; charset=utf-8",
                        JsonValue::Object(obj).to_compact_string().into_bytes(),
                    ))
                }
            }
        }),
        ("POST", "/api/gate/lock") => {
            state.session_unlocked.store(false, Ordering::SeqCst);
            let mut m = BTreeMap::new();
            m.insert(
                "enabled".into(),
                JsonValue::Bool(ProjectPasswordGate::is_enabled(&state.root_dir)),
            );
            m.insert("locked".into(), JsonValue::Bool(state.is_gate_blocking()));
            json_ok(JsonValue::Object(m))
        }
        ("POST", "/api/gate/passwd") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let cur = v
                .get("current_password")
                .or_else(|| v.get("password"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat("missing 'current_password' field".into())
                })?;
            let next = v
                .get("new_password")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'new_password' field".into()))?;
            let hint = v.get("hint").and_then(JsonValue::as_str);
            let iterations = v
                .get("iterations")
                .and_then(JsonValue::as_u64)
                .and_then(|n| u32::try_from(n).ok());
            let st =
                ProjectPasswordGate::change_password(&state.root_dir, cur, next, hint, iterations)?;
            Ok((
                "application/json; charset=utf-8",
                st.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/gate/disable") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let cur = v
                .get("password")
                .or_else(|| v.get("current_password"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'password' field".into()))?;
            ProjectPasswordGate::disable(&state.root_dir, cur)?;
            state.session_unlocked.store(false, Ordering::SeqCst);
            let mut m = BTreeMap::new();
            m.insert("enabled".into(), JsonValue::Bool(false));
            m.insert("locked".into(), JsonValue::Bool(false));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),

        // -------------------------------------------------------------------
        // Atlas Explorer (Strictly Jailed Workspace File Operations)
        // -------------------------------------------------------------------
        ("GET", "/api/tree") | ("GET", "/api/files/tree") => {
            let entries = build_project_tree_json(&state.root_dir, &state.root_dir, 0);
            let root_name = state
                .root_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("workspace")
                .to_string();
            let mut m = BTreeMap::new();
            m.insert("root_name".into(), JsonValue::String(root_name));
            m.insert("entries".into(), entries);
            json_ok(JsonValue::Object(m))
        }
        ("GET", "/api/file") => {
            let Some(rel) = parse_query_param(full_path, "path") else {
                return (
                    400,
                    "Bad Request",
                    "application/json; charset=utf-8",
                    error_json("HH-E009", "missing required query parameter 'path'"),
                );
            };
            match read_jailed_workspace_file(&state.root_dir, &rel) {
                Ok(val) => json_ok(val),
                Err(e) => error_response(&e),
            }
        }
        ("POST", "/api/files/read") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let rel = v
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'path' field".into()))?;
            let val = read_jailed_workspace_file(&state.root_dir, rel)?;
            Ok((
                "application/json; charset=utf-8",
                val.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/save") | ("POST", "/api/files/write") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let rel = v
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'path' field".into()))?;
            let content = v
                .get("content")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'content' field".into()))?;
            let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
            verify_parent_inside_jail(&state.root_dir, &target)?;
            let canon_rel = target
                .strip_prefix(&state.root_dir)
                .map_err(|_| {
                    HeyHoError::SecurityViolation("canonical target escaped workspace root".into())
                })?
                .to_string_lossy()
                .replace('\\', "/");

            // Crash-safe write via SafeLedger WalTransaction
            let mut wal = WalTransaction::begin(&state.root_dir)?;
            wal.stage_write(&canon_rel, content.as_bytes())?;
            wal.commit()?;

            let mut m = BTreeMap::new();
            m.insert("saved".into(), JsonValue::Bool(true));
            m.insert("path".into(), JsonValue::String(rel.to_string()));
            m.insert("bytes".into(), JsonValue::Number(content.len() as f64));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/mkdir") | ("POST", "/api/files/mkdir") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let rel = v
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'path' field".into()))?;
            let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
            verify_parent_inside_jail(&state.root_dir, &target)?;
            fs::create_dir_all(&target)?;
            let mut m = BTreeMap::new();
            m.insert("created".into(), JsonValue::Bool(true));
            m.insert("path".into(), JsonValue::String(rel.to_string()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/rename") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let from_rel = v
                .get("from")
                .or_else(|| v.get("old_path"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'from' path".into()))?;
            let to_rel = v
                .get("to")
                .or_else(|| v.get("new_path"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'to' path".into()))?;
            reject_symlinks_along_lexical_path(&state.root_dir, from_rel, "rename")?;
            reject_symlinks_along_lexical_path(&state.root_dir, to_rel, "rename")?;
            let src = resolve_safe_workspace_path(&state.root_dir, from_rel)?;
            let dst = resolve_safe_workspace_path(&state.root_dir, to_rel)?;
            if !src.exists() {
                return Err(HeyHoError::NotFound(format!(
                    "source path not found: {from_rel}"
                )));
            }
            verify_parent_inside_jail(&state.root_dir, &dst)?;
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&src, &dst)?;
            let mut m = BTreeMap::new();
            m.insert("renamed".into(), JsonValue::Bool(true));
            m.insert("from".into(), JsonValue::String(from_rel.to_string()));
            m.insert("to".into(), JsonValue::String(to_rel.to_string()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/delete") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let rel = v
                .get("path")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'path' field".into()))?;
            reject_symlinks_along_lexical_path(&state.root_dir, rel, "delete")?;
            let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
            if target == state.root_dir {
                return Err(HeyHoError::SecurityViolation(
                    "refusing to delete workspace root".into(),
                ));
            }
            let meta = fs::symlink_metadata(&target)
                .map_err(|_| HeyHoError::NotFound(format!("path not found: {rel}")))?;
            if meta.file_type().is_symlink() {
                return Err(HeyHoError::SecurityViolation(
                    "refusing to delete symlink target".into(),
                ));
            }
            if meta.is_dir() {
                fs::remove_dir_all(&target)?;
            } else {
                let mut wal = WalTransaction::begin(&state.root_dir)?;
                wal.stage_delete(rel)?;
                wal.commit()?;
            }
            let mut m = BTreeMap::new();
            m.insert("deleted".into(), JsonValue::Bool(true));
            m.insert("path".into(), JsonValue::String(rel.to_string()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/upload-image") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let raw_name = v
                .get("filename")
                .and_then(JsonValue::as_str)
                .unwrap_or("figure.png");
            let safe_name = sanitize_upload_filename(raw_name)?;
            let ext = Path::new(&safe_name)
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();

            let bytes: Vec<u8> =
                if let Some(b64) = v.get("content_base64").and_then(JsonValue::as_str) {
                    decode_base64(b64)?
                } else if let Some(svg_str) = v.get("svg").and_then(JsonValue::as_str) {
                    svg_str.as_bytes().to_vec()
                } else {
                    return Err(HeyHoError::InvalidFormat(
                        "missing 'content_base64' or 'svg' payload".into(),
                    ));
                };

            let final_bytes = match ext.as_str() {
                "svg" => {
                    let text = std::str::from_utf8(&bytes).map_err(|_| {
                        HeyHoError::InvalidFormat("SVG upload must be valid UTF-8".into())
                    })?;
                    let clean = sanitize_and_validate_svg(text).ok_or_else(|| {
                        HeyHoError::SecurityViolation(
                            "SVG upload failed XML well-formedness or XSS sanitization".into(),
                        )
                    })?;
                    clean.into_bytes()
                }
                "png" => {
                    if !bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
                        return Err(HeyHoError::InvalidFormat(
                            "uploaded .png does not have a valid PNG signature".into(),
                        ));
                    }
                    bytes
                }
                "jpg" | "jpeg" => {
                    if !bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
                        return Err(HeyHoError::InvalidFormat(
                            "uploaded .jpg/.jpeg does not have a valid JPEG signature".into(),
                        ));
                    }
                    bytes
                }
                _ => {
                    return Err(HeyHoError::InvalidFormat(
                        "only .png, .jpg, .jpeg, and .svg image uploads are supported".into(),
                    ))
                }
            };

            let rel = format!("assets/{safe_name}");
            let target = resolve_safe_workspace_path(&state.root_dir, &rel)?;
            verify_parent_inside_jail(&state.root_dir, &target)?;
            atomic_write_bytes(&target, &final_bytes)?;

            let alt = v
                .get("caption")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&safe_name);
            let short_cap = v
                .get("short_caption")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let md = if short_cap.trim().is_empty() {
                format!("![{alt}]({rel})")
            } else {
                format!("<!-- lof: {} -->\n![{alt}]({rel})", short_cap.trim())
            };

            let mut m = BTreeMap::new();
            m.insert("path".into(), JsonValue::String(rel));
            m.insert("bytes".into(), JsonValue::Number(final_bytes.len() as f64));
            m.insert("markdown".into(), JsonValue::String(md));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),

        // -------------------------------------------------------------------
        // PolyMorph Universal Importer (`POST /api/import`)
        // -------------------------------------------------------------------
        ("POST", "/api/import") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let doc = if let Some(rel) = v.get("path").and_then(JsonValue::as_str) {
                let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
                import_any_to_markdown(&target)?
            } else if let Some(files_arr) = v.get("files").and_then(JsonValue::as_array) {
                if files_arr.is_empty() {
                    return Err(HeyHoError::InvalidFormat(
                        "'files' array must contain at least one Scrivener bundle file".into(),
                    ));
                }
                if files_arr.len() > 4_000 {
                    return Err(HeyHoError::SecurityViolation(
                        "uploaded bundle exceeds maximum file count (4,000)".into(),
                    ));
                }
                let mut decoded: Vec<(String, Vec<u8>)> = Vec::with_capacity(files_arr.len());
                for item in files_arr {
                    let fpath = item
                        .get("path")
                        .and_then(JsonValue::as_str)
                        .ok_or_else(|| {
                            HeyHoError::InvalidFormat(
                                "each entry in 'files' requires 'path'".into(),
                            )
                        })?;
                    let raw = if let Some(b64) =
                        item.get("content_base64").and_then(JsonValue::as_str)
                    {
                        decode_base64(b64)?
                    } else if let Some(txt) = item.get("content").and_then(JsonValue::as_str) {
                        txt.as_bytes().to_vec()
                    } else {
                        return Err(HeyHoError::InvalidFormat(
                            "each entry in 'files' requires 'content_base64' or 'content'".into(),
                        ));
                    };
                    decoded.push((fpath.to_string(), raw));
                }
                let folder_name = v
                    .get("folder_name")
                    .or_else(|| v.get("filename"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("Imported Scrivener Project");
                import_scriv_folder_files(folder_name, &decoded)?
            } else {
                let filename = v
                    .get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("document.md");
                let bytes = if let Some(b64) = v.get("content_base64").and_then(JsonValue::as_str) {
                    decode_base64(b64)?
                } else if let Some(txt) = v.get("content").and_then(JsonValue::as_str) {
                    txt.as_bytes().to_vec()
                } else {
                    return Err(HeyHoError::InvalidFormat(
                        "supply either 'path', 'files', 'content_base64', or 'content'".into(),
                    ));
                };
                let fake_path = Path::new(filename);
                let fmt = detect_format(fake_path, Some(&bytes))?;
                let title = fake_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("Imported Document");
                import_bytes_to_markdown(fmt, &bytes, title)?
            };

            let mut m = BTreeMap::new();
            m.insert(
                "format".into(),
                JsonValue::String(input_format_label(doc.format).into()),
            );
            m.insert("title".into(), JsonValue::String(doc.title));
            m.insert("markdown".into(), JsonValue::String(doc.markdown));
            m.insert(
                "warnings".into(),
                JsonValue::Array(doc.warnings.into_iter().map(JsonValue::String).collect()),
            );
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/scriv/overleaf") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let direction = v
                .get("direction")
                .and_then(JsonValue::as_str)
                .unwrap_or("scriv_to_overleaf");
            let mode_raw = v.get("mode").and_then(JsonValue::as_str).unwrap_or("auto");
            let mode = ScrivOverleafMode::from_str_opt(mode_raw).ok_or_else(|| {
                HeyHoError::InvalidFormat(format!(
                    "unsupported mode '{mode_raw}'; expected auto, academic, or fiction"
                ))
            })?;
            match direction {
                "scriv_to_overleaf" => {
                    let (bytes, rep) = if let Some(files_arr) =
                        v.get("files").and_then(JsonValue::as_array)
                    {
                        if files_arr.is_empty() || files_arr.len() > 4_000 {
                            return Err(HeyHoError::InvalidFormat(
                                "files array must contain 1..=4,000 entries".into(),
                            ));
                        }
                        let mut decoded = Vec::with_capacity(files_arr.len());
                        for item in files_arr {
                            let fpath = item
                                .get("path")
                                .and_then(JsonValue::as_str)
                                .ok_or_else(|| {
                                    HeyHoError::InvalidFormat(
                                        "each entry in 'files' requires 'path'".into(),
                                    )
                                })?;
                            let raw = if let Some(b64) =
                                item.get("content_base64").and_then(JsonValue::as_str)
                            {
                                decode_base64(b64)?
                            } else if let Some(txt) =
                                item.get("content").and_then(JsonValue::as_str)
                            {
                                txt.as_bytes().to_vec()
                            } else {
                                return Err(HeyHoError::InvalidFormat(
                                    "each entry requires 'content_base64' or 'content'".into(),
                                ));
                            };
                            decoded.push((fpath.to_string(), raw));
                        }
                        scriv_files_to_overleaf_zip_bytes(&decoded, mode)?
                    } else if let Some(rel) = v.get("path").and_then(JsonValue::as_str) {
                        let abs = resolve_safe_workspace_path(&state.root_dir, rel)?;
                        let out_rel = v
                            .get("out")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("overleaf_export.zip");
                        let out_abs = resolve_safe_workspace_path(&state.root_dir, out_rel)?;
                        let rep = scriv_to_overleaf_zip(&abs, &out_abs, mode)?;
                        let bytes = fs::read(&out_abs)?;
                        (bytes, rep)
                    } else {
                        return Err(HeyHoError::InvalidFormat(
                            "supply 'files' or workspace 'path' for scriv_to_overleaf".into(),
                        ));
                    };
                    let mut m = BTreeMap::new();
                    m.insert("report".into(), rep.to_json());
                    m.insert("zip_bytes".into(), JsonValue::Number(bytes.len() as f64));
                    m.insert(
                        "overleaf_zip_base64".into(),
                        JsonValue::String(encode_base64(&bytes)),
                    );
                    Ok((
                        "application/json; charset=utf-8",
                        JsonValue::Object(m).to_compact_string().into_bytes(),
                    ))
                }
                "overleaf_to_scriv" => {
                    let rel = v.get("path").and_then(JsonValue::as_str).ok_or_else(|| {
                        HeyHoError::InvalidFormat(
                            "supply workspace 'path' to Overleaf .zip or dir".into(),
                        )
                    })?;
                    let out_rel = v
                        .get("out")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("imported_overleaf.scriv");
                    let abs = resolve_safe_workspace_path(&state.root_dir, rel)?;
                    let out_abs = resolve_safe_workspace_path(&state.root_dir, out_rel)?;
                    let rep = overleaf_to_scriv(&abs, &out_abs, mode)?;
                    let mut m = BTreeMap::new();
                    m.insert("report".into(), rep.to_json());
                    m.insert("output_path".into(), JsonValue::String(out_rel.into()));
                    Ok((
                        "application/json; charset=utf-8",
                        JsonValue::Object(m).to_compact_string().into_bytes(),
                    ))
                }
                other => Err(HeyHoError::InvalidFormat(format!(
                    "unsupported direction '{other}'; expected scriv_to_overleaf or overleaf_to_scriv"
                ))),
            }
        }),

        // -------------------------------------------------------------------
        // Multi-Format Exporters (`POST /api/export` + `/api/export/<fmt>`)
        // -------------------------------------------------------------------
        ("POST", "/api/export") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let fmt = v
                .get("format")
                .or_else(|| v.get("fmt"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'format' field".into()))?;
            export_document_payload(fmt, v, &state.root_dir)
        }),
        ("POST", "/api/export/docx") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            export_document_payload("docx", v, &state.root_dir)
        }),
        ("POST", "/api/export/odt") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            export_document_payload("odt", v, &state.root_dir)
        }),
        ("POST", "/api/export/pptx") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            export_document_payload("pptx", v, &state.root_dir)
        }),
        ("POST", "/api/export/xlsx") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            export_document_payload("xlsx", v, &state.root_dir)
        }),
        ("POST", "/api/export/epub") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            export_document_payload("epub", v, &state.root_dir)
        }),
        ("POST", "/api/export/latex") | ("POST", "/api/export/tex") => {
            handle_json_body(body, |v| {
                reject_root_override(v)?;
                export_document_payload("tex", v, &state.root_dir)
            })
        }
        ("POST", "/api/export/html") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            export_document_payload("html", v, &state.root_dir)
        }),

        // -------------------------------------------------------------------
        // Typeset Studio — 3-Source Thesis Compiler (`POST /api/thesis`: .tex/.zip/.docx + overlays)
        // -------------------------------------------------------------------
        ("POST", "/api/thesis") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let rel = v.get("path").and_then(JsonValue::as_str).unwrap_or(".");
            let src_path = if rel.trim().is_empty() || rel.trim() == "." {
                state.root_dir.clone()
            } else {
                resolve_safe_workspace_path(&state.root_dir, rel)?
            };
            let figures_dir = match v
                .get("figures_dir")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(fd) => Some(resolve_safe_workspace_path(&state.root_dir, fd)?),
                None => None,
            };
            let tables_dir = match v
                .get("tables_dir")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(td) => Some(resolve_safe_workspace_path(&state.root_dir, td)?),
                None => None,
            };

            let ext_lower = src_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase);
            let is_docx_input = src_path.is_file() && ext_lower.as_deref() == Some("docx");
            let input_kind = if src_path.is_dir() {
                "dir"
            } else {
                match ext_lower.as_deref() {
                    Some("zip") => "zip",
                    Some("tex" | "ltx") => "tex",
                    Some("docx") => "docx",
                    _ => "unknown",
                }
            };

            let mut staged_guard = None;
            let mut overlaid_figures: Vec<String> = Vec::new();
            let mut overlaid_tables: Vec<String> = Vec::new();
            let proj = if is_docx_input {
                OverleafProject::from_docx_file(&src_path)?
            } else if figures_dir.is_some() || tables_dir.is_some() {
                let staged = stage_overleaf_readonly_with_overlays(
                    &src_path,
                    figures_dir.as_deref(),
                    tables_dir.as_deref(),
                )?;
                overlaid_figures = staged.overlaid_figures.clone();
                overlaid_tables = staged.overlaid_tables.clone();
                let mut p = if input_kind == "tex" {
                    let fname = src_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("main.tex");
                    let cand = staged.stage_dir.join(fname);
                    if cand.is_file() {
                        OverleafProject::from_tex_file(&cand)?
                    } else {
                        OverleafProject::from_dir(&staged.stage_dir)?
                    }
                } else {
                    OverleafProject::from_dir(&staged.stage_dir)?
                };
                if let Some(name) = if src_path.is_dir() {
                    src_path.file_name().and_then(|n| n.to_str())
                } else if input_kind == "zip" {
                    src_path.file_stem().and_then(|n| n.to_str())
                } else {
                    src_path
                        .parent()
                        .and_then(|pr| pr.file_name())
                        .and_then(|n| n.to_str())
                } {
                    p.root_name = name.to_string();
                }
                staged_guard = Some(staged);
                p
            } else {
                load_overleaf_readonly(&src_path)?
            };

            let mode = v
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("inspect")
                .to_ascii_lowercase();

            if mode == "docx" && v.get("out_dir").is_none() {
                let base = if is_docx_input {
                    figures_dir.as_deref().unwrap_or(&state.root_dir)
                } else {
                    &state.root_dir
                };
                let opts = DocxOptions::default().with_base_dir(base);
                let bytes = compile_overleaf_to_docx(&proj, &opts)?;
                drop(staged_guard);
                return Ok((
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    bytes,
                ));
            }

            let mut m = BTreeMap::new();
            m.insert("input_kind".into(), JsonValue::String(input_kind.into()));
            m.insert(
                "root_name".into(),
                JsonValue::String(proj.root_name.clone()),
            );
            m.insert("title".into(), JsonValue::String(proj.title.clone()));
            m.insert("author".into(), JsonValue::String(proj.author.clone()));
            m.insert(
                "main_tex".into(),
                JsonValue::String(proj.main_tex_path.clone()),
            );
            m.insert(
                "included_files_count".into(),
                JsonValue::Number(proj.included_files.len() as f64),
            );
            m.insert(
                "bibliography_count".into(),
                JsonValue::Number(proj.bibliography.len() as f64),
            );
            m.insert(
                "overlaid_figures".into(),
                JsonValue::Array(
                    overlaid_figures
                        .into_iter()
                        .map(JsonValue::String)
                        .collect(),
                ),
            );
            m.insert(
                "overlaid_tables".into(),
                JsonValue::Array(overlaid_tables.into_iter().map(JsonValue::String).collect()),
            );
            let parts_json: Vec<JsonValue> = proj
                .parts
                .iter()
                .map(|p| {
                    let mut pm = BTreeMap::new();
                    pm.insert("slug".into(), JsonValue::String(p.slug.clone()));
                    pm.insert("title".into(), JsonValue::String(p.title.clone()));
                    pm.insert(
                        "kind".into(),
                        JsonValue::String(overleaf_part_kind_label(&p.kind)),
                    );
                    pm.insert(
                        "source_files".into(),
                        JsonValue::Array(
                            p.source_files
                                .iter()
                                .map(|s| JsonValue::String(s.clone()))
                                .collect(),
                        ),
                    );
                    JsonValue::Object(pm)
                })
                .collect();
            m.insert("parts".into(), JsonValue::Array(parts_json));

            if let Some(out_rel) = v
                .get("out_dir")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let out_dir = resolve_safe_workspace_path(&state.root_dir, out_rel)?;
                verify_parent_inside_jail(&state.root_dir, &out_dir)?;
                fs::create_dir_all(&out_dir)?;
                let canon_out = fs::canonicalize(&out_dir)?;
                if src_path.is_dir()
                    && fs::canonicalize(&src_path).ok().as_ref() == Some(&canon_out)
                {
                    return Err(HeyHoError::SecurityViolation(
                        "Typeset Studio is strictly read-only on source: out_dir must differ from source directory".into(),
                    ));
                }
                let mut written = Vec::new();
                let base = if is_docx_input {
                    figures_dir.as_deref().unwrap_or(&state.root_dir)
                } else {
                    &state.root_dir
                };
                let opts = DocxOptions::default().with_base_dir(base);
                let safe_stem = sanitize_upload_filename(&proj.root_name)
                    .unwrap_or_else(|_| "thesis".to_string());
                if matches!(mode.as_str(), "docx" | "all") {
                    let full_name = format!("{safe_stem}_full.docx");
                    let full_docx = safe_join(&out_dir, &full_name)?;
                    write_overleaf_docx(&proj, &full_docx, &opts)?;
                    written.push(format!("{out_rel}/{full_name}"));
                }
                if matches!(mode.as_str(), "split_docx" | "split-docx" | "all") {
                    let files = write_overleaf_split_docx(&proj, &out_dir, &opts)?;
                    for f in files {
                        if let Some(name) = f.file_name().and_then(|n| n.to_str()) {
                            written.push(format!("{out_rel}/{name}"));
                        }
                    }
                }
                if matches!(mode.as_str(), "pdf" | "native_pdf" | "all") {
                    let pdf_name = format!("{safe_stem}.pdf");
                    let pdf_out = safe_join(&out_dir, &pdf_name)?;
                    let (rep, engine_label) = if is_docx_input || mode == "native_pdf" {
                        (
                            compile_overleaf_to_native_pdf(&proj, &pdf_out)?,
                            "pure_rust_native_pdf_1_4",
                        )
                    } else {
                        let pdf_src = if let Some(ref st) = staged_guard {
                            st.stage_dir.clone()
                        } else if src_path.is_file()
                            && src_path
                                .extension()
                                .and_then(|e| e.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("tex"))
                        {
                            src_path.parent().unwrap_or(&state.root_dir).to_path_buf()
                        } else {
                            src_path.clone()
                        };
                        let (ov_f, ov_t) = if staged_guard.is_some() {
                            (None, None)
                        } else {
                            (figures_dir.as_deref(), tables_dir.as_deref())
                        };
                        match compile_overleaf_to_pdf_with_overlays(&pdf_src, &pdf_out, ov_f, ov_t)
                        {
                            Ok(r) => (r, "pdflatex_readonly_stage"),
                            Err(e) if e.to_string().contains("pdflatex") => (
                                compile_overleaf_to_native_pdf(&proj, &pdf_out)?,
                                "pure_rust_native_pdf_1_4_fallback",
                            ),
                            Err(e) => return Err(e),
                        }
                    };
                    written.push(format!("{out_rel}/{pdf_name}"));
                    let pdf_chk = inspect_pdf_bytes(&fs::read(&pdf_out)?);
                    m.insert("pdf_engine".into(), JsonValue::String(engine_label.into()));
                    m.insert(
                        "pdf_pages".into(),
                        JsonValue::Number(rep.page_count_estimate as f64),
                    );
                    m.insert(
                        "pdf_type3_fonts".into(),
                        JsonValue::Number(pdf_chk.type3_bitmap_fonts as f64),
                    );
                    m.insert("pdf_used_biber".into(), JsonValue::Bool(rep.used_biber));
                }
                m.insert(
                    "written_files".into(),
                    JsonValue::Array(written.into_iter().map(JsonValue::String).collect()),
                );
            } else {
                let md = proj.to_markdown();
                let preview: String = md.chars().take(4000).collect();
                m.insert("markdown_preview".into(), JsonValue::String(preview));
            }
            drop(staged_guard);

            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),

        // -------------------------------------------------------------------
        // GridCalc, QueryForge, VectorPlot, FlowSketch
        // -------------------------------------------------------------------
        ("POST", "/api/calc") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let csv = v.get("csv").and_then(JsonValue::as_str).unwrap_or("");
            let formula = v.get("formula").and_then(JsonValue::as_str).unwrap_or("");
            let sheet = CalcSheet::from_csv(csv);
            let res = sheet.evaluate(formula);
            let mut m = BTreeMap::new();
            m.insert("formula".into(), JsonValue::String(formula.to_string()));
            m.insert("display".into(), JsonValue::String(res.to_display_string()));
            m.insert("value".into(), res.to_json());
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/sql") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let db_rel = v
                .get("db_path")
                .or_else(|| v.get("path"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'db_path' field".into()))?;
            let sql = v
                .get("sql")
                .or_else(|| v.get("query"))
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'sql' field".into()))?;
            let db_path = resolve_safe_workspace_path(&state.root_dir, db_rel)?;
            let tbl = query_sqlite_readonly(&db_path, sql)?;
            let mut m = BTreeMap::new();
            m.insert(
                "headers".into(),
                JsonValue::Array(tbl.headers.iter().cloned().map(JsonValue::String).collect()),
            );
            m.insert(
                "rows".into(),
                JsonValue::Array(
                    tbl.rows
                        .iter()
                        .map(|r| {
                            JsonValue::Array(r.iter().cloned().map(JsonValue::String).collect())
                        })
                        .collect(),
                ),
            );
            m.insert("row_count".into(), JsonValue::Number(tbl.rows.len() as f64));
            m.insert("markdown".into(), JsonValue::String(tbl.to_markdown()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/mermaid") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let src = v.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let theme = v
                .get("theme")
                .and_then(JsonValue::as_str)
                .map(MermaidTheme::parse)
                .unwrap_or(MermaidTheme::Light);
            let svg = compile_mermaid(src, theme)?;
            let mut m = BTreeMap::new();
            m.insert("svg".into(), JsonValue::String(svg));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/annotate") => {
            let raw = match std::str::from_utf8(body) {
                Ok(s) => s,
                Err(_) => {
                    return (
                        400,
                        "Bad Request",
                        "application/json; charset=utf-8",
                        error_json("HH-E009", "request body is not valid UTF-8"),
                    )
                }
            };
            match SvgCanvas::from_json_str(raw) {
                Ok(canvas) => {
                    let mut m = BTreeMap::new();
                    m.insert("svg".into(), JsonValue::String(canvas.render_svg()));
                    json_ok(JsonValue::Object(m))
                }
                Err(e) => error_response(&e),
            }
        }
        ("POST", "/api/chart") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let csv = v.get("csv").and_then(JsonValue::as_str).unwrap_or("");
            let kind = v.get("kind").and_then(JsonValue::as_str).unwrap_or("bar");
            let title = v
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("Chart");
            let spec = chart_from_csv(csv, kind, title)?;
            let svg = render_chart(&spec)?;
            let mut m = BTreeMap::new();
            m.insert("svg".into(), JsonValue::String(svg));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),

        // -------------------------------------------------------------------
        // CiteVault (`POST /api/bib`, `/api/bibtex`, `/api/csl`)
        // -------------------------------------------------------------------
        ("POST", "/api/bib") | ("POST", "/api/bibtex") | ("POST", "/api/csl") => {
            handle_json_body(body, |v| {
                reject_root_override(v)?;
                let src = v
                    .get("source")
                    .or_else(|| v.get("bibtex"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let style_str = v.get("style").and_then(JsonValue::as_str).unwrap_or("apa7");
                let style = CitationStyle::parse(style_str);
                let (cleaned, citations) = if src.contains("TY  - ") {
                    let cits = parse_ris(src);
                    (heyho_engines::bibtex::to_bibtex(&cits), cits)
                } else {
                    let (cl, _st) = clean_mendeley_bibtex(src);
                    let cits = parse_bibtex(&cl);
                    (cl, cits)
                };
                let formatted = format_bibliography(&citations, style);
                let dups = find_duplicates(&citations);
                let in_text_sample = citations
                    .first()
                    .map(|c| format_in_text_citation(c, style, 1))
                    .unwrap_or_default();
                let csl_bundle = render_csl_bundle_json(&cleaned, style_str);

                let mut m = BTreeMap::new();
                m.insert("style".into(), JsonValue::String(style.as_str().into()));
                m.insert("count".into(), JsonValue::Number(citations.len() as f64));
                m.insert("cleaned_bibtex".into(), JsonValue::String(cleaned));
                m.insert("in_text_sample".into(), JsonValue::String(in_text_sample));
                m.insert(
                    "formatted".into(),
                    JsonValue::Array(formatted.into_iter().map(JsonValue::String).collect()),
                );
                if let Some(items) = csl_bundle.get("items") {
                    m.insert("items".into(), items.clone());
                }
                m.insert(
                    "duplicates".into(),
                    JsonValue::Array(
                        dups.into_iter()
                            .map(|d| {
                                JsonValue::String(format!("{}: {}", d.reason, d.keys.join(", ")))
                            })
                            .collect(),
                    ),
                );
                Ok((
                    "application/json; charset=utf-8",
                    JsonValue::Object(m).to_compact_string().into_bytes(),
                ))
            })
        }

        // -------------------------------------------------------------------
        // LexiGuard, ShieldScan, PressForge, RigCheck
        // -------------------------------------------------------------------
        ("POST", "/api/lint") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let text = v.get("text").and_then(JsonValue::as_str).unwrap_or("");
            let locale = v
                .get("locale")
                .and_then(JsonValue::as_str)
                .map(SpellingLocale::parse)
                .unwrap_or(SpellingLocale::EnGb);
            let cfg = LintConfig {
                locale,
                ..LintConfig::default()
            };
            let report = lint_text(text, &cfg);
            Ok((
                "application/json; charset=utf-8",
                report.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/watermark") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let text = if let Some(rel) = v
                .get("path")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
                fs::read_to_string(&target)?
            } else {
                v.get("text")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let locale = v
                .get("locale")
                .and_then(JsonValue::as_str)
                .map(SpellingLocale::parse)
                .unwrap_or(SpellingLocale::EnGb);
            let apply_directly = v
                .get("apply_rewrites")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let wm_report = scan_ai_signatures_and_watermarks(&text);
            let (humanised_text, rewrites_applied) =
                humanise_text_critic_markup(&text, locale, apply_directly);
            let style_lint = lint_text(
                &wm_report.cleaned_text,
                &LintConfig {
                    locale,
                    ..LintConfig::default()
                },
            );
            let c2pa_probe = match v
                .get("asset_path")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(ap) => {
                    let asset = resolve_safe_workspace_path(&state.root_dir, ap)?;
                    Some(probe_c2pa_file(&asset)?)
                }
                None => None,
            };

            let mut m = BTreeMap::new();
            m.insert(
                "module".into(),
                JsonValue::String("LexiGuard · 4-Layer AI Forensics & Humaniser".into()),
            );
            m.insert(
                "knowledge_baseline_date".into(),
                JsonValue::String(AI_FORENSICS_BASELINE_DATE.into()),
            );
            m.insert(
                "temporal_validity_notice".into(),
                JsonValue::String(AI_FORENSICS_TEMPORAL_NOTICE.into()),
            );
            m.insert("locale".into(), JsonValue::String(locale.as_str().into()));
            m.insert(
                "honest_disclaimer".into(),
                JsonValue::String(AI_WATERMARK_AUDIT_DISCLAIMER.into()),
            );
            m.insert("watermark_audit".into(), wm_report.to_json());
            m.insert(
                "cleaned_text".into(),
                JsonValue::String(wm_report.cleaned_text),
            );
            m.insert("humanised_text".into(), JsonValue::String(humanised_text));
            m.insert(
                "rewrites_applied".into(),
                JsonValue::Number(rewrites_applied as f64),
            );
            m.insert("style_lint".into(), style_lint.to_json());
            if let Some(c2pa) = c2pa_probe {
                m.insert("c2pa_probe".into(), c2pa.to_json());
            }
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/c2pa-probe") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let report = if let Some(rel) = v
                .get("path")
                .and_then(JsonValue::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
                probe_c2pa_file(&target)?
            } else if let Some(b64) = v
                .get("content_base64")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let filename = v
                    .get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("uploaded_asset.bin");
                let bytes = decode_base64(b64)?;
                probe_c2pa_provenance(&bytes, filename)
            } else if let Some(text) = v.get("text").and_then(JsonValue::as_str) {
                let filename = v
                    .get("filename")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("active_draft.md");
                probe_c2pa_provenance(text.as_bytes(), filename)
            } else {
                return Err(HeyHoError::InvalidFormat(
                    "supply workspace 'path', 'content_base64', or 'text' for /api/c2pa-probe"
                        .into(),
                ));
            };
            Ok((
                "application/json; charset=utf-8",
                report.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/phishing") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let text = if let Some(rel) = v.get("path").and_then(JsonValue::as_str) {
                let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
                fs::read_to_string(&target)?
            } else {
                v.get("text")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            let findings = scan_phishing_and_scam_links(&text);
            let mut m = BTreeMap::new();
            m.insert("passed".into(), JsonValue::Bool(findings.is_empty()));
            m.insert(
                "finding_count".into(),
                JsonValue::Number(findings.len() as f64),
            );
            m.insert(
                "findings".into(),
                JsonValue::Array(findings.iter().map(|f| f.to_json()).collect()),
            );
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/privacy") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let report = if let Some(rel) = v.get("path").and_then(JsonValue::as_str) {
                let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
                PrivacyPreflightScanner::new().scan_path(&target)?
            } else {
                let text = v.get("text").and_then(JsonValue::as_str).unwrap_or("");
                PrivacyPreflightScanner::new().scan_text(text, Some("studio"))
            };
            Ok((
                "application/json; charset=utf-8",
                report.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("GET", "/api/doctor") => {
            let report = crate::collect_doctor_report(&state.root_dir, false);
            json_ok(report)
        }
        ("GET", "/api/doctor/guide") => json_ok(crate::collect_doctor_install_guide()),
        ("GET", "/api/templates") => {
            if let Some(id) = parse_query_param(full_path, "id") {
                match get_template(&id) {
                    Some(tpl) => json_ok(tpl.to_json(true)),
                    None => error_response(&HeyHoError::NotFound(format!(
                        "FormCast template '{id}' not found"
                    ))),
                }
            } else {
                json_ok(templates_catalog_json())
            }
        }
        ("POST", "/api/smartart") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let layout_str = v.get("layout").and_then(JsonValue::as_str);
            let palette_str = v.get("palette").and_then(JsonValue::as_str);
            let mut spec = if let Some(outline) = v
                .get("outline")
                .or_else(|| v.get("markdown"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                parse_smartart_outline(outline)?
            } else if let Some(nodes_arr) = v.get("nodes").and_then(JsonValue::as_array) {
                let lay = layout_str
                    .map(SmartArtLayout::parse)
                    .transpose()?
                    .unwrap_or(SmartArtLayout::ChevronProcess);
                let title = v
                    .get("title")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("FlowSketch SmartArt");
                let nodes: Vec<SmartArtNode> = nodes_arr
                    .iter()
                    .filter_map(|item| {
                        let t = item.get("title").and_then(JsonValue::as_str)?;
                        let mut node = SmartArtNode::new(t);
                        if let Some(sub) = item.get("subtitle").and_then(JsonValue::as_str) {
                            if !sub.trim().is_empty() {
                                node = node.with_subtitle(sub);
                            }
                        }
                        if let Some(bs) = item.get("bullets").and_then(JsonValue::as_array) {
                            let bl: Vec<String> = bs
                                .iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect();
                            node = node.with_bullets(bl);
                        }
                        Some(node)
                    })
                    .collect();
                SmartArtSpec::new(lay, title, nodes)
            } else {
                return Err(HeyHoError::InvalidFormat(
                    "missing 'outline' (or 'markdown'/'nodes') for FlowSketch SmartArt".into(),
                ));
            };
            if let Some(l) = layout_str.filter(|s| !s.eq_ignore_ascii_case("auto")) {
                spec.layout = SmartArtLayout::parse(l)?;
            }
            if let Some(p) = palette_str {
                spec.palette = SmartArtPalette::parse(p)?;
            }
            if let Some(t) = v
                .get("title")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                spec.title = t.to_string();
            }
            let rendered = render_smartart(&spec)?;
            let include_bleed = v.get("bleed").and_then(JsonValue::as_bool).unwrap_or(false);
            let mut obj = match rendered.to_json() {
                JsonValue::Object(m) => m,
                _ => BTreeMap::new(),
            };
            if let Some(med_str) = v
                .get("medium")
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                let med = crate::parse_physical_medium(med_str)?;
                let scaled = scale_svg_for_medium(&rendered.svg, med, include_bleed)?;
                let audit = audit_svg_optical_legibility(&scaled, med);
                obj.insert("svg".into(), JsonValue::String(scaled));
                obj.insert("medium_spec".into(), med.spec().to_json());
                obj.insert("optical_audit".into(), audit.to_json());
                obj.insert("include_bleed".into(), JsonValue::Bool(include_bleed));
            }
            obj.insert(
                "latex_figure".into(),
                JsonValue::String(rendered.to_latex_figure("figures/smartart.svg")),
            );
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(obj).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/vector/scale") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let svg = v
                .get("svg")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing 'svg' field".into()))?;
            let med_str = v
                .get("medium")
                .and_then(JsonValue::as_str)
                .unwrap_or("a4_thesis");
            let include_bleed = v.get("bleed").and_then(JsonValue::as_bool).unwrap_or(false);
            let med = crate::parse_physical_medium(med_str)?;
            let scaled = scale_svg_for_medium(svg, med, include_bleed)?;
            let audit = audit_svg_optical_legibility(&scaled, med);
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("VectorPlot".into()));
            m.insert("medium".into(), JsonValue::String(med.as_str().into()));
            m.insert("include_bleed".into(), JsonValue::Bool(include_bleed));
            m.insert("spec".into(), med.spec().to_json());
            m.insert("svg".into(), JsonValue::String(scaled));
            m.insert("optical_audit".into(), audit.to_json());
            m.insert(
                "all_media".into(),
                JsonValue::Array(PHYSICAL_MEDIUM_SPECS.iter().map(|s| s.to_json()).collect()),
            );
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/pdf/info") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let bytes = if let Some(rel) = v.get("path").and_then(JsonValue::as_str) {
                let target = resolve_safe_workspace_path(&state.root_dir, rel)?;
                fs::read(&target)?
            } else if let Some(b64) = v.get("content_base64").and_then(JsonValue::as_str) {
                decode_base64(b64)?
            } else if let Some(md) = v.get("markdown").and_then(JsonValue::as_str) {
                let title = v
                    .get("title")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("Document");
                markdown_to_native_pdf_bytes(md, title)?
            } else {
                return Err(HeyHoError::InvalidFormat(
                    "supply 'path', 'content_base64', or 'markdown' for PageLens PDF info".into(),
                ));
            };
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
            let mut meta_map = BTreeMap::new();
            if let Some(t) = meta.title {
                meta_map.insert("title".into(), JsonValue::String(t));
            }
            if let Some(a) = meta.author {
                meta_map.insert("author".into(), JsonValue::String(a));
            }
            if let Some(s) = meta.subject {
                meta_map.insert("subject".into(), JsonValue::String(s));
            }
            if let Some(k) = meta.keywords {
                meta_map.insert("keywords".into(), JsonValue::String(k));
            }
            if let Some(c) = meta.creator {
                meta_map.insert("creator".into(), JsonValue::String(c));
            }
            if let Some(p) = meta.producer {
                meta_map.insert("producer".into(), JsonValue::String(p));
            }
            let mut m = BTreeMap::new();
            m.insert("module".into(), JsonValue::String("PageLens".into()));
            m.insert("page_count".into(), JsonValue::Number(page_count as f64));
            m.insert(
                "type3_bitmap_fonts".into(),
                JsonValue::Number(type3_bitmap_fonts as f64),
            );
            m.insert("bytes".into(), JsonValue::Number(bytes.len() as f64));
            m.insert("metadata".into(), JsonValue::Object(meta_map));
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
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/collab/merge") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let base = v.get("base").and_then(JsonValue::as_str).unwrap_or("");
            let ours = v.get("ours").and_then(JsonValue::as_str).unwrap_or("");
            let theirs = v.get("theirs").and_then(JsonValue::as_str).unwrap_or("");
            let ours_lbl = v
                .get("ours_label")
                .and_then(JsonValue::as_str)
                .unwrap_or("OURS");
            let theirs_lbl = v
                .get("theirs_label")
                .and_then(JsonValue::as_str)
                .unwrap_or("THEIRS");
            let res = merge_three_way_labeled(base, ours, theirs, ours_lbl, theirs_lbl);
            Ok((
                "application/json; charset=utf-8",
                res.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/audit") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let opts = DocxOptions::default().with_base_dir(&state.root_dir);
            let bytes = markdown_to_docx_bytes(md, &opts)?;
            let report = audit_docx(&bytes, Some(md));
            Ok((
                "application/json; charset=utf-8",
                report.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/omml") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let expr = v.get("latex").and_then(JsonValue::as_str).unwrap_or("");
            let display = v
                .get("display")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let omml = latex_to_omml(expr, display);
            let rev = omml_to_latex(&omml);
            let mut m = BTreeMap::new();
            m.insert("omml".into(), JsonValue::String(omml));
            m.insert("roundtrip_latex".into(), JsonValue::String(rev));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/spine") | ("POST", "/api/preflight/kdp") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let pages = v.get("pages").and_then(JsonValue::as_f64).unwrap_or(200.0) as u32;
            let (trim_w, trim_h) = match v.get("trim").and_then(JsonValue::as_str) {
                Some("5x8") => (5.0, 8.0),
                Some("5.5x8.5") => (5.5, 8.5),
                Some("8.5x11") => (8.5, 11.0),
                _ => (
                    v.get("trim_width_in")
                        .and_then(JsonValue::as_f64)
                        .unwrap_or(6.0),
                    v.get("trim_height_in")
                        .and_then(JsonValue::as_f64)
                        .unwrap_or(9.0),
                ),
            };
            let paper_str = v
                .get("paper")
                .or_else(|| v.get("stock"))
                .and_then(JsonValue::as_str)
                .unwrap_or("white");
            let vendor = v
                .get("vendor")
                .and_then(JsonValue::as_str)
                .unwrap_or("standard_pod");
            let stock = PaperStock::parse(paper_str);
            let spec = calculate_kdp_spine(pages, trim_w, trim_h, stock, 0.125)?;
            let mut obj = match spec.to_json() {
                JsonValue::Object(map) => map,
                _ => BTreeMap::new(),
            };
            obj.insert("vendor".into(), JsonValue::String(vendor.to_string()));
            obj.insert("paper".into(), JsonValue::String(paper_str.to_string()));
            obj.insert(
                "full_cover_width_in".into(),
                JsonValue::Number((spec.total_cover_width_in * 1000.0).round() / 1000.0),
            );
            obj.insert(
                "full_cover_height_in".into(),
                JsonValue::Number((spec.total_cover_height_in * 1000.0).round() / 1000.0),
            );
            obj.insert(
                "cover_width_px_300dpi".into(),
                JsonValue::Number((spec.total_cover_width_in * 300.0).round()),
            );
            obj.insert(
                "cover_height_px_300dpi".into(),
                JsonValue::Number((spec.total_cover_height_in * 300.0).round()),
            );
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(obj).to_compact_string().into_bytes(),
            ))
        }),

        // -------------------------------------------------------------------
        // ArcBoard Planning, LocalMuse Skills, Typography, i18n
        // -------------------------------------------------------------------
        ("POST", "/api/planning/paradoxes") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let ws = PlanningWorkspace::try_from_json(v)?;
            let paradoxes = ws.chronology.detect_paradoxes();
            let arr: Vec<JsonValue> = paradoxes
                .iter()
                .map(|p| {
                    let mut pm = BTreeMap::new();
                    pm.insert("kind".into(), JsonValue::String(p.kind.clone()));
                    if let Some(ref ev) = p.event_id {
                        pm.insert("event_id".into(), JsonValue::String(ev.clone()));
                    }
                    if let Some(ref ent) = p.entity_id {
                        pm.insert("entity_id".into(), JsonValue::String(ent.clone()));
                    }
                    pm.insert("message".into(), JsonValue::String(p.message.clone()));
                    JsonValue::Object(pm)
                })
                .collect();
            let mut m = BTreeMap::new();
            m.insert("paradox_count".into(), JsonValue::Number(arr.len() as f64));
            m.insert("paradoxes".into(), JsonValue::Array(arr));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("GET", "/api/skills") | ("GET", "/api/ai/skills") => {
            let suites: Vec<JsonValue> = AI_SKILL_SUITES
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
                .collect();
            let skills: Vec<JsonValue> = OFFLINE_AI_SKILLS
                .iter()
                .enumerate()
                .map(|(idx, s)| {
                    let mut m = BTreeMap::new();
                    m.insert("number".into(), JsonValue::Number((idx + 1) as f64));
                    m.insert("id".into(), JsonValue::String(s.id.into()));
                    m.insert("name".into(), JsonValue::String(s.name.into()));
                    m.insert("suite".into(), JsonValue::String(s.suite.into()));
                    m.insert("category".into(), JsonValue::String(s.category.into()));
                    m.insert(
                        "recommended_model".into(),
                        JsonValue::String("phi4-mini:q8_0".into()),
                    );
                    m.insert(
                        "enforces_number_guard".into(),
                        JsonValue::Bool(matches!(
                            s.id,
                            "zero_fabrication_gate"
                                | "citation_entailment"
                                | "plain_english"
                                | "abstract_distiller"
                                | "numeric_grounding_gate"
                        )),
                    );
                    JsonValue::Object(m)
                })
                .collect();
            let mut root = BTreeMap::new();
            root.insert("module".into(), JsonValue::String("LocalMuse".into()));
            root.insert("count".into(), JsonValue::Number(skills.len() as f64));
            root.insert("suite_count".into(), JsonValue::Number(suites.len() as f64));
            root.insert("default_routing".into(), JsonValue::String("auto".into()));
            root.insert(
                "max_prompt_tokens".into(),
                JsonValue::Number(MAX_AUTO_ROUTE_PROMPT_TOKENS as f64),
            );
            root.insert(
                "turbo_eco_quantization".into(),
                JsonValue::String("q8_0".into()),
            );
            root.insert(
                "backends".into(),
                JsonValue::Array(vec![
                    JsonValue::String(format!("mistral.rs ({DEFAULT_MISTRALRS_ENDPOINT})")),
                    JsonValue::String(format!("Ollama ({DEFAULT_OLLAMA_ENDPOINT})")),
                    JsonValue::String("Zero-LLM Deterministic Rust".into()),
                ]),
            );
            root.insert("suites".into(), JsonValue::Array(suites));
            root.insert("skills".into(), JsonValue::Array(skills));
            json_ok(JsonValue::Object(root))
        }
        ("POST", "/api/skills/route") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let prompt = v
                .get("prompt")
                .and_then(JsonValue::as_str)
                .unwrap_or("Review manuscript clarity, citations, and structure");
            let doc_text = v
                .get("manuscript")
                .or_else(|| v.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let model = v
                .get("model")
                .and_then(JsonValue::as_str)
                .unwrap_or("smollm2:1.7b-q8_0");
            let pin = v
                .get("pin")
                .or_else(|| v.get("pinned_skill"))
                .and_then(JsonValue::as_str)
                .filter(|s| !s.trim().is_empty() && !s.eq_ignore_ascii_case("auto"));
            let backend = v
                .get("backend")
                .and_then(JsonValue::as_str)
                .unwrap_or("offline");
            let custom_skills = load_custom_skills(&state.root_dir).unwrap_or_default();
            let ollama_opt = if matches!(backend, "ollama" | "auto") {
                OllamaClient::new(DEFAULT_OLLAMA_ENDPOINT, 10).ok()
            } else {
                None
            };
            let mut res = run_auto_routed_skill(
                prompt,
                doc_text,
                model,
                pin,
                &custom_skills,
                ollama_opt.as_ref(),
            )?;
            if matches!(backend, "mistralrs" | "auto") && !res.mode.starts_with("ollama_local") {
                if let Ok(mclient) = OpenAiCompatLoopbackClient::new(DEFAULT_MISTRALRS_ENDPOINT, 10)
                {
                    if let Ok(models) = mclient.list_models() {
                        let chosen = models.first().map(String::as_str).unwrap_or(model);
                        let user_msg = format!(
                            "User Request: {prompt}\n\nGrounded Offline Analysis:\n{}\n\nActive Draft:\n{}",
                            res.output.chars().take(1_600).collect::<String>(),
                            doc_text.chars().take(2_400).collect::<String>()
                        );
                        if let Ok(reply) = mclient.chat_completions(
                            chosen,
                            &user_msg,
                            Some(&res.combined_system_prompt),
                            0.2,
                            1024,
                            16.0,
                            false,
                        ) {
                            res.mode = format!("mistralrs_local:{chosen}");
                            res.output = format!("{reply}\n\n---\n\n{}", res.output);
                        }
                    }
                }
            }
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
            obj.insert(
                "turbo_eco_quantization".into(),
                JsonValue::String("q8_0".into()),
            );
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
            obj.insert("ram_estimate".into(), JsonValue::Object(rm));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(obj).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/skills/prompt") | ("POST", "/api/ai/run") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let skill_spec = resolve_skill_from_json(v)?;
            let skill_num = OFFLINE_AI_SKILLS
                .iter()
                .position(|s| s.id == skill_spec.id)
                .map(|i| i + 1)
                .unwrap_or(1);
            let text = v
                .get("manuscript")
                .or_else(|| v.get("text"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let model = v
                .get("model")
                .and_then(JsonValue::as_str)
                .unwrap_or("phi4-mini");
            let chunks = chunk_manuscript(text, 3_500);
            let run_res = run_offline_skill(skill_spec.id, text, model, None)?;
            let mut m = BTreeMap::new();
            m.insert("skill_number".into(), JsonValue::Number(skill_num as f64));
            m.insert("skill_id".into(), JsonValue::String(skill_spec.id.into()));
            m.insert(
                "skill_name".into(),
                JsonValue::String(skill_spec.name.into()),
            );
            m.insert("model".into(), JsonValue::String(model.to_string()));
            m.insert("chunk_count".into(), JsonValue::Number(chunks.len() as f64));
            m.insert(
                "system_prompt".into(),
                JsonValue::String(skill_spec.system_prompt.into()),
            );
            m.insert("mode".into(), JsonValue::String(run_res.mode));
            m.insert("output".into(), JsonValue::String(run_res.output));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/skills/guard") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let evidence = v.get("evidence").and_then(JsonValue::as_str).unwrap_or("");
            let prose = v.get("prose").and_then(JsonValue::as_str).unwrap_or("");
            let original = v.get("original").and_then(JsonValue::as_str).unwrap_or("");
            let revised = v
                .get("revised")
                .and_then(JsonValue::as_str)
                .unwrap_or(prose);

            let ev_nums = extract_numeric_tokens(evidence);
            let prose_nums = extract_numeric_tokens(prose);
            let mut verified = Vec::new();
            let mut ungrounded = Vec::new();
            for num in prose_nums {
                if ev_nums.contains(&num) {
                    if !verified.contains(&num) {
                        verified.push(num);
                    }
                } else if !ungrounded.contains(&num) {
                    ungrounded.push(num);
                }
            }
            let patch = build_critic_markup_diff(original, revised);
            let mut guard = BTreeMap::new();
            guard.insert("passed".into(), JsonValue::Bool(ungrounded.is_empty()));
            guard.insert(
                "verified_numbers".into(),
                JsonValue::Array(verified.into_iter().map(JsonValue::String).collect()),
            );
            guard.insert(
                "ungrounded_numbers".into(),
                JsonValue::Array(ungrounded.into_iter().map(JsonValue::String).collect()),
            );
            let mut root = BTreeMap::new();
            root.insert("guard".into(), JsonValue::Object(guard));
            root.insert("critic_patch".into(), JsonValue::String(patch));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(root).to_compact_string().into_bytes(),
            ))
        }),
        // -------------------------------------------------------------------
        // 37/37 Interactive Parity Routes (Narrative, Data/Science, Knowledge & Ops)
        // -------------------------------------------------------------------
        ("POST", "/api/scenescript") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_scenescript(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/fractal") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_fractal(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/castbook") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_castbook(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/prosepulse") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_prosepulse(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/dataloom") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_dataloom(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/statlens") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_statlens(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/metricboard") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_metricboard(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/labbench") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_labbench(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/nexusgraph") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_nexusgraph(v, &state.root_dir)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/memodeck") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_memodeck(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/trackboard") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_trackboard(v)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/proofseal") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_proofseal(v, &state.root_dir)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/chronodiff") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let resp = handle_chronodiff(v, &state.root_dir)?;
            Ok((
                "application/json; charset=utf-8",
                resp.to_compact_string().into_bytes(),
            ))
        }),
        ("GET", "/api/typography") => json_ok(typography_catalog_to_json()),
        ("GET", "/api/i18n") => {
            let cat = I18nCatalog::builtin();
            let loc =
                parse_query_param(full_path, "locale").unwrap_or_else(|| DEFAULT_LOCALE.into());
            json_ok(cat.locale_to_json(&loc))
        }
        ("POST", "/api/i18n") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let loc = v
                .get("locale")
                .and_then(JsonValue::as_str)
                .unwrap_or(DEFAULT_LOCALE);
            let cat = I18nCatalog::builtin();
            Ok((
                "application/json; charset=utf-8",
                cat.locale_to_json(loc).to_compact_string().into_bytes(),
            ))
        }),
        _ => (
            404,
            "Not Found",
            "application/json; charset=utf-8",
            error_json("HH-E011", "endpoint not found"),
        ),
    }
}

// ---------------------------------------------------------------------------
// 37/37 Interactive Parity Module Handlers
// ---------------------------------------------------------------------------

fn round_metric(v: f64, places: i32) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    let scale = 10f64.powi(places);
    (v * scale).round() / scale
}

fn json_num_or_zero(v: f64) -> JsonValue {
    if v.is_finite() {
        JsonValue::Number(v)
    } else {
        JsonValue::Number(0.0)
    }
}

fn handle_scenescript(v: &JsonValue) -> Result<JsonValue> {
    let src = v
        .get("source")
        .or_else(|| v.get("fountain"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let script = parse_fountain(src);
    let html_preview = export_fountain_html(&script, false);
    let markdown_export = export_fountain_markdown(&script);
    let latex_export = export_fountain_latex(&script, false);

    let elements: Vec<JsonValue> = script
        .elements
        .iter()
        .map(|el| {
            let mut em = BTreeMap::new();
            match el {
                FountainElement::SceneHeading { text, scene_number } => {
                    em.insert("kind".into(), JsonValue::String("scene_heading".into()));
                    em.insert("text".into(), JsonValue::String(text.clone()));
                    if let Some(sn) = scene_number {
                        em.insert("scene_number".into(), JsonValue::String(sn.clone()));
                    }
                }
                FountainElement::Action(t) => {
                    em.insert("kind".into(), JsonValue::String("action".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::Character { name, dual } => {
                    em.insert("kind".into(), JsonValue::String("character".into()));
                    em.insert("text".into(), JsonValue::String(name.clone()));
                    em.insert("dual".into(), JsonValue::Bool(*dual));
                }
                FountainElement::Parenthetical(t) => {
                    em.insert("kind".into(), JsonValue::String("parenthetical".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::Dialogue(t) => {
                    em.insert("kind".into(), JsonValue::String("dialogue".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::DualDialogue { left, right } => {
                    em.insert("kind".into(), JsonValue::String("dual_dialogue".into()));
                    em.insert(
                        "text".into(),
                        JsonValue::String(format!("{} / {}", left.character, right.character)),
                    );
                }
                FountainElement::Transition(t) => {
                    em.insert("kind".into(), JsonValue::String("transition".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::Centered(t) => {
                    em.insert("kind".into(), JsonValue::String("centered".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::Lyric(t) => {
                    em.insert("kind".into(), JsonValue::String("lyric".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::PageBreak => {
                    em.insert("kind".into(), JsonValue::String("page_break".into()));
                    em.insert("text".into(), JsonValue::String("===".into()));
                }
                FountainElement::Section { depth, text } => {
                    em.insert("kind".into(), JsonValue::String("section".into()));
                    em.insert("depth".into(), JsonValue::Number(f64::from(*depth)));
                    em.insert("text".into(), JsonValue::String(text.clone()));
                }
                FountainElement::Synopsis(t) => {
                    em.insert("kind".into(), JsonValue::String("synopsis".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
                FountainElement::Note(t) => {
                    em.insert("kind".into(), JsonValue::String("note".into()));
                    em.insert("text".into(), JsonValue::String(t.clone()));
                }
            }
            JsonValue::Object(em)
        })
        .collect();

    let mut obj = match script.to_json() {
        JsonValue::Object(m) => m,
        _ => BTreeMap::new(),
    };
    obj.insert("html_preview".into(), JsonValue::String(html_preview));
    obj.insert("markdown".into(), JsonValue::String(markdown_export));
    obj.insert("latex".into(), JsonValue::String(latex_export));
    obj.insert("elements".into(), JsonValue::Array(elements));
    Ok(JsonValue::Object(obj))
}

fn handle_fractal(v: &JsonValue) -> Result<JsonValue> {
    let proj_val = v.get("project").unwrap_or(v);
    let project = SnowflakeProject::from_json(proj_val)?;
    let steps: Vec<JsonValue> = project
        .step_statuses()
        .into_iter()
        .map(|s| {
            let mut sm = BTreeMap::new();
            sm.insert("step".into(), JsonValue::Number(f64::from(s.step)));
            sm.insert("title".into(), JsonValue::String(s.title.into()));
            sm.insert("completed".into(), JsonValue::Bool(s.completed));
            JsonValue::Object(sm)
        })
        .collect();
    let palette = [
        "#0072B2", "#009E73", "#E69F00", "#CC79A7", "#56B4E9", "#D55E00",
    ];
    let mut rows = project.scene_spreadsheet.clone();
    rows.sort_by_key(|r| (r.chapter, r.order));
    let corkboard_cards: Vec<JsonValue> = rows
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let draft_words = project
                .scene_drafts
                .get(&r.id)
                .map(|d| d.split_whitespace().count())
                .unwrap_or(0);
            let mut cm = BTreeMap::new();
            cm.insert(
                "id".into(),
                JsonValue::String(if r.id.is_empty() {
                    format!("scene_{}", idx + 1)
                } else {
                    r.id.clone()
                }),
            );
            cm.insert(
                "title".into(),
                JsonValue::String(format!("Ch.{} — {}", r.chapter, r.title)),
            );
            cm.insert("synopsis".into(), JsonValue::String(r.summary.clone()));
            cm.insert(
                "status".into(),
                JsonValue::String(if draft_words > 0 { "draft" } else { "outline" }.into()),
            );
            cm.insert("word_count".into(), JsonValue::Number(draft_words as f64));
            cm.insert(
                "word_target".into(),
                JsonValue::Number(r.word_target.unwrap_or(1500) as f64),
            );
            cm.insert("pov".into(), JsonValue::String(r.pov_character.clone()));
            cm.insert(
                "label_color".into(),
                JsonValue::String(palette[idx % palette.len()].into()),
            );
            JsonValue::Object(cm)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("FractalPlan".into()));
    out.insert("title".into(), JsonValue::String(project.title.clone()));
    out.insert("author".into(), JsonValue::String(project.author.clone()));
    out.insert(
        "completed_steps".into(),
        JsonValue::Number(project.completed_steps() as f64),
    );
    out.insert("total_steps".into(), JsonValue::Number(10.0));
    out.insert("steps".into(), JsonValue::Array(steps));
    out.insert(
        "compiled_markdown".into(),
        JsonValue::String(project.compile_markdown()),
    );
    out.insert("corkboard_cards".into(), JsonValue::Array(corkboard_cards));
    out.insert("project".into(), project.to_json());
    Ok(JsonValue::Object(out))
}

fn count_entity_mentions_ci(haystack_lower: &str, name: &str, aka: &str) -> usize {
    let mut terms: Vec<String> = Vec::new();
    let n_trimmed = name.trim().to_ascii_lowercase();
    if n_trimmed.len() >= 2 {
        terms.push(n_trimmed);
    }
    for a in aka.split(',') {
        let t = a.trim().to_ascii_lowercase();
        if t.len() >= 2 && !terms.iter().any(|x| x == &t) {
            terms.push(t);
        }
    }
    // Match longer phrases first and mark claimed byte spans so an alias (e.g. "Mokoena")
    // inside a full name ("Dr. Mokoena") is never double-counted.
    terms.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let h_bytes = haystack_lower.as_bytes();
    let mut claimed = vec![false; h_bytes.len()];
    let mut count = 0usize;
    for needle in &terms {
        let n_len = needle.len();
        let mut start = 0usize;
        while let Some(pos) = haystack_lower[start..].find(needle.as_str()) {
            let abs = start + pos;
            let after_idx = abs + n_len;
            let before_ok = abs == 0 || !h_bytes[abs - 1].is_ascii_alphanumeric();
            let after_ok =
                after_idx >= h_bytes.len() || !h_bytes[after_idx].is_ascii_alphanumeric();
            if before_ok && after_ok && !claimed[abs..after_idx].iter().any(|&c| c) {
                count += 1;
                for flag in &mut claimed[abs..after_idx] {
                    *flag = true;
                }
            }
            start = abs + 1;
        }
    }
    count
}

fn handle_castbook(v: &JsonValue) -> Result<JsonValue> {
    let manuscript = v
        .get("manuscript")
        .or_else(|| v.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let ms_lower = manuscript.to_ascii_lowercase();

    let project = if let Some(xml) = v.get("yw7_xml").and_then(JsonValue::as_str) {
        if !xml.trim().is_empty() {
            import_yw7_xml(xml)?
        } else {
            CastBookProject::new("Untitled CastBook", "")
        }
    } else {
        let mut cb = CastBookProject::new(
            v.get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("CastBook Story Bible"),
            v.get("author").and_then(JsonValue::as_str).unwrap_or(""),
        );
        // Support PlanningWorkspace `world_bible` / `entities` schema as well as native characters/locations/items.
        if v.get("world_bible").is_some() {
            let ws = PlanningWorkspace::try_from_json(v)?;
            for (idx, ent) in ws.world_bible.entities.into_iter().enumerate() {
                let cat = ent.category.to_ascii_lowercase();
                if cat.contains("loc") || cat.contains("place") || cat.contains("setting") {
                    cb.locations.push(LocationSheet {
                        id: if ent.id.is_empty() {
                            format!("loc_{}", idx + 1)
                        } else {
                            ent.id
                        },
                        name: ent.name,
                        aka: ent.aliases.join(", "),
                        description: ent.summary,
                        tags: Vec::new(),
                    });
                } else if cat.contains("item") || cat.contains("prop") || cat.contains("artefact") {
                    cb.items.push(ItemSheet {
                        id: if ent.id.is_empty() {
                            format!("item_{}", idx + 1)
                        } else {
                            ent.id
                        },
                        name: ent.name,
                        aka: ent.aliases.join(", "),
                        description: ent.summary,
                        tags: Vec::new(),
                    });
                } else {
                    cb.characters.push(CharacterSheet {
                        id: if ent.id.is_empty() {
                            format!("char_{}", idx + 1)
                        } else {
                            ent.id
                        },
                        name: ent.name.clone(),
                        full_name: ent.name,
                        aka: ent.aliases.join(", "),
                        description: ent.summary,
                        bio: String::new(),
                        goals: ent.attributes.get("goal").cloned().unwrap_or_default(),
                        notes: String::new(),
                        tags: vec![ent.category],
                        is_major: true,
                    });
                }
            }
        }
        if let Some(arr) = v.get("characters").and_then(JsonValue::as_array) {
            for (idx, c) in arr.iter().enumerate() {
                let name = c
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                cb.characters.push(CharacterSheet {
                    id: c
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("char_{}", idx + 1)),
                    name: name.clone(),
                    full_name: c
                        .get("full_name")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                        .unwrap_or(name),
                    aka: c
                        .get("aka")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    description: c
                        .get("description")
                        .or_else(|| c.get("role"))
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    bio: c
                        .get("bio")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    goals: c
                        .get("goals")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    notes: c
                        .get("notes")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    tags: Vec::new(),
                    is_major: c
                        .get("is_major")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(true),
                });
            }
        }
        if let Some(arr) = v.get("locations").and_then(JsonValue::as_array) {
            for (idx, l) in arr.iter().enumerate() {
                let name = l
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                cb.locations.push(LocationSheet {
                    id: l
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("loc_{}", idx + 1)),
                    name,
                    aka: l
                        .get("aka")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    description: l
                        .get("description")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    tags: Vec::new(),
                });
            }
        }
        if let Some(arr) = v.get("items").and_then(JsonValue::as_array) {
            for (idx, it) in arr.iter().enumerate() {
                let name = it
                    .get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                cb.items.push(ItemSheet {
                    id: it
                        .get("id")
                        .and_then(JsonValue::as_str)
                        .map(str::to_string)
                        .unwrap_or_else(|| format!("item_{}", idx + 1)),
                    name,
                    aka: it
                        .get("aka")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    description: it
                        .get("description")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_string(),
                    tags: Vec::new(),
                });
            }
        }
        cb
    };

    let mut total_mentions = 0usize;
    let count_entity =
        |name: &str, aka: &str| -> usize { count_entity_mentions_ci(&ms_lower, name, aka) };

    let chars_json: Vec<JsonValue> = project
        .characters
        .iter()
        .map(|c| {
            let mentions = count_entity(&c.name, &c.aka);
            total_mentions += mentions;
            let mut cm = BTreeMap::new();
            cm.insert("id".into(), JsonValue::String(c.id.clone()));
            cm.insert("name".into(), JsonValue::String(c.name.clone()));
            cm.insert("aka".into(), JsonValue::String(c.aka.clone()));
            cm.insert(
                "description".into(),
                JsonValue::String(c.description.clone()),
            );
            cm.insert("goals".into(), JsonValue::String(c.goals.clone()));
            cm.insert("is_major".into(), JsonValue::Bool(c.is_major));
            cm.insert("mentions".into(), JsonValue::Number(mentions as f64));
            JsonValue::Object(cm)
        })
        .collect();

    let locs_json: Vec<JsonValue> = project
        .locations
        .iter()
        .map(|l| {
            let mentions = count_entity(&l.name, &l.aka);
            total_mentions += mentions;
            let mut lm = BTreeMap::new();
            lm.insert("id".into(), JsonValue::String(l.id.clone()));
            lm.insert("name".into(), JsonValue::String(l.name.clone()));
            lm.insert("aka".into(), JsonValue::String(l.aka.clone()));
            lm.insert(
                "description".into(),
                JsonValue::String(l.description.clone()),
            );
            lm.insert("mentions".into(), JsonValue::Number(mentions as f64));
            JsonValue::Object(lm)
        })
        .collect();

    let items_json: Vec<JsonValue> = project
        .items
        .iter()
        .map(|it| {
            let mentions = count_entity(&it.name, &it.aka);
            total_mentions += mentions;
            let mut im = BTreeMap::new();
            im.insert("id".into(), JsonValue::String(it.id.clone()));
            im.insert("name".into(), JsonValue::String(it.name.clone()));
            im.insert("aka".into(), JsonValue::String(it.aka.clone()));
            im.insert(
                "description".into(),
                JsonValue::String(it.description.clone()),
            );
            im.insert("mentions".into(), JsonValue::Number(mentions as f64));
            JsonValue::Object(im)
        })
        .collect();

    let yw7_xml = export_yw7_xml(&project)?;
    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("CastBook".into()));
    out.insert("title".into(), JsonValue::String(project.title.clone()));
    out.insert(
        "character_count".into(),
        JsonValue::Number(chars_json.len() as f64),
    );
    out.insert(
        "location_count".into(),
        JsonValue::Number(locs_json.len() as f64),
    );
    out.insert(
        "item_count".into(),
        JsonValue::Number(items_json.len() as f64),
    );
    out.insert(
        "total_mentions".into(),
        JsonValue::Number(total_mentions as f64),
    );
    out.insert("characters".into(), JsonValue::Array(chars_json));
    out.insert("locations".into(), JsonValue::Array(locs_json));
    out.insert("items".into(), JsonValue::Array(items_json));
    out.insert("yw7_xml".into(), JsonValue::String(yw7_xml));
    Ok(JsonValue::Object(out))
}

fn render_prosepulse_svg(points: &[heyho_core::snowflake::ChapterPacingPoint]) -> Result<String> {
    let w = 640.0f64;
    let h = 230.0f64;
    let pad_l = 48.0;
    let pad_r = 22.0;
    let pad_t = 34.0;
    let pad_b = 46.0;
    let plot_w = w - pad_l - pad_r;
    let plot_h = h - pad_t - pad_b;

    let mut svg = String::with_capacity(2048);
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {w} {h}\" width=\"{w}\" height=\"{h}\" role=\"img\" aria-label=\"ProsePulse Pacing Curve\">\n"
    ));
    svg.push_str(&format!(
        "  <rect x=\"0\" y=\"0\" width=\"{w}\" height=\"{h}\" rx=\"6\" fill=\"#f8fafc\" stroke=\"#d5dce4\"/>\n"
    ));
    svg.push_str(
        "  <text x=\"16\" y=\"22\" font-family=\"system-ui,sans-serif\" font-size=\"12\" font-weight=\"700\" fill=\"#1c2430\">ProsePulse Chapter Pacing &amp; Dialogue Telemetry</text>\n",
    );
    // Horizontal gridlines (0, 50, 100)
    for pct in [0u32, 50, 100] {
        let y = pad_t + plot_h * (1.0 - f64::from(pct) / 100.0);
        svg.push_str(&format!(
            "  <line x1=\"{pad_l:.1}\" y1=\"{y:.1}\" x2=\"{:.1}\" y2=\"{y:.1}\" stroke=\"#e2e8f0\" stroke-dasharray=\"3,3\"/>\n",
            pad_l + plot_w
        ));
        svg.push_str(&format!(
            "  <text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\" font-family=\"system-ui,sans-serif\" font-size=\"10\" fill=\"#5a6778\">{pct}</text>\n",
            pad_l - 6.0,
            y + 3.5
        ));
    }

    let n = points.len();
    if n > 0 {
        let mut pace_pts = Vec::with_capacity(n);
        let mut dial_pts = Vec::with_capacity(n);
        for (i, pt) in points.iter().enumerate() {
            let x = if n == 1 {
                pad_l + plot_w / 2.0
            } else {
                pad_l + (plot_w * i as f64) / ((n - 1) as f64)
            };
            let pace_y = pad_t + plot_h * (1.0 - pt.action_pace_score.clamp(0.0, 100.0) / 100.0);
            let dial_y =
                pad_t + plot_h * (1.0 - (pt.dialogue_ratio * 100.0).clamp(0.0, 100.0) / 100.0);
            pace_pts.push((x, pace_y, pt.action_pace_score, &pt.chapter_title));
            dial_pts.push((x, dial_y, pt.dialogue_ratio * 100.0));
        }

        if n > 1 {
            let pace_poly: String = pace_pts
                .iter()
                .map(|(x, y, _, _)| format!("{x:.1},{y:.1}"))
                .collect::<Vec<_>>()
                .join(" ");
            let dial_poly: String = dial_pts
                .iter()
                .map(|(x, y, _)| format!("{x:.1},{y:.1}"))
                .collect::<Vec<_>>()
                .join(" ");
            svg.push_str(&format!(
                "  <polyline fill=\"none\" stroke=\"#0072B2\" stroke-width=\"2.4\" points=\"{pace_poly}\"/>\n"
            ));
            svg.push_str(&format!(
                "  <polyline fill=\"none\" stroke=\"#009E73\" stroke-width=\"2.0\" stroke-dasharray=\"5,3\" points=\"{dial_poly}\"/>\n"
            ));
        }
        for ((x, py, score, title), (_, dy, dpct)) in pace_pts.iter().zip(dial_pts.iter()) {
            let short_lbl: String = title.chars().take(14).collect();
            svg.push_str(&format!(
                "  <circle cx=\"{x:.1}\" cy=\"{py:.1}\" r=\"4.5\" fill=\"#0072B2\" stroke=\"#ffffff\" stroke-width=\"1.5\"><title>{}: Pace {:.1}</title></circle>\n",
                xml_escape(title),
                score
            ));
            svg.push_str(&format!(
                "  <circle cx=\"{x:.1}\" cy=\"{dy:.1}\" r=\"3.5\" fill=\"#009E73\" stroke=\"#ffffff\" stroke-width=\"1.2\"><title>{}: Dialogue {:.1}%</title></circle>\n",
                xml_escape(title),
                dpct
            ));
            svg.push_str(&format!(
                "  <text x=\"{x:.1}\" y=\"{:.1}\" text-anchor=\"middle\" font-family=\"system-ui,sans-serif\" font-size=\"9.5\" fill=\"#334155\">{}</text>\n",
                pad_t + plot_h + 16.0,
                xml_escape(&short_lbl)
            ));
        }
    }

    // Legend
    svg.push_str(&format!(
        "  <rect x=\"{:.1}\" y=\"12\" width=\"10\" height=\"10\" rx=\"2\" fill=\"#0072B2\"/>\n",
        w - 220.0
    ));
    svg.push_str(&format!(
        "  <text x=\"{:.1}\" y=\"21\" font-family=\"system-ui,sans-serif\" font-size=\"10\" fill=\"#1c2430\">Action Pace</text>\n",
        w - 205.0
    ));
    svg.push_str(&format!(
        "  <rect x=\"{:.1}\" y=\"12\" width=\"10\" height=\"10\" rx=\"2\" fill=\"#009E73\"/>\n",
        w - 122.0
    ));
    svg.push_str(&format!(
        "  <text x=\"{:.1}\" y=\"21\" font-family=\"system-ui,sans-serif\" font-size=\"10\" fill=\"#1c2430\">Dialogue %</text>\n",
        w - 107.0
    ));
    svg.push_str("</svg>");
    validate_well_formed_xml(&svg)?;
    Ok(svg)
}

fn handle_prosepulse(v: &JsonValue) -> Result<JsonValue> {
    let text = v
        .get("text")
        .or_else(|| v.get("markdown"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let rep = analyze_prose_pulse(text);
    let svg = render_prosepulse_svg(&rep.pacing_curve)?;
    let avg_dialogue = if rep.pacing_curve.is_empty() {
        0.0
    } else {
        rep.pacing_curve
            .iter()
            .map(|p| p.dialogue_ratio)
            .sum::<f64>()
            / rep.pacing_curve.len() as f64
    };

    let mut dist = BTreeMap::new();
    dist.insert(
        "short_1_to_10".into(),
        JsonValue::Number(rep.sentence_distribution.short_1_to_10 as f64),
    );
    dist.insert(
        "medium_11_to_20".into(),
        JsonValue::Number(rep.sentence_distribution.medium_11_to_20 as f64),
    );
    dist.insert(
        "long_21_to_35".into(),
        JsonValue::Number(rep.sentence_distribution.long_21_to_35 as f64),
    );
    dist.insert(
        "wall_over_35".into(),
        JsonValue::Number(rep.sentence_distribution.wall_over_35 as f64),
    );
    dist.insert(
        "min_words".into(),
        JsonValue::Number(rep.sentence_distribution.min_words as f64),
    );
    dist.insert(
        "max_words".into(),
        JsonValue::Number(rep.sentence_distribution.max_words as f64),
    );

    let pacing: Vec<JsonValue> = rep
        .pacing_curve
        .iter()
        .map(|p| {
            let mut pm = BTreeMap::new();
            pm.insert(
                "chapter_title".into(),
                JsonValue::String(p.chapter_title.clone()),
            );
            pm.insert("word_count".into(), JsonValue::Number(p.word_count as f64));
            pm.insert(
                "sentence_count".into(),
                JsonValue::Number(p.sentence_count as f64),
            );
            pm.insert(
                "mean_sentence_length".into(),
                JsonValue::Number(round_metric(p.mean_sentence_length, 2)),
            );
            pm.insert(
                "dialogue_ratio".into(),
                JsonValue::Number(round_metric(p.dialogue_ratio, 4)),
            );
            pm.insert(
                "action_pace_score".into(),
                JsonValue::Number(round_metric(p.action_pace_score, 1)),
            );
            pm.insert(
                "flesch_reading_ease".into(),
                JsonValue::Number(round_metric(p.flesch_reading_ease, 1)),
            );
            JsonValue::Object(pm)
        })
        .collect();

    let ngrams: Vec<JsonValue> = rep
        .top_repeated_ngrams
        .iter()
        .take(12)
        .map(|ng| {
            let mut nm = BTreeMap::new();
            nm.insert("ngram".into(), JsonValue::String(ng.ngram.clone()));
            nm.insert("n".into(), JsonValue::Number(ng.n as f64));
            nm.insert("count".into(), JsonValue::Number(ng.count as f64));
            JsonValue::Object(nm)
        })
        .collect();

    let mut m = BTreeMap::new();
    m.insert("module".into(), JsonValue::String("ProsePulse".into()));
    m.insert(
        "word_count".into(),
        JsonValue::Number(rep.word_count as f64),
    );
    m.insert(
        "sentence_count".into(),
        JsonValue::Number(rep.sentence_count as f64),
    );
    m.insert(
        "flesch_reading_ease".into(),
        JsonValue::Number(round_metric(rep.flesch_reading_ease, 2)),
    );
    m.insert(
        "flesch_kincaid_grade".into(),
        JsonValue::Number(round_metric(rep.flesch_kincaid_grade, 2)),
    );
    m.insert(
        "gunning_fog".into(),
        JsonValue::Number(round_metric(rep.gunning_fog, 2)),
    );
    m.insert(
        "smog_grade".into(),
        JsonValue::Number(round_metric(rep.smog_grade, 2)),
    );
    m.insert(
        "coleman_liau_index".into(),
        JsonValue::Number(round_metric(rep.coleman_liau_index, 2)),
    );
    m.insert(
        "automated_readability_index".into(),
        JsonValue::Number(round_metric(rep.automated_readability_index, 2)),
    );
    m.insert(
        "mean_sentence_length".into(),
        JsonValue::Number(round_metric(rep.mean_sentence_length, 2)),
    );
    m.insert(
        "median_sentence_length".into(),
        JsonValue::Number(round_metric(rep.median_sentence_length, 2)),
    );
    m.insert(
        "burstiness".into(),
        JsonValue::Number(round_metric(rep.burstiness, 3)),
    );
    m.insert(
        "dialogue_ratio".into(),
        JsonValue::Number(round_metric(avg_dialogue, 4)),
    );
    m.insert(
        "passive_sentence_count".into(),
        JsonValue::Number(rep.passive_sentence_count as f64),
    );
    m.insert(
        "passive_voice_density".into(),
        JsonValue::Number(round_metric(rep.passive_voice_density, 4)),
    );
    m.insert(
        "nominalisation_count".into(),
        JsonValue::Number(rep.nominalisation_count as f64),
    );
    m.insert(
        "nominalisation_per_1000_words".into(),
        JsonValue::Number(round_metric(rep.nominalisation_per_1000_words, 2)),
    );
    m.insert("sentence_distribution".into(), JsonValue::Object(dist));
    m.insert("top_repeated_ngrams".into(), JsonValue::Array(ngrams));
    m.insert("pacing_curve".into(), JsonValue::Array(pacing));
    m.insert("pacing_svg".into(), JsonValue::String(svg));
    Ok(JsonValue::Object(m))
}

fn parse_cell_literal(raw: &str) -> CellValue {
    let t = raw.trim();
    if t.is_empty() {
        return CellValue::Null;
    }
    if let Ok(i) = t.parse::<i64>() {
        return CellValue::Int(i);
    }
    if let Ok(f) = t.parse::<f64>() {
        if f.is_finite() {
            return CellValue::Float(f);
        }
    }
    if t.eq_ignore_ascii_case("true") {
        return CellValue::Bool(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return CellValue::Bool(false);
    }
    CellValue::Text(t.to_string())
}

fn handle_dataloom(v: &JsonValue) -> Result<JsonValue> {
    let csv = v.get("csv").and_then(JsonValue::as_str).unwrap_or("");
    let table = DataTable::from_csv(csv)?;
    let pipeline = if let Some(recipe_str) = v.get("recipe_json").and_then(JsonValue::as_str) {
        if !recipe_str.trim().is_empty() {
            EtlPipeline::from_json(recipe_str)?
        } else {
            EtlPipeline::new("DataLoom Studio", Vec::new())
        }
    } else if v.get("steps").and_then(JsonValue::as_array).is_some() {
        let mut recipe_obj = BTreeMap::new();
        recipe_obj.insert(
            "name".into(),
            JsonValue::String(
                v.get("name")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("DataLoom Studio")
                    .into(),
            ),
        );
        if let Some(steps) = v.get("steps") {
            recipe_obj.insert("steps".into(), steps.clone());
        }
        EtlPipeline::from_json(&JsonValue::Object(recipe_obj).to_compact_string())?
    } else {
        let action = v
            .get("action")
            .and_then(JsonValue::as_str)
            .unwrap_or("none")
            .trim()
            .to_ascii_lowercase();
        let mut steps = Vec::new();
        match action.as_str() {
            "filter" => {
                let column = v
                    .get("column")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string();
                let op = FilterOp::parse(v.get("op").and_then(JsonValue::as_str).unwrap_or("gt"))?;
                let val = match v.get("value") {
                    Some(JsonValue::Number(n)) => CellValue::Float(*n),
                    Some(JsonValue::Bool(b)) => CellValue::Bool(*b),
                    Some(JsonValue::String(s)) => parse_cell_literal(s),
                    _ => CellValue::Null,
                };
                steps.push(EtlStep::Filter {
                    column,
                    op,
                    value: val,
                });
            }
            "mutate" => {
                let new_column = v
                    .get("new_column")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("Derived")
                    .to_string();
                let expression = v
                    .get("expression")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("0")
                    .to_string();
                steps.push(EtlStep::Mutate {
                    new_column,
                    expression,
                });
            }
            "aggregate" | "group_aggregate" => {
                let group_col = v
                    .get("group_by")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let value_col = v
                    .get("value_col")
                    .or_else(|| v.get("column"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let agg = AggOp::parse(v.get("agg").and_then(JsonValue::as_str).unwrap_or("mean"))?;
                let alias = format!("{}_{}", agg.as_str(), value_col);
                let group_by: Vec<String> = group_col
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                steps.push(EtlStep::GroupAggregate {
                    group_by,
                    aggregations: vec![AggSpec {
                        column: value_col,
                        op: agg,
                        alias,
                    }],
                });
            }
            "pivot" => {
                let index_col = v
                    .get("index_col")
                    .or_else(|| v.get("group_by"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let pivot_col = v
                    .get("pivot_col")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let value_col = v
                    .get("value_col")
                    .or_else(|| v.get("column"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let agg = AggOp::parse(v.get("agg").and_then(JsonValue::as_str).unwrap_or("mean"))?;
                let index_cols: Vec<String> = index_col
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect();
                steps.push(EtlStep::Pivot {
                    index_cols,
                    pivot_col,
                    value_col,
                    agg,
                });
            }
            "sort" => {
                let column = v
                    .get("column")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let descending = v
                    .get("descending")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(true);
                steps.push(EtlStep::Sort {
                    by: vec![SortKey { column, descending }],
                });
            }
            "deduplicate" => {
                steps.push(EtlStep::Deduplicate { subset: None });
            }
            "drop_na" => {
                steps.push(EtlStep::DropNa { columns: None });
            }
            _ => {}
        }
        EtlPipeline::new("DataLoom Studio", steps)
    };

    let rep = pipeline.execute(&table)?;
    let csv_tbl = rep.result.to_csv_table();
    let audit_steps: Vec<JsonValue> = rep
        .steps
        .iter()
        .map(|s| {
            let mut sm = BTreeMap::new();
            sm.insert("step_index".into(), JsonValue::Number(s.step_index as f64));
            sm.insert("step_kind".into(), JsonValue::String(s.step_kind.clone()));
            sm.insert(
                "description".into(),
                JsonValue::String(s.description.clone()),
            );
            sm.insert("rows_in".into(), JsonValue::Number(s.rows_in as f64));
            sm.insert("rows_out".into(), JsonValue::Number(s.rows_out as f64));
            sm.insert("cols_in".into(), JsonValue::Number(s.cols_in as f64));
            sm.insert("cols_out".into(), JsonValue::Number(s.cols_out as f64));
            sm.insert("rows_delta".into(), JsonValue::Number(s.rows_delta as f64));
            sm.insert(
                "sha256_after".into(),
                JsonValue::String(s.sha256_after.clone()),
            );
            JsonValue::Object(sm)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("DataLoom".into()));
    out.insert("pipeline_name".into(), JsonValue::String(rep.pipeline_name));
    out.insert(
        "input_rows".into(),
        JsonValue::Number(rep.input_rows as f64),
    );
    out.insert(
        "input_cols".into(),
        JsonValue::Number(rep.input_cols as f64),
    );
    out.insert(
        "output_rows".into(),
        JsonValue::Number(rep.output_rows as f64),
    );
    out.insert(
        "output_cols".into(),
        JsonValue::Number(rep.output_cols as f64),
    );
    out.insert("input_sha256".into(), JsonValue::String(rep.input_sha256));
    out.insert("output_sha256".into(), JsonValue::String(rep.output_sha256));
    out.insert("steps".into(), JsonValue::Array(audit_steps));
    out.insert("csv".into(), JsonValue::String(rep.result.to_csv()));
    out.insert("markdown".into(), JsonValue::String(csv_tbl.to_markdown()));
    out.insert(
        "headers".into(),
        JsonValue::Array(csv_tbl.headers.into_iter().map(JsonValue::String).collect()),
    );
    out.insert(
        "rows".into(),
        JsonValue::Array(
            csv_tbl
                .rows
                .into_iter()
                .map(|r| JsonValue::Array(r.into_iter().map(JsonValue::String).collect()))
                .collect(),
        ),
    );
    out.insert("recipe_json".into(), JsonValue::String(pipeline.to_json()));
    Ok(JsonValue::Object(out))
}

fn parse_f64_series(val: Option<&JsonValue>) -> Result<Vec<f64>> {
    match val {
        Some(JsonValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(n) = item.as_f64() {
                    out.push(n);
                } else if let Some(s) = item.as_str() {
                    let parsed = s.trim().parse::<f64>().map_err(|_| {
                        HeyHoError::InvalidFormat(format!("invalid numeric value '{s}'"))
                    })?;
                    out.push(parsed);
                }
            }
            Ok(out)
        }
        Some(JsonValue::String(s)) => {
            let mut out = Vec::new();
            for tok in s.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                let parsed = t.parse::<f64>().map_err(|_| {
                    HeyHoError::InvalidFormat(format!("invalid numeric token '{t}'"))
                })?;
                out.push(parsed);
            }
            Ok(out)
        }
        _ => Ok(Vec::new()),
    }
}

fn fmt_p_value(p: f64) -> String {
    if !p.is_finite() {
        return "NaN".into();
    }
    if p > 0.0 && p < 0.0001 {
        format!("{p:.3e}")
    } else {
        format!("{p:.6}")
    }
}

fn handle_statlens(v: &JsonValue) -> Result<JsonValue> {
    let test = v
        .get("test")
        .and_then(JsonValue::as_str)
        .unwrap_or("descriptive")
        .trim()
        .to_ascii_lowercase();
    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("StatLens".into()));
    out.insert("test".into(), JsonValue::String(test.clone()));

    match test.as_str() {
        "descriptive" | "summary" => {
            let x = parse_f64_series(v.get("x").or_else(|| v.get("data")))?;
            let ds = descriptive_stats(&x)?;
            out.insert("n".into(), JsonValue::Number(ds.n as f64));
            out.insert("mean".into(), json_num_or_zero(round_metric(ds.mean, 6)));
            out.insert(
                "median".into(),
                json_num_or_zero(round_metric(ds.median, 6)),
            );
            out.insert("std".into(), json_num_or_zero(round_metric(ds.std, 6)));
            out.insert(
                "variance".into(),
                json_num_or_zero(round_metric(ds.variance, 6)),
            );
            out.insert("min".into(), json_num_or_zero(round_metric(ds.min, 6)));
            out.insert("max".into(), json_num_or_zero(round_metric(ds.max, 6)));
            out.insert("q1".into(), json_num_or_zero(round_metric(ds.q1, 6)));
            out.insert("q3".into(), json_num_or_zero(round_metric(ds.q3, 6)));
            out.insert("iqr".into(), json_num_or_zero(round_metric(ds.iqr, 6)));
            out.insert(
                "skewness".into(),
                json_num_or_zero(round_metric(ds.skewness, 6)),
            );
            out.insert(
                "kurtosis".into(),
                json_num_or_zero(round_metric(ds.kurtosis, 6)),
            );
            out.insert(
                "markdown".into(),
                JsonValue::String(format!(
                    "| Metric | Value |\n|---|---|\n| n | {} |\n| Mean | {:.4} |\n| Median | {:.4} |\n| SD | {:.4} |\n| IQR | {:.4} ({:.4}–{:.4}) |\n| Min / Max | {:.4} / {:.4} |",
                    ds.n, ds.mean, ds.median, ds.std, ds.iqr, ds.q1, ds.q3, ds.min, ds.max
                )),
            );
        }
        "welch" | "welch_t" | "t_test" => {
            let x = parse_f64_series(v.get("x"))?;
            let y = parse_f64_series(v.get("y"))?;
            let r = welch_t_test(&x, &y)?;
            out.insert("t_stat".into(), json_num_or_zero(round_metric(r.t_stat, 6)));
            out.insert("df".into(), json_num_or_zero(round_metric(r.df, 4)));
            out.insert("p_value".into(), json_num_or_zero(r.p_value));
            out.insert(
                "mean_diff".into(),
                json_num_or_zero(round_metric(r.mean_diff, 6)),
            );
            out.insert(
                "std_error".into(),
                json_num_or_zero(round_metric(r.std_error, 6)),
            );
            out.insert(
                "cohens_d".into(),
                json_num_or_zero(round_metric(r.cohens_d, 6)),
            );
            out.insert(
                "markdown".into(),
                JsonValue::String(format!(
                    "| Welch's t-Test | Value |\n|---|---|\n| t | {:.4} |\n| df | {:.2} |\n| p-value | {} |\n| Mean Diff | {:.4} |\n| Cohen's d | {:.4} |",
                    r.t_stat, r.df, fmt_p_value(r.p_value), r.mean_diff, r.cohens_d
                )),
            );
        }
        "pearson" | "correlation" => {
            let x = parse_f64_series(v.get("x"))?;
            let y = parse_f64_series(v.get("y"))?;
            let r = pearson_correlation(&x, &y)?;
            out.insert("n".into(), JsonValue::Number(r.n as f64));
            out.insert("r".into(), json_num_or_zero(round_metric(r.coefficient, 6)));
            out.insert("t_stat".into(), json_num_or_zero(round_metric(r.t_stat, 6)));
            out.insert("df".into(), json_num_or_zero(round_metric(r.df, 4)));
            out.insert("p_value".into(), json_num_or_zero(r.p_value));
            out.insert(
                "markdown".into(),
                JsonValue::String(format!(
                    "| Pearson Correlation | Value |\n|---|---|\n| n | {} |\n| r | {:.4} |\n| t | {:.4} |\n| df | {:.0} |\n| p-value | {} |",
                    r.n, r.coefficient, r.t_stat, r.df, fmt_p_value(r.p_value)
                )),
            );
        }
        "ols" | "regression" => {
            let x = parse_f64_series(v.get("x"))?;
            let y = parse_f64_series(v.get("y"))?;
            let r = ols_simple(&x, &y)?;
            let intercept = r.coefficients.first().copied().unwrap_or(0.0);
            let slope = r.coefficients.get(1).copied().unwrap_or(0.0);
            out.insert(
                "intercept".into(),
                json_num_or_zero(round_metric(intercept, 6)),
            );
            out.insert("slope".into(), json_num_or_zero(round_metric(slope, 6)));
            out.insert(
                "coefficients".into(),
                JsonValue::Array(
                    r.coefficients
                        .iter()
                        .map(|&c| json_num_or_zero(round_metric(c, 6)))
                        .collect(),
                ),
            );
            out.insert(
                "p_values".into(),
                JsonValue::Array(r.p_values.iter().map(|&p| json_num_or_zero(p)).collect()),
            );
            out.insert(
                "r_squared".into(),
                json_num_or_zero(round_metric(r.r_squared, 6)),
            );
            out.insert(
                "adj_r_squared".into(),
                json_num_or_zero(round_metric(r.adj_r_squared, 6)),
            );
            out.insert(
                "residual_std_error".into(),
                json_num_or_zero(round_metric(r.residual_std_error, 6)),
            );
            if let Some(f) = r.f_stat {
                out.insert("f_stat".into(), json_num_or_zero(round_metric(f, 6)));
            }
            if let Some(fp) = r.f_p_value {
                out.insert("f_p_value".into(), json_num_or_zero(fp));
            }
            out.insert(
                "markdown".into(),
                JsonValue::String(format!(
                    "| OLS Regression | Value |\n|---|---|\n| Equation | y = {:.4} + {:.4}x |\n| R² | {:.4} |\n| Adjusted R² | {:.4} |\n| Residual SE | {:.4} |\n| F-stat p-value | {} |",
                    intercept,
                    slope,
                    r.r_squared,
                    r.adj_r_squared,
                    r.residual_std_error,
                    fmt_p_value(r.f_p_value.unwrap_or(1.0))
                )),
            );
        }
        "anova" | "one_way_anova" => {
            let mut owned_groups: Vec<Vec<f64>> = Vec::new();
            if let Some(arr) = v.get("groups").and_then(JsonValue::as_array) {
                for g in arr {
                    owned_groups.push(parse_f64_series(Some(g))?);
                }
            } else if let Some(s) = v.get("groups").and_then(JsonValue::as_str) {
                for line in s.lines() {
                    if !line.trim().is_empty() {
                        owned_groups.push(parse_f64_series(Some(&JsonValue::String(line.into())))?);
                    }
                }
            }
            let refs: Vec<&[f64]> = owned_groups.iter().map(Vec::as_slice).collect();
            let r = one_way_anova(&refs)?;
            out.insert("f_stat".into(), json_num_or_zero(round_metric(r.f_stat, 6)));
            out.insert("df_between".into(), json_num_or_zero(r.df_between));
            out.insert("df_within".into(), json_num_or_zero(r.df_within));
            out.insert("p_value".into(), json_num_or_zero(r.p_value));
            out.insert(
                "eta_squared".into(),
                json_num_or_zero(round_metric(r.eta_squared, 6)),
            );
            out.insert(
                "markdown".into(),
                JsonValue::String(format!(
                    "| One-Way ANOVA | Value |\n|---|---|\n| F({}, {}) | {:.4} |\n| p-value | {} |\n| Eta² | {:.4} |",
                    r.df_between as u64, r.df_within as u64, r.f_stat, fmt_p_value(r.p_value), r.eta_squared
                )),
            );
        }
        other => {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported StatLens test '{other}' (expected descriptive, welch_t, pearson, ols, or anova)"
            )));
        }
    }
    Ok(JsonValue::Object(out))
}

fn handle_metricboard(v: &JsonValue) -> Result<JsonValue> {
    let md = v
        .get("markdown")
        .or_else(|| v.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let csv = v.get("csv").and_then(JsonValue::as_str).unwrap_or("");
    let title = v
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("Hey-Ho Live Manuscript & Data KPI Scorecard");

    let pulse = analyze_prose_pulse(md);
    let lint = lint_text(md, &LintConfig::default());

    let headings = md
        .lines()
        .filter(|l| l.trim_start().starts_with('#'))
        .count();
    let citations = md.matches("[@").count() + md.matches("\\cite{").count();
    let figures = md.matches("![").count() + md.matches("\\includegraphics").count();
    let mut tables = 0usize;
    let mut in_table = false;
    for line in md.lines() {
        let t = line.trim();
        if t.starts_with('|') && t.ends_with('|') {
            if !in_table {
                tables += 1;
                in_table = true;
            }
        } else {
            in_table = false;
        }
    }
    tables += md.matches("\\begin{table}").count();
    let code_blocks = md
        .lines()
        .filter(|l| l.trim_start().starts_with("```"))
        .count()
        / 2;

    let style_score = (100.0 - (lint.issues.len() as f64) * 3.5).clamp(0.0, 100.0);

    // Optional spreadsheet KPIs
    let sheet = CalcSheet::from_csv(csv);
    let sheet_rows = sheet.rows.len();
    let sheet_cols = sheet.rows.first().map(Vec::len).unwrap_or(0);
    let mut num_vals = Vec::new();
    for r in sheet.rows.iter().skip(1) {
        for cell in r {
            if let Some(n) = cell.as_number() {
                if n.is_finite() {
                    num_vals.push(n);
                }
            }
        }
    }
    let sheet_mean = if num_vals.is_empty() {
        0.0
    } else {
        num_vals.iter().sum::<f64>() / num_vals.len() as f64
    };

    let kpis = vec![
        KpiCard {
            id: "words".into(),
            title: "Total Words".into(),
            value: pulse.word_count.to_string(),
            delta: Some(format!("{} sentences", pulse.sentence_count)),
            trend: KpiTrend::Up,
            category: "Manuscript".into(),
            description: "Active MarkWeave word and sentence volume.".into(),
        },
        KpiCard {
            id: "readability".into(),
            title: "Flesch Reading Ease".into(),
            value: format!("{:.1}", pulse.flesch_reading_ease),
            delta: Some(format!("FK Grade {:.1}", pulse.flesch_kincaid_grade)),
            trend: if pulse.flesch_reading_ease >= 50.0 {
                KpiTrend::Up
            } else {
                KpiTrend::Neutral
            },
            category: "Style".into(),
            description: "Readability telemetry computed offline by ProsePulse.".into(),
        },
        KpiCard {
            id: "style_score".into(),
            title: "LexiGuard Score".into(),
            value: format!("{style_score:.0}/100"),
            delta: Some(format!("{} lint issue(s)", lint.issues.len())),
            trend: if lint.issues.is_empty() {
                KpiTrend::Up
            } else {
                KpiTrend::Down
            },
            category: "Style".into(),
            description: "Pure-Rust prose quality index.".into(),
        },
        KpiCard {
            id: "structure".into(),
            title: "Citations · Figs · Tables".into(),
            value: format!("{citations} · {figures} · {tables}"),
            delta: Some(format!("{headings} headings · {code_blocks} code")),
            trend: KpiTrend::Neutral,
            category: "Structure".into(),
            description: "Academic display-item and citation inventory.".into(),
        },
        KpiCard {
            id: "data_sheet".into(),
            title: "GridCalc Sheet Matrix".into(),
            value: format!("{}×{}", sheet_rows, sheet_cols),
            delta: Some(format!(
                "{} numeric cells (mean {:.2})",
                num_vals.len(),
                sheet_mean
            )),
            trend: KpiTrend::Up,
            category: "Data".into(),
            description: "Live active dataset coverage in GridCalc.".into(),
        },
    ];

    let dash = ReactiveDashboard {
        title: title.to_string(),
        subtitle: "Zero-CDN Pure-Rust MetricBoard Snapshot".into(),
        kpis: kpis.clone(),
        plots: Vec::new(),
        diagrams: Vec::new(),
        tables: Vec::new(),
    };
    let dashboard_html = dash.render_html()?;

    let kpis_json: Vec<JsonValue> = kpis
        .into_iter()
        .map(|k| {
            let mut km = BTreeMap::new();
            km.insert("id".into(), JsonValue::String(k.id));
            km.insert("title".into(), JsonValue::String(k.title));
            km.insert("value".into(), JsonValue::String(k.value));
            if let Some(d) = k.delta {
                km.insert("delta".into(), JsonValue::String(d));
            }
            km.insert("category".into(), JsonValue::String(k.category));
            JsonValue::Object(km)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("MetricBoard".into()));
    out.insert("words".into(), JsonValue::Number(pulse.word_count as f64));
    out.insert(
        "sentences".into(),
        JsonValue::Number(pulse.sentence_count as f64),
    );
    out.insert("headings".into(), JsonValue::Number(headings as f64));
    out.insert("citations".into(), JsonValue::Number(citations as f64));
    out.insert("figures".into(), JsonValue::Number(figures as f64));
    out.insert("tables".into(), JsonValue::Number(tables as f64));
    out.insert("code_blocks".into(), JsonValue::Number(code_blocks as f64));
    out.insert(
        "style_score".into(),
        JsonValue::Number(round_metric(style_score, 1)),
    );
    out.insert(
        "lint_issues".into(),
        JsonValue::Number(lint.issues.len() as f64),
    );
    out.insert(
        "flesch_reading_ease".into(),
        JsonValue::Number(round_metric(pulse.flesch_reading_ease, 2)),
    );
    out.insert(
        "burstiness".into(),
        JsonValue::Number(round_metric(pulse.burstiness, 3)),
    );
    out.insert("sheet_rows".into(), JsonValue::Number(sheet_rows as f64));
    out.insert("sheet_cols".into(), JsonValue::Number(sheet_cols as f64));
    out.insert(
        "numeric_cells".into(),
        JsonValue::Number(num_vals.len() as f64),
    );
    out.insert(
        "numeric_mean".into(),
        JsonValue::Number(round_metric(sheet_mean, 4)),
    );
    out.insert("kpis".into(), JsonValue::Array(kpis_json));
    out.insert("dashboard_html".into(), JsonValue::String(dashboard_html));
    Ok(JsonValue::Object(out))
}

fn handle_labbench(v: &JsonValue) -> Result<JsonValue> {
    // Strictly safe notebook formatter, static cell analyzer, CalcSheet formula evaluator,
    // and local runtime status diagnostics — NEVER executes arbitrary shell/Python/R code over HTTP.
    let py_bin = detect_python();
    let r_bin = detect_rscript();
    let csv = v.get("csv").and_then(JsonValue::as_str).unwrap_or("");
    let sheet = CalcSheet::from_csv(csv);

    let nb = if let Some(ipynb_str) = v
        .get("ipynb")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        Notebook::from_ipynb_json(ipynb_str)?
    } else if let Some(arr) = v.get("cells").and_then(JsonValue::as_array) {
        let lang = v
            .get("language")
            .and_then(JsonValue::as_str)
            .unwrap_or("python")
            .to_string();
        let mut cells = Vec::new();
        for (idx, c) in arr.iter().enumerate() {
            cells.push(NotebookCell {
                id: format!("cell-{:04}", idx + 1),
                cell_type: c
                    .get("cell_type")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("code")
                    .to_string(),
                source: c
                    .get("source")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .to_string(),
                execution_count: None,
                outputs: Vec::new(),
            });
        }
        Notebook {
            nbformat: 4,
            nbformat_minor: 5,
            kernel_name: if lang == "r" {
                "ir".into()
            } else {
                "python3".into()
            },
            language: lang,
            cells,
        }
    } else {
        let src = v
            .get("source")
            .or_else(|| v.get("markdown"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let lang = v
            .get("language")
            .and_then(JsonValue::as_str)
            .unwrap_or("python")
            .to_string();
        let mut cells = Vec::new();
        let mut in_code = false;
        let mut cur_buf = String::new();
        let mut cur_type = "markdown";
        let mut seq = 0usize;
        for line in src.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("```") {
                if !cur_buf.trim().is_empty() {
                    seq += 1;
                    cells.push(NotebookCell {
                        id: format!("cell-{seq:04}"),
                        cell_type: cur_type.to_string(),
                        source: cur_buf.trim_end().to_string(),
                        execution_count: None,
                        outputs: Vec::new(),
                    });
                    cur_buf.clear();
                }
                in_code = !in_code;
                cur_type = if in_code { "code" } else { "markdown" };
            } else {
                cur_buf.push_str(line);
                cur_buf.push('\n');
            }
        }
        if !cur_buf.trim().is_empty() {
            seq += 1;
            cells.push(NotebookCell {
                id: format!("cell-{seq:04}"),
                cell_type: cur_type.to_string(),
                source: cur_buf.trim_end().to_string(),
                execution_count: None,
                outputs: Vec::new(),
            });
        }
        if cells.is_empty() && !src.trim().is_empty() {
            cells.push(NotebookCell {
                id: "cell-0001".into(),
                cell_type: "code".into(),
                source: src.trim().to_string(),
                execution_count: None,
                outputs: Vec::new(),
            });
        }
        Notebook {
            nbformat: 4,
            nbformat_minor: 5,
            kernel_name: if lang == "r" {
                "ir".into()
            } else {
                "python3".into()
            },
            language: lang,
            cells,
        }
    };

    let mut cell_diagnostics = Vec::new();
    let mut formula_results = Vec::new();
    for cell in &nb.cells {
        let lines = cell.source.lines().count();
        let mut imports = Vec::new();
        let mut safety_notes = Vec::new();
        for l in cell.source.lines() {
            let t = l.trim();
            if t.starts_with("import ") || t.starts_with("from ") || t.starts_with("library(") {
                imports.push(t.to_string());
            }
            if t.contains("os.system")
                || t.contains("subprocess")
                || t.contains("shell=True")
                || t.contains("system2(")
            {
                safety_notes.push("Contains local shell/subprocess call — run only via audited CLI (`hey-ho notebook`).".to_string());
            }
            if cell.cell_type == "code" && t.starts_with('=') {
                let eval = sheet.evaluate(t);
                let mut fm = BTreeMap::new();
                fm.insert("cell_id".into(), JsonValue::String(cell.id.clone()));
                fm.insert("formula".into(), JsonValue::String(t.to_string()));
                fm.insert(
                    "display".into(),
                    JsonValue::String(eval.to_display_string()),
                );
                formula_results.push(JsonValue::Object(fm));
            }
        }
        let mut cm = BTreeMap::new();
        cm.insert("id".into(), JsonValue::String(cell.id.clone()));
        cm.insert(
            "cell_type".into(),
            JsonValue::String(cell.cell_type.clone()),
        );
        cm.insert("lines".into(), JsonValue::Number(lines as f64));
        cm.insert(
            "imports".into(),
            JsonValue::Array(imports.into_iter().map(JsonValue::String).collect()),
        );
        cm.insert(
            "safety_notes".into(),
            JsonValue::Array(safety_notes.into_iter().map(JsonValue::String).collect()),
        );
        cell_diagnostics.push(JsonValue::Object(cm));
    }

    let mut runtimes = BTreeMap::new();
    runtimes.insert("python_available".into(), JsonValue::Bool(py_bin.is_some()));
    runtimes.insert(
        "python_binary".into(),
        py_bin.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    runtimes.insert("r_available".into(), JsonValue::Bool(r_bin.is_some()));
    runtimes.insert(
        "r_binary".into(),
        r_bin.map(JsonValue::String).unwrap_or(JsonValue::Null),
    );
    runtimes.insert(
        "execution_policy".into(),
        JsonValue::String(
            "HTTP Studio API runs strictly read-only formatting, static diagnostics & pure-Rust CalcSheet formulas (zero remote code execution).".into(),
        ),
    );

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("LabBench".into()));
    out.insert("language".into(), JsonValue::String(nb.language.clone()));
    out.insert(
        "cell_count".into(),
        JsonValue::Number(nb.cells.len() as f64),
    );
    out.insert("runtimes".into(), JsonValue::Object(runtimes));
    out.insert("cells".into(), JsonValue::Array(cell_diagnostics));
    out.insert("formula_results".into(), JsonValue::Array(formula_results));
    out.insert(
        "formatted_markdown".into(),
        JsonValue::String(nb.to_markdown()),
    );
    out.insert("ipynb_json".into(), JsonValue::String(nb.to_ipynb_json()));
    Ok(JsonValue::Object(out))
}

fn split_markdown_into_note_inputs(md: &str) -> Vec<NoteInput> {
    let mut notes = Vec::new();
    let mut cur_title = "Main Note".to_string();
    let mut cur_body = String::new();
    let mut idx = 0usize;
    for line in md.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("## ")
            .or_else(|| trimmed.strip_prefix("# "))
        {
            if !cur_body.trim().is_empty() {
                idx += 1;
                let slug = slugify_note_id(&cur_title, idx);
                notes.push(NoteInput {
                    id: slug.clone(),
                    path: format!("{slug}.md"),
                    content: format!("# {cur_title}\n\n{}", cur_body.trim()),
                });
                cur_body.clear();
            }
            cur_title = rest.trim().to_string();
        } else {
            cur_body.push_str(line);
            cur_body.push('\n');
        }
    }
    if !cur_body.trim().is_empty() || notes.is_empty() {
        idx += 1;
        let slug = slugify_note_id(&cur_title, idx);
        notes.push(NoteInput {
            id: slug.clone(),
            path: format!("{slug}.md"),
            content: format!("# {cur_title}\n\n{}", cur_body.trim()),
        });
    }
    notes
}

fn slugify_note_id(title: &str, fallback_idx: usize) -> String {
    let mut s = String::new();
    let mut prev_dash = false;
    for ch in title.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !s.is_empty() {
            s.push('-');
            prev_dash = true;
        }
    }
    let trimmed = s.trim_matches('-').to_string();
    if trimmed.is_empty() {
        format!("note-{fallback_idx}")
    } else {
        trimmed
    }
}

fn handle_nexusgraph(v: &JsonValue, root: &Path) -> Result<JsonValue> {
    let scan_workspace = v
        .get("scan_workspace")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let title = v
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("NexusGraph Knowledge Map")
        .to_string();

    let graph = if let Some(arr) = v.get("notes").and_then(JsonValue::as_array) {
        let mut inputs = Vec::with_capacity(arr.len());
        for (i, item) in arr.iter().enumerate() {
            let id = item
                .get("id")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("note-{}", i + 1));
            let path = item
                .get("path")
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("{id}.md"));
            let content = item
                .get("content")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            inputs.push(NoteInput { id, path, content });
        }
        KnowledgeGraph::from_notes(&inputs)
    } else if scan_workspace {
        KnowledgeGraph::scan_dir(root)?
    } else {
        let md = v
            .get("markdown")
            .or_else(|| v.get("text"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if md.trim().is_empty() {
            KnowledgeGraph::scan_dir(root)?
        } else {
            let inputs = split_markdown_into_note_inputs(md);
            KnowledgeGraph::from_notes(&inputs)
        }
    };

    let svg = graph.render_svg(&SvgGraphOptions {
        title,
        width: 760,
        height: 460,
        iterations: 80,
        interactive: false,
    })?;

    let mut edge_count = 0usize;
    let notes_json: Vec<JsonValue> = graph
        .notes
        .values()
        .map(|n| {
            let out_targets = graph.outgoing_targets(&n.id);
            edge_count += out_targets.len();
            let bl = graph.backlinks(&n.id);
            let mut nm = BTreeMap::new();
            nm.insert("id".into(), JsonValue::String(n.id.clone()));
            nm.insert("title".into(), JsonValue::String(n.title.clone()));
            nm.insert("path".into(), JsonValue::String(n.path.clone()));
            nm.insert(
                "tags".into(),
                JsonValue::Array(n.tags.iter().cloned().map(JsonValue::String).collect()),
            );
            nm.insert(
                "outgoing".into(),
                JsonValue::Array(out_targets.into_iter().map(JsonValue::String).collect()),
            );
            nm.insert(
                "backlinks".into(),
                JsonValue::Array(bl.iter().cloned().map(JsonValue::String).collect()),
            );
            JsonValue::Object(nm)
        })
        .collect();

    let hubs_json: Vec<JsonValue> = graph
        .hub_notes(1)
        .into_iter()
        .map(|h| {
            let mut hm = BTreeMap::new();
            hm.insert("note_id".into(), JsonValue::String(h.note_id));
            hm.insert("title".into(), JsonValue::String(h.title));
            hm.insert("in_degree".into(), JsonValue::Number(h.in_degree as f64));
            hm.insert("out_degree".into(), JsonValue::Number(h.out_degree as f64));
            hm.insert(
                "total_degree".into(),
                JsonValue::Number(h.total_degree as f64),
            );
            JsonValue::Object(hm)
        })
        .collect();

    let orphans = graph.orphan_notes();
    let mentions_json: Vec<JsonValue> = graph
        .all_unlinked_mentions()
        .into_iter()
        .take(30)
        .map(|u| {
            let mut um = BTreeMap::new();
            um.insert("source_note_id".into(), JsonValue::String(u.source_note_id));
            um.insert("target_note_id".into(), JsonValue::String(u.target_note_id));
            um.insert("matched_term".into(), JsonValue::String(u.matched_term));
            um.insert(
                "line_number".into(),
                JsonValue::Number(u.line_number as f64),
            );
            JsonValue::Object(um)
        })
        .collect();

    let mut tag_map = BTreeMap::new();
    for (tag, ids) in graph.tag_index() {
        tag_map.insert(
            tag.clone(),
            JsonValue::Array(ids.iter().cloned().map(JsonValue::String).collect()),
        );
    }

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("NexusGraph".into()));
    out.insert(
        "note_count".into(),
        JsonValue::Number(graph.notes.len() as f64),
    );
    out.insert("edge_count".into(), JsonValue::Number(edge_count as f64));
    out.insert(
        "orphan_count".into(),
        JsonValue::Number(orphans.len() as f64),
    );
    out.insert("notes".into(), JsonValue::Array(notes_json));
    out.insert("hubs".into(), JsonValue::Array(hubs_json));
    out.insert(
        "orphans".into(),
        JsonValue::Array(orphans.into_iter().map(JsonValue::String).collect()),
    );
    out.insert("tags".into(), JsonValue::Object(tag_map));
    out.insert("unlinked_mentions".into(), JsonValue::Array(mentions_json));
    out.insert("svg".into(), JsonValue::String(svg));
    Ok(JsonValue::Object(out))
}

fn handle_memodeck(v: &JsonValue) -> Result<JsonValue> {
    let action = v
        .get("action")
        .and_then(JsonValue::as_str)
        .unwrap_or("extract")
        .trim()
        .to_ascii_lowercase();
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);

    if action == "review" {
        let card_id = v
            .get("card_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("card-1")
            .to_string();
        let quality = v
            .get("quality")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| HeyHoError::InvalidFormat("missing SM-2 'quality' (0..=5)".into()))?;
        let quality_u8 = u8::try_from(quality).map_err(|_| {
            HeyHoError::InvalidFormat(format!("SM-2 quality out of range: {quality}"))
        })?;
        let state = CardReviewState {
            card_id,
            repetitions: v
                .get("repetitions")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as u32,
            interval_days: v
                .get("interval_days")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0) as u32,
            ease_factor: v
                .get("ease_factor")
                .and_then(JsonValue::as_f64)
                .unwrap_or(2.5),
            due_epoch_secs: now_epoch,
            last_reviewed_epoch_secs: None,
            lapses: v.get("lapses").and_then(JsonValue::as_u64).unwrap_or(0) as u32,
        };
        let next = review_card(&state, quality_u8, now_epoch)?;
        let mut out = BTreeMap::new();
        out.insert("module".into(), JsonValue::String("MemoDeck".into()));
        out.insert("action".into(), JsonValue::String("review".into()));
        out.insert("card_id".into(), JsonValue::String(next.card_id));
        out.insert("quality".into(), JsonValue::Number(f64::from(quality_u8)));
        out.insert(
            "repetitions".into(),
            JsonValue::Number(f64::from(next.repetitions)),
        );
        out.insert(
            "interval_days".into(),
            JsonValue::Number(f64::from(next.interval_days)),
        );
        out.insert(
            "ease_factor".into(),
            JsonValue::Number(round_metric(next.ease_factor, 3)),
        );
        out.insert("lapses".into(), JsonValue::Number(f64::from(next.lapses)));
        out.insert(
            "due_epoch_secs".into(),
            JsonValue::Number(next.due_epoch_secs as f64),
        );
        return Ok(JsonValue::Object(out));
    }

    let text = v
        .get("text")
        .or_else(|| v.get("markdown"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let source = v
        .get("source")
        .and_then(JsonValue::as_str)
        .unwrap_or("studio.md");
    let cards = extract_flashcards(text, source);
    let tsv = export_tsv(&cards);
    let cards_json: Vec<JsonValue> = cards
        .iter()
        .map(|c| {
            let mut cm = BTreeMap::new();
            cm.insert("id".into(), JsonValue::String(c.id.clone()));
            cm.insert("kind".into(), JsonValue::String(c.kind.as_str().into()));
            cm.insert("front".into(), JsonValue::String(c.front.clone()));
            cm.insert("back".into(), JsonValue::String(c.back.clone()));
            cm.insert(
                "line_number".into(),
                JsonValue::Number(c.line_number as f64),
            );
            cm.insert(
                "tags".into(),
                JsonValue::Array(c.tags.iter().cloned().map(JsonValue::String).collect()),
            );
            cm.insert("repetitions".into(), JsonValue::Number(0.0));
            cm.insert("interval_days".into(), JsonValue::Number(0.0));
            cm.insert("ease_factor".into(), JsonValue::Number(2.5));
            cm.insert("lapses".into(), JsonValue::Number(0.0));
            JsonValue::Object(cm)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("MemoDeck".into()));
    out.insert("action".into(), JsonValue::String("extract".into()));
    out.insert(
        "card_count".into(),
        JsonValue::Number(cards_json.len() as f64),
    );
    out.insert("cards".into(), JsonValue::Array(cards_json));
    out.insert("tsv".into(), JsonValue::String(tsv));
    Ok(JsonValue::Object(out))
}

fn handle_trackboard(v: &JsonValue) -> Result<JsonValue> {
    let mut board = if let Some(bval) = v.get("board") {
        KanbanBoard::from_json(bval)?
    } else {
        let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
        KanbanBoard::from_markdown(md)?
    };

    if let Some(mv) = v.get("move_card") {
        if let (Some(cid), Some(dst)) = (
            mv.get("card_id").and_then(JsonValue::as_str),
            mv.get("target_column_id").and_then(JsonValue::as_str),
        ) {
            let _ = board.move_card(cid, dst, None)?;
        }
    }

    let today = v
        .get("today")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("2026-06-01");

    let wip_warnings: Vec<JsonValue> = board
        .wip_warnings()
        .into_iter()
        .map(|w| {
            let mut wm = BTreeMap::new();
            wm.insert("column_id".into(), JsonValue::String(w.column_id));
            wm.insert("column_title".into(), JsonValue::String(w.column_title));
            wm.insert(
                "current_count".into(),
                JsonValue::Number(w.current_count as f64),
            );
            wm.insert("wip_limit".into(), JsonValue::Number(w.wip_limit as f64));
            wm.insert("message".into(), JsonValue::String(w.message));
            JsonValue::Object(wm)
        })
        .collect();

    let countdown_json = if let Some(deadline) = v
        .get("deadline")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let cd = calculate_deadline_countdown(today, deadline)?;
        let mut cm = BTreeMap::new();
        cm.insert("today".into(), JsonValue::String(cd.today));
        cm.insert("deadline".into(), JsonValue::String(cd.deadline));
        cm.insert(
            "days_remaining".into(),
            JsonValue::Number(cd.days_remaining as f64),
        );
        cm.insert("is_overdue".into(), JsonValue::Bool(cd.is_overdue));
        cm.insert("summary".into(), JsonValue::String(cd.summary));
        Some(JsonValue::Object(cm))
    } else {
        None
    };

    let word_current = v
        .get("word_current")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let word_target = v
        .get("word_target")
        .and_then(JsonValue::as_u64)
        .unwrap_or(50_000);
    let remaining = word_target.saturating_sub(word_current);
    let pct = if word_target > 0 {
        ((word_current as f64 / word_target as f64) * 100.0).min(100.0)
    } else {
        0.0
    };
    let mut sprint = BTreeMap::new();
    sprint.insert(
        "word_current".into(),
        JsonValue::Number(word_current as f64),
    );
    sprint.insert("word_target".into(), JsonValue::Number(word_target as f64));
    sprint.insert(
        "words_remaining".into(),
        JsonValue::Number(remaining as f64),
    );
    sprint.insert(
        "pct_complete".into(),
        JsonValue::Number(round_metric(pct, 1)),
    );

    let gantt_svg = board.render_gantt_svg(Some(today)).unwrap_or_default();

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("TrackBoard".into()));
    out.insert("board".into(), board.to_json());
    out.insert("markdown".into(), JsonValue::String(board.to_markdown()));
    out.insert("wip_warnings".into(), JsonValue::Array(wip_warnings));
    if let Some(cd) = countdown_json {
        out.insert("countdown".into(), cd);
    }
    out.insert("sprint".into(), JsonValue::Object(sprint));
    out.insert("gantt_svg".into(), JsonValue::String(gantt_svg));
    Ok(JsonValue::Object(out))
}

fn handle_proofseal(v: &JsonValue, root: &Path) -> Result<JsonValue> {
    let action = v
        .get("action")
        .and_then(JsonValue::as_str)
        .unwrap_or("seal")
        .trim()
        .to_ascii_lowercase();

    if action == "verify" {
        if let Some(ledger_val) = v.get("ledger") {
            let ledger = ProofSealLedger::from_json(ledger_val)?;
            let check_files = v
                .get("check_files")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let res = verify_ledger_chain(&ledger, Some(root), check_files);
            let mut out = BTreeMap::new();
            out.insert("module".into(), JsonValue::String("ProofSeal".into()));
            out.insert("action".into(), JsonValue::String("verify".into()));
            out.insert("is_valid".into(), JsonValue::Bool(res.is_valid));
            out.insert(
                "checked_receipts".into(),
                JsonValue::Number(res.checked_receipts as f64),
            );
            out.insert(
                "checked_files".into(),
                JsonValue::Number(res.checked_files as f64),
            );
            out.insert(
                "findings".into(),
                JsonValue::Array(
                    res.findings
                        .into_iter()
                        .map(|f| JsonValue::String(f.message))
                        .collect(),
                ),
            );
            return Ok(JsonValue::Object(out));
        }
        let rcpt_val = v.get("receipt").ok_or_else(|| {
            HeyHoError::InvalidFormat("missing 'receipt' or 'ledger' object".into())
        })?;
        let receipt = BuildReceipt::from_json(rcpt_val)?;
        let check_files = v
            .get("check_files")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let rv = verify_receipt(&receipt, Some(root), check_files);
        let mut findings: Vec<String> = rv.findings.into_iter().map(|f| f.message).collect();

        // If inline content was supplied alongside a receipt with an inline buffer fingerprint,
        // verify the SHA-256 of the buffer matches the sealed input digest.
        if let Some(content) = v.get("content").and_then(JsonValue::as_str) {
            let actual_hash = sha256_hex(content.as_bytes());
            if let Some(first_inp) = receipt.inputs.first() {
                if first_inp.sha256 != actual_hash {
                    findings.push(format!(
                        "Content SHA-256 mismatch: sealed {}, current {actual_hash}.",
                        first_inp.sha256
                    ));
                }
            }
        }
        let is_valid = findings.is_empty();
        let mut out = BTreeMap::new();
        out.insert("module".into(), JsonValue::String("ProofSeal".into()));
        out.insert("action".into(), JsonValue::String("verify".into()));
        out.insert("receipt_id".into(), JsonValue::String(receipt.receipt_id));
        out.insert("is_valid".into(), JsonValue::Bool(is_valid));
        out.insert(
            "checked_files".into(),
            JsonValue::Number(rv.checked_files as f64),
        );
        out.insert(
            "findings".into(),
            JsonValue::Array(findings.into_iter().map(JsonValue::String).collect()),
        );
        return Ok(JsonValue::Object(out));
    }

    // Default action: "seal"
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let command = v
        .get("command")
        .and_then(JsonValue::as_str)
        .unwrap_or("hey-ho studio proofseal")
        .to_string();
    let prev_hash = v
        .get("prev_hash")
        .and_then(JsonValue::as_str)
        .filter(|s| s.len() == 64)
        .unwrap_or(GENESIS_PREV_HASH)
        .to_string();

    let mut metadata = BTreeMap::new();
    metadata.insert("source".into(), "Hey-Ho Studio Loopback".into());

    let receipt = if let Some(paths_arr) = v
        .get("paths")
        .and_then(JsonValue::as_array)
        .filter(|a| !a.is_empty())
    {
        let mut safe_rels = Vec::new();
        for p in paths_arr {
            if let Some(rel) = p.as_str() {
                let canon = resolve_safe_workspace_path(root, rel)?;
                let rel_norm = canon
                    .strip_prefix(root)
                    .map_err(|_| HeyHoError::SecurityViolation("path outside workspace".into()))?
                    .to_path_buf();
                safe_rels.push(rel_norm);
            }
        }
        BuildReceipt::seal(
            1,
            "hey-ho",
            env!("CARGO_PKG_VERSION"),
            command,
            now_epoch,
            Some(root),
            &safe_rels,
            &[] as &[PathBuf],
            metadata,
            prev_hash,
        )?
    } else {
        let content = v
            .get("content")
            .or_else(|| v.get("markdown"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let label = v
            .get("label")
            .and_then(JsonValue::as_str)
            .unwrap_or("draft.md")
            .to_string();
        let digest = sha256_hex(content.as_bytes());
        let mut r = BuildReceipt {
            schema: "heyho-proofseal-receipt-v1".into(),
            receipt_id: "rcpt-000001".into(),
            sequence: 1,
            tool_name: "hey-ho".into(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            command,
            utc_epoch_secs: now_epoch,
            inputs: vec![ArtifactFingerprint {
                path: label,
                sha256: digest,
                size_bytes: content.len() as u64,
            }],
            outputs: Vec::new(),
            metadata,
            prev_receipt_sha256: prev_hash,
            receipt_sha256: String::new(),
        };
        r.receipt_sha256 = r.compute_receipt_hash();
        r
    };

    let content_sha = receipt
        .inputs
        .first()
        .map(|i| i.sha256.clone())
        .unwrap_or_default();
    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("ProofSeal".into()));
    out.insert("action".into(), JsonValue::String("seal".into()));
    out.insert("verified".into(), JsonValue::Bool(true));
    out.insert("content_sha256".into(), JsonValue::String(content_sha));
    out.insert(
        "receipt_sha256".into(),
        JsonValue::String(receipt.receipt_sha256.clone()),
    );
    out.insert(
        "prev_receipt_sha256".into(),
        JsonValue::String(receipt.prev_receipt_sha256.clone()),
    );
    out.insert("receipt".into(), receipt.to_json());
    Ok(JsonValue::Object(out))
}

fn handle_chronodiff(v: &JsonValue, root: &Path) -> Result<JsonValue> {
    let mode = v
        .get("mode")
        .and_then(JsonValue::as_str)
        .unwrap_or("snapshot")
        .trim()
        .to_ascii_lowercase();
    let new_text = v
        .get("new_text")
        .or_else(|| v.get("current"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let mut old_label = v
        .get("old_label")
        .and_then(JsonValue::as_str)
        .unwrap_or("Saved Snapshot")
        .to_string();
    let new_label = v
        .get("new_label")
        .and_then(JsonValue::as_str)
        .unwrap_or("Active Manuscript")
        .to_string();

    let mut git_status_note = String::new();
    let old_text: String = if mode == "git_head" {
        let rel = v
            .get("path")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| HeyHoError::InvalidFormat("git_head mode requires 'path'".into()))?;
        let canon = resolve_safe_workspace_path(root, rel)?;
        let canon_rel = canon
            .strip_prefix(root)
            .map_err(|_| HeyHoError::SecurityViolation("path outside workspace".into()))?
            .to_string_lossy()
            .replace('\\', "/");
        old_label = format!("HEAD:{canon_rel}");
        match ChronoDiffRepo::open(root).and_then(|repo| repo.show_file_at_ref("HEAD", &canon_rel))
        {
            Ok(head_src) => {
                git_status_note =
                    format!("Loaded HEAD snapshot for {canon_rel} via hardened local git.");
                head_src
            }
            Err(e) => {
                git_status_note =
                    format!("Git HEAD unavailable ({e}); comparing against empty baseline.");
                String::new()
            }
        }
    } else if let Some(old_path) = v
        .get("old_path")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let canon = resolve_safe_workspace_path(root, old_path)?;
        old_label = old_path.to_string();
        fs::read_to_string(&canon)?
    } else {
        v.get("old_text")
            .or_else(|| v.get("snapshot"))
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string()
    };

    let entries = diff_lines(&old_text, new_text);
    let unified = format_unified_diff(&old_label, &new_label, &old_text, new_text, 3);
    let critic = critic_markup_word_summary(&old_text, new_text);

    let mut added_lines = 0usize;
    let mut deleted_lines = 0usize;
    let mut equal_lines = 0usize;
    let lines_json: Vec<JsonValue> = entries
        .into_iter()
        .map(|e| {
            let kind_str = match e.kind {
                LineDiffKind::Equal => {
                    equal_lines += 1;
                    "equal"
                }
                LineDiffKind::Delete => {
                    deleted_lines += 1;
                    "delete"
                }
                LineDiffKind::Insert => {
                    added_lines += 1;
                    "insert"
                }
            };
            let mut lm = BTreeMap::new();
            lm.insert("kind".into(), JsonValue::String(kind_str.into()));
            if let Some(ol) = e.old_line {
                lm.insert("old_line".into(), JsonValue::Number(ol as f64));
            }
            if let Some(nl) = e.new_line {
                lm.insert("new_line".into(), JsonValue::Number(nl as f64));
            }
            lm.insert("text".into(), JsonValue::String(e.text));
            JsonValue::Object(lm)
        })
        .collect();

    let mut out = BTreeMap::new();
    out.insert("module".into(), JsonValue::String("ChronoDiff".into()));
    out.insert("mode".into(), JsonValue::String(mode));
    out.insert("old_label".into(), JsonValue::String(old_label));
    out.insert("new_label".into(), JsonValue::String(new_label));
    out.insert("added_lines".into(), JsonValue::Number(added_lines as f64));
    out.insert(
        "deleted_lines".into(),
        JsonValue::Number(deleted_lines as f64),
    );
    out.insert("equal_lines".into(), JsonValue::Number(equal_lines as f64));
    out.insert("unified_diff".into(), JsonValue::String(unified));
    out.insert("critic_markup".into(), critic.to_json());
    if !git_status_note.is_empty() {
        out.insert("note".into(), JsonValue::String(git_status_note));
    }
    out.insert("lines".into(), JsonValue::Array(lines_json));
    Ok(JsonValue::Object(out))
}

// ---------------------------------------------------------------------------
// Security & Jailing Helpers
// ---------------------------------------------------------------------------

fn reject_root_override(v: &JsonValue) -> Result<()> {
    if v.get("root").is_some() {
        return Err(HeyHoError::SecurityViolation(
            "client-supplied filesystem 'root' overrides are forbidden; all operations are jailed to the server workspace".into(),
        ));
    }
    Ok(())
}

fn is_protected_workspace_segment(segment: &str) -> bool {
    let lower = segment.to_ascii_lowercase();
    segment.starts_with('.')
        || matches!(
            lower.as_str(),
            ".git"
                | ".github"
                | ".vscode"
                | ".heyho"
                | ".heyho-gate.json"
                | ".heyho.lock"
                | ".heyho.lock.reclaim"
                | ".heyho-wal"
        )
}

fn validate_workspace_rel_components(rel_display: &str, rel_path: &Path) -> Result<()> {
    let mut normal_count = 0usize;
    for comp in rel_path.components() {
        match comp {
            Component::Normal(os) => {
                normal_count += 1;
                let segment = os.to_string_lossy();
                if segment.is_empty()
                    || segment == "."
                    || segment == ".."
                    || segment.contains('\0')
                    || segment.contains('\\')
                    || segment.chars().any(char::is_control)
                {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "disallowed path segment in '{rel_display}'"
                    )));
                }
                if is_protected_workspace_segment(&segment) {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "access to protected hidden/system path '{rel_display}' is blocked"
                    )));
                }
            }
            _ => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "path traversal component rejected: '{rel_display}'"
                )));
            }
        }
    }
    if normal_count == 0 {
        return Err(HeyHoError::SecurityViolation(format!(
            "empty or root-alias workspace path rejected: '{rel_display}'"
        )));
    }
    Ok(())
}

/// Canonicalizes `target`, or its deepest existing ancestor joined with any remaining non-existent
/// leaf components, strictly rejecting dangling symlinks along the path.
fn canonicalize_with_nonexistent_tail(target: &Path) -> Result<PathBuf> {
    let mut tail = Vec::new();
    let mut cur = target.to_path_buf();
    loop {
        match fs::symlink_metadata(&cur) {
            Ok(_) => {
                let mut base = fs::canonicalize(&cur).map_err(|e| {
                    HeyHoError::SecurityViolation(format!(
                        "dangling or unreadable symlink rejected in workspace path: {e}"
                    ))
                })?;
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return Ok(base);
            }
            Err(_) => {
                if let Some(name) = cur.file_name() {
                    tail.push(name.to_os_string());
                } else {
                    return Err(HeyHoError::SecurityViolation(
                        "workspace target has no existing ancestor".into(),
                    ));
                }
                if !cur.pop() {
                    return Err(HeyHoError::SecurityViolation(
                        "workspace target escaped root ancestor".into(),
                    ));
                }
            }
        }
    }
}

/// Walks every lexical component of `rel` under canonical `root` using `std::fs::symlink_metadata`
/// BEFORE calling `safe_join` so destructive operations (`/api/delete`, `/api/rename`) cannot
/// follow an internal symlink target (e.g. `sub/link_dir -> ../real_dir`) or traverse through any
/// intermediate symlink component.
fn reject_symlinks_along_lexical_path(root: &Path, rel: &str, op: &str) -> Result<()> {
    if rel.chars().any(char::is_control) {
        return Err(HeyHoError::SecurityViolation(
            "disallowed control character in workspace path".into(),
        ));
    }
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Err(HeyHoError::SecurityViolation(
            "empty or root-dot relative path rejected".into(),
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(HeyHoError::SecurityViolation(
            "disallowed NUL or backslash in workspace path".into(),
        ));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(HeyHoError::SecurityViolation(format!(
                "disallowed path segment in '{rel}'"
            )));
        }
        if is_protected_workspace_segment(segment) {
            return Err(HeyHoError::SecurityViolation(format!(
                "access to protected hidden/system path '{rel}' is blocked"
            )));
        }
    }
    validate_workspace_rel_components(rel, Path::new(trimmed))?;

    let canon_root = fs::canonicalize(root).map_err(|e| {
        HeyHoError::SecurityViolation(format!("workspace root canonicalization failed: {e}"))
    })?;
    let mut cur = canon_root;
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(HeyHoError::SecurityViolation(format!(
                                "refusing to {op} symlink or path traversing symlink: '{rel}'"
                            )));
                        }
                    }
                    Err(_) => {
                        // Non-existent tail (or non-directory parent) cannot be a symlink;
                        // let resolve_safe_workspace_path / operation handle missing paths.
                        break;
                    }
                }
            }
            _ => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "path traversal component rejected: '{rel}'"
                )));
            }
        }
    }
    Ok(())
}

/// Validates that `rel` is a portable relative workspace path that NEVER touches `.git`,
/// `.github`, `.vscode`, `.heyho*`, or any hidden system dot-entry — BOTH lexically and AFTER
/// canonicalizing the target (or deepest existing ancestor + non-existent leaf) relative to
/// canonical `root` so internal symlinks like `sub/link_git_dir -> ../.git` are blocked with 403.
pub fn resolve_safe_workspace_path(root: &Path, rel: &str) -> Result<PathBuf> {
    if rel.chars().any(char::is_control) {
        return Err(HeyHoError::SecurityViolation(
            "disallowed control character in workspace path".into(),
        ));
    }
    let trimmed = rel.trim();
    if trimmed.is_empty() || trimmed == "." {
        return Err(HeyHoError::SecurityViolation(
            "empty or root-dot relative path rejected".into(),
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(HeyHoError::SecurityViolation(
            "disallowed NUL or backslash in workspace path".into(),
        ));
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(HeyHoError::SecurityViolation(format!(
                "disallowed path segment in '{rel}'"
            )));
        }
        if is_protected_workspace_segment(segment) {
            return Err(HeyHoError::SecurityViolation(format!(
                "access to protected hidden/system path '{rel}' is blocked"
            )));
        }
    }
    validate_workspace_rel_components(rel, Path::new(trimmed))?;

    let joined = safe_join(root, trimmed)?;
    let canon_root = fs::canonicalize(root).map_err(|e| {
        HeyHoError::SecurityViolation(format!("workspace root canonicalization failed: {e}"))
    })?;
    let canon_target = canonicalize_with_nonexistent_tail(&joined)?;
    if !canon_target.starts_with(&canon_root) || canon_target == canon_root {
        return Err(HeyHoError::SecurityViolation(format!(
            "canonical path resolves outside jailed workspace root: '{rel}'"
        )));
    }
    let canon_rel = canon_target.strip_prefix(&canon_root).map_err(|_| {
        HeyHoError::SecurityViolation(format!("canonical path failed root prefix check: '{rel}'"))
    })?;
    // Re-run ALL dot-segment / .git / .github / .vscode / .heyho* / traversal checks on the
    // canonicalized relative path to defeat internal symlinks targeting hidden directories.
    validate_workspace_rel_components(rel, canon_rel)?;
    Ok(canon_target)
}

fn verify_parent_inside_jail(root: &Path, target: &Path) -> Result<()> {
    let canon_root = fs::canonicalize(root)?;
    let mut cur = target.parent().unwrap_or(root).to_path_buf();
    while !cur.exists() {
        if !cur.pop() {
            return Err(HeyHoError::SecurityViolation(
                "parent path escapes workspace root".into(),
            ));
        }
    }
    let canon_ancestor = fs::canonicalize(&cur)?;
    if !canon_ancestor.starts_with(&canon_root) {
        return Err(HeyHoError::SecurityViolation(
            "canonical ancestor resolves outside jailed workspace root".into(),
        ));
    }
    Ok(())
}

fn read_jailed_workspace_file(root: &Path, rel: &str) -> Result<JsonValue> {
    let target = resolve_safe_workspace_path(root, rel)?;
    if !target.is_file() {
        return Err(HeyHoError::NotFound(format!("file not found: {rel}")));
    }
    let bytes = fs::read(&target)?;
    let mut m = BTreeMap::new();
    m.insert("path".into(), JsonValue::String(rel.to_string()));
    m.insert("bytes".into(), JsonValue::Number(bytes.len() as f64));
    match String::from_utf8(bytes) {
        Ok(text) => {
            m.insert("binary".into(), JsonValue::Bool(false));
            m.insert("content".into(), JsonValue::String(text));
        }
        Err(_) => {
            m.insert("binary".into(), JsonValue::Bool(true));
            m.insert(
                "content".into(),
                JsonValue::String(
                    "[Binary file — use PolyMorph Import (/api/import) to convert to Markdown]"
                        .into(),
                ),
            );
        }
    }
    Ok(JsonValue::Object(m))
}

fn sanitize_upload_filename(raw: &str) -> Result<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("").trim();
    if base.is_empty() || base.starts_with('.') {
        return Err(HeyHoError::SecurityViolation(
            "invalid upload filename".into(),
        ));
    }
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned.starts_with('.') || cleaned.contains("..") {
        return Err(HeyHoError::SecurityViolation(
            "disallowed characters in upload filename".into(),
        ));
    }
    Ok(cleaned)
}

fn export_document_payload(
    fmt: &str,
    v: &JsonValue,
    root_dir: &Path,
) -> Result<(&'static str, Vec<u8>)> {
    let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
    match fmt.trim().to_ascii_lowercase().as_str() {
        "docx" => {
            let opts = DocxOptions::default().with_base_dir(root_dir);
            let bytes = markdown_to_docx_bytes(md, &opts)?;
            Ok((
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                bytes,
            ))
        }
        "odt" => Ok((
            "application/vnd.oasis.opendocument.text",
            markdown_to_odt_bytes(md)?,
        )),
        "pptx" => Ok((
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            markdown_to_pptx_bytes(md)?,
        )),
        "xlsx" => {
            let src = v
                .get("csv")
                .or_else(|| v.get("markdown"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let book = spreadsheet_from_markdown_or_csv(src);
            Ok((
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                export_xlsx_bytes(&book)?,
            ))
        }
        "epub" => Ok(("application/epub+zip", markdown_to_epub_bytes(md)?)),
        "tex" | "latex" => Ok((
            "text/plain; charset=utf-8",
            markdown_to_latex(md, true).into_bytes(),
        )),
        "html" => {
            let fragment = v
                .get("fragment")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            Ok((
                "text/html; charset=utf-8",
                markdown_to_html(md, !fragment).into_bytes(),
            ))
        }
        "pdf" => {
            let title = v
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("Hey-Ho Document");
            Ok(("application/pdf", markdown_to_native_pdf_bytes(md, title)?))
        }
        other => Err(HeyHoError::InvalidFormat(format!(
            "unsupported export format '{other}'"
        ))),
    }
}

fn load_overleaf_readonly(path: &Path) -> Result<OverleafProject> {
    if path.is_dir() {
        OverleafProject::from_dir(path)
    } else if path.is_file() {
        match path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("zip") => OverleafProject::from_zip_file(path),
            Some("tex" | "ltx") => OverleafProject::from_tex_file(path),
            Some("docx") => OverleafProject::from_docx_file(path),
            _ => Err(HeyHoError::InvalidFormat(format!(
                "Typeset Studio expects a project directory, .zip, .tex, or .docx file: {}",
                path.display()
            ))),
        }
    } else {
        Err(HeyHoError::NotFound(format!(
            "Typeset Studio source not found: {}",
            path.display()
        )))
    }
}

fn overleaf_part_kind_label(kind: &OverleafPartKind) -> String {
    match kind {
        OverleafPartKind::FrontMatter => "front_matter".into(),
        OverleafPartKind::Chapter(n) => format!("chapter_{n}"),
        OverleafPartKind::References => "references".into(),
        OverleafPartKind::Appendix(ch) => format!("appendix_{ch}"),
    }
}

fn input_format_label(fmt: InputFormat) -> &'static str {
    match fmt {
        InputFormat::Markdown => "markdown",
        InputFormat::PlainText => "txt",
        InputFormat::Latex => "latex",
        InputFormat::OverleafZip => "tex_zip",
        InputFormat::Docx => "docx",
        InputFormat::LegacyDocDot => "legacy_doc",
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

fn resolve_skill_from_json(
    v: &JsonValue,
) -> Result<&'static heyho_engines::ai_skills::AiSkillSpec> {
    if let Some(id) = v.get("skill").and_then(JsonValue::as_str) {
        if let Ok(num) = id.trim().parse::<usize>() {
            if (1..=OFFLINE_AI_SKILLS.len()).contains(&num) {
                return Ok(&OFFLINE_AI_SKILLS[num - 1]);
            }
        }
        return get_skill(id)
            .ok_or_else(|| HeyHoError::InvalidFormat(format!("unknown offline AI skill '{id}'")));
    }
    if let Some(num) = v.get("skill").and_then(JsonValue::as_u64) {
        let idx = num as usize;
        if (1..=OFFLINE_AI_SKILLS.len()).contains(&idx) {
            return Ok(&OFFLINE_AI_SKILLS[idx - 1]);
        }
    }
    Ok(&OFFLINE_AI_SKILLS[0])
}

fn extract_numeric_tokens(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_digit() || bytes[i] == b'.' || bytes[i] == b',')
            {
                i += 1;
            }
            let raw = text[start..i].trim_end_matches(['.', ',']);
            if !raw.is_empty() && raw.bytes().any(|b| b.is_ascii_digit()) {
                set.insert(raw.replace(',', ""));
            }
        } else {
            i += 1;
        }
    }
    set
}

fn build_critic_markup_diff(original: &str, revised: &str) -> String {
    if original.trim() == revised.trim() {
        return revised.to_string();
    }
    let old_words: Vec<&str> = original.split_whitespace().collect();
    let new_words: Vec<&str> = revised.split_whitespace().collect();
    let mut prefix = 0usize;
    while prefix < old_words.len()
        && prefix < new_words.len()
        && old_words[prefix] == new_words[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (old_words.len() - prefix)
        && suffix < (new_words.len() - prefix)
        && old_words[old_words.len() - 1 - suffix] == new_words[new_words.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mut parts = Vec::new();
    if prefix > 0 {
        parts.push(old_words[..prefix].join(" "));
    }
    let del = &old_words[prefix..old_words.len() - suffix];
    let ins = &new_words[prefix..new_words.len() - suffix];
    if !del.is_empty() && !ins.is_empty() {
        parts.push(format!("{{~~{}~>{}~~}}", del.join(" "), ins.join(" ")));
    } else if !del.is_empty() {
        parts.push(format!("{{--{}--}}", del.join(" ")));
    } else if !ins.is_empty() {
        parts.push(format!("{{++{}++}}", ins.join(" ")));
    }
    if suffix > 0 {
        parts.push(old_words[old_words.len() - suffix..].join(" "));
    }
    parts.join(" ")
}

/// Recursively lists constituent project files & nested directories as JSON (skips hidden dot-entries).
pub fn build_project_tree_json(root: &Path, dir: &Path, depth: usize) -> JsonValue {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    if depth <= 6 {
        if let Ok(entries) = fs::read_dir(dir) {
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if name.starts_with('.')
                    || matches!(name.as_str(), "target" | "node_modules" | "__pycache__")
                {
                    continue;
                }
                let path = ent.path();
                if fs::symlink_metadata(&path)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(true)
                {
                    continue;
                }
                let rel = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if path.is_dir() {
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), JsonValue::String(name.clone()));
                    m.insert("path".into(), JsonValue::String(rel));
                    m.insert("kind".into(), JsonValue::String("dir".into()));
                    m.insert(
                        "children".into(),
                        build_project_tree_json(root, &path, depth + 1),
                    );
                    dirs.push((name, JsonValue::Object(m)));
                } else if path.is_file() {
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let size = ent.metadata().map(|md| md.len()).unwrap_or(0);
                    let mut m = BTreeMap::new();
                    m.insert("name".into(), JsonValue::String(name.clone()));
                    m.insert("path".into(), JsonValue::String(rel));
                    m.insert("kind".into(), JsonValue::String("file".into()));
                    m.insert("ext".into(), JsonValue::String(ext));
                    m.insert("bytes".into(), JsonValue::Number(size as f64));
                    files.push((name, JsonValue::Object(m)));
                }
            }
        }
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut all: Vec<JsonValue> = dirs.into_iter().map(|(_, v)| v).collect();
    all.extend(files.into_iter().map(|(_, v)| v));
    JsonValue::Array(all)
}

// ---------------------------------------------------------------------------
// HTTP Parsing, Encoding & Response Helpers
// ---------------------------------------------------------------------------

fn json_ok(val: JsonValue) -> (u16, &'static str, &'static str, Vec<u8>) {
    (
        200,
        "OK",
        "application/json; charset=utf-8",
        val.to_compact_string().into_bytes(),
    )
}

fn error_json(code: &str, message: &str) -> Vec<u8> {
    let mut m = BTreeMap::new();
    m.insert("error".into(), JsonValue::String(message.to_string()));
    m.insert("code".into(), JsonValue::String(code.to_string()));
    JsonValue::Object(m).to_compact_string().into_bytes()
}

fn error_response(e: &HeyHoError) -> (u16, &'static str, &'static str, Vec<u8>) {
    let status = e.http_status();
    let reason = http_reason(status);
    let mut m = BTreeMap::new();
    m.insert("error".into(), JsonValue::String(e.to_string()));
    m.insert("code".into(), JsonValue::String(e.code().into()));
    m.insert(
        "hint".into(),
        JsonValue::String(e.remediation_hint().into()),
    );
    (
        status,
        reason,
        "application/json; charset=utf-8",
        JsonValue::Object(m).to_compact_string().into_bytes(),
    )
}

fn http_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        423 => "Locked",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn handle_json_body<F>(body: &[u8], f: F) -> (u16, &'static str, &'static str, Vec<u8>)
where
    F: FnOnce(&JsonValue) -> Result<(&'static str, Vec<u8>)>,
{
    handle_json_status_body(body, |v| {
        let (ctype, bytes) = f(v)?;
        Ok((200, "OK", ctype, bytes))
    })
}

fn handle_json_status_body<F>(body: &[u8], f: F) -> (u16, &'static str, &'static str, Vec<u8>)
where
    F: FnOnce(&JsonValue) -> Result<(u16, &'static str, &'static str, Vec<u8>)>,
{
    let body_str = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => {
            return (
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                error_json("HH-E009", "request body is not valid UTF-8"),
            )
        }
    };
    let val = match parse_json(body_str) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                "Bad Request",
                "application/json; charset=utf-8",
                error_json("HH-E009", &format!("invalid JSON body: {e}")),
            )
        }
    };
    match f(&val) {
        Ok(resp) => resp,
        Err(e) => error_response(&e),
    }
}

fn read_http_request(
    stream: &mut TcpStream,
) -> std::result::Result<ParsedHttpRequest, ReadRequestError> {
    // Enforce a single wall-clock slowloris deadline across both header and body reads so a
    // trickle-feeding client cannot hold a worker thread indefinitely across multiple `read()` calls.
    let deadline = Instant::now() + SOCKET_IO_TIMEOUT;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;

    loop {
        if Instant::now() > deadline {
            return Err(ReadRequestError::Timeout);
        }
        let n = match stream.read(&mut chunk) {
            Ok(0) => return Err(ReadRequestError::BadRequest("empty HTTP request".into())),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadRequestError::Timeout);
            }
            Err(e) => return Err(ReadRequestError::BadRequest(format!("I/O error: {e}"))),
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadRequestError::HeadersTooLarge);
        }
    }

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ReadRequestError::BadRequest("non-UTF-8 HTTP headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("missing HTTP request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("missing HTTP method".into()))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| ReadRequestError::BadRequest("missing HTTP path".into()))?
        .to_string();

    let mut headers = BTreeMap::new();
    let mut content_len: Option<usize> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadRequestError::BadRequest(
                "malformed HTTP header line".into(),
            ));
        };
        let key_lower = k.trim().to_ascii_lowercase();
        let val_trimmed = v.trim().to_string();
        if key_lower == "transfer-encoding" && val_trimmed.to_ascii_lowercase().contains("chunked")
        {
            return Err(ReadRequestError::LengthRequired);
        }
        if key_lower == "content-length" {
            // Reject conflicting duplicate `Content-Length` headers to prevent HTTP request smuggling.
            let parsed = val_trimmed.parse::<usize>().map_err(|_| {
                ReadRequestError::BadRequest("invalid Content-Length header".into())
            })?;
            if let Some(prev) = content_len {
                if prev != parsed {
                    return Err(ReadRequestError::BadRequest(
                        "conflicting Content-Length headers".into(),
                    ));
                }
            }
            content_len = Some(parsed);
        }
        headers.insert(key_lower, val_trimmed);
    }

    let expected_len = content_len.unwrap_or(0);
    if expected_len > MAX_BODY_BYTES {
        return Err(ReadRequestError::PayloadTooLarge);
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    if body.len() > MAX_BODY_BYTES {
        return Err(ReadRequestError::PayloadTooLarge);
    }
    while body.len() < expected_len {
        if Instant::now() > deadline {
            return Err(ReadRequestError::Timeout);
        }
        let remaining = expected_len - body.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(ReadRequestError::Timeout);
            }
            Err(e) => {
                return Err(ReadRequestError::BadRequest(format!(
                    "body read error: {e}"
                )))
            }
        }
    }
    body.truncate(expected_len);

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) -> Result<()> {
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Content-Security-Policy: default-src 'self' 'unsafe-inline' blob: data:; connect-src 'self';\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

fn parse_query_param(full_path: &str, key: &str) -> Option<String> {
    let (_, query) = full_path.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            return percent_decode(v);
        }
    }
    None
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn to_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err(HeyHoError::InvalidFormat("invalid base64 length".into()));
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (idx, &b) in chunk.iter().enumerate() {
            if b == b'=' {
                if idx < 2 {
                    return Err(HeyHoError::InvalidFormat("invalid base64 padding".into()));
                }
                pad += 1;
                vals[idx] = 0;
            } else {
                if pad > 0 {
                    return Err(HeyHoError::InvalidFormat("misplaced base64 padding".into()));
                }
                vals[idx] = match b {
                    b'A'..=b'Z' => b - b'A',
                    b'a'..=b'z' => b - b'a' + 26,
                    b'0'..=b'9' => b - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => return Err(HeyHoError::InvalidFormat("invalid base64 character".into())),
                };
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_temp_root(label: &str) -> PathBuf {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("heyho_srv_{label}_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn send_raw_http(addr: SocketAddr, raw_req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        String::from_utf8_lossy(&resp).into_owned()
    }

    fn make_req(
        method: &str,
        path: &str,
        host: &str,
        origin: Option<&str>,
        token: Option<&str>,
        body: &[u8],
    ) -> ParsedHttpRequest {
        let mut headers = BTreeMap::new();
        headers.insert("host".into(), host.to_string());
        if let Some(o) = origin {
            headers.insert("origin".into(), o.to_string());
        }
        if let Some(t) = token {
            headers.insert("x-heyho-token".into(), t.to_string());
        }
        ParsedHttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            headers,
            body: body.to_vec(),
        }
    }

    #[test]
    fn cb01_defeats_bad_host_bad_origin_missing_token_dotgit_and_traversal() {
        let root = make_temp_root("cb01");
        let state = ServerState::new(root.clone(), 41234).unwrap();
        let valid_host = "127.0.0.1:41234";
        let tok = state.session_token.as_str();

        // 1. Bad Host (DNS rebinding) -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "GET",
                "/api/health",
                "evil.example.com:41234",
                None,
                None,
                b"",
            ),
            &state,
        );
        assert_eq!(st, 403);

        // Host missing port -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req("GET", "/api/health", "127.0.0.1", None, None, b""),
            &state,
        );
        assert_eq!(st, 403);

        // 2. Bad Origin (CSRF) -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                valid_host,
                Some("https://attacker.tld"),
                Some(tok),
                br#"{"path":"a.md","content":"x"}"#,
            ),
            &state,
        );
        assert_eq!(st, 403);

        // 3. Missing or wrong X-HeyHo-Token on POST -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                valid_host,
                Some("http://127.0.0.1:41234"),
                None,
                br#"{"path":"a.md","content":"x"}"#,
            ),
            &state,
        );
        assert_eq!(st, 403);

        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                valid_host,
                None,
                Some("000000000000000000000000000000000000000000000000"),
                br#"{"path":"a.md","content":"x"}"#,
            ),
            &state,
        );
        assert_eq!(st, 403);

        // 4. Write to .git/hooks/pre-commit -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                valid_host,
                None,
                Some(tok),
                br##"{"path":".git/hooks/pre-commit","content":"#!/bin/sh\necho pwn"}"##,
            ),
            &state,
        );
        assert_eq!(st, 403);

        // Write to .heyho-gate.json / .heyho.lock / .heyho-wal -> 403 Forbidden
        for protected in [".heyho-gate.json", ".heyho.lock", ".heyho-wal/x"] {
            let payload = format!(r#"{{"path":"{protected}","content":"bad"}}"#);
            let (st, _, _, _) = process_request(
                &make_req(
                    "POST",
                    "/api/save",
                    valid_host,
                    None,
                    Some(tok),
                    payload.as_bytes(),
                ),
                &state,
            );
            assert_eq!(st, 403, "expected 403 for {protected}");
        }

        // 5. Path traversal `../` -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                valid_host,
                None,
                Some(tok),
                br#"{"path":"../escape.txt","content":"bad"}"#,
            ),
            &state,
        );
        assert_eq!(st, 403);

        let (st, _, _, _) = process_request(
            &make_req(
                "GET",
                "/api/file?path=..%2Fetc%2Fpasswd",
                valid_host,
                None,
                None,
                b"",
            ),
            &state,
        );
        assert_eq!(st, 403);

        // 6. Client-supplied root override -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                valid_host,
                None,
                Some(tok),
                br#"{"root":"/tmp","path":"evil.md","content":"bad"}"#,
            ),
            &state,
        );
        assert_eq!(st, 403);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cb10_enforces_connection_cap_and_16mib_body_limit() {
        let root = make_temp_root("cb10");

        // 1. Concurrency cap (MAX_CONCURRENT_CONNECTIONS = 32)
        let counter = Arc::new(AtomicUsize::new(0));
        let mut guards = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            guards.push(
                ConnectionGuard::try_acquire(&counter, MAX_CONCURRENT_CONNECTIONS)
                    .expect("slot should be available"),
            );
        }
        assert!(
            ConnectionGuard::try_acquire(&counter, MAX_CONCURRENT_CONNECTIONS).is_none(),
            "33rd connection must be rejected"
        );
        drop(guards.pop());
        assert!(
            ConnectionGuard::try_acquire(&counter, MAX_CONCURRENT_CONNECTIONS).is_some(),
            "dropping RAII guard must free a slot"
        );
        drop(guards);
        assert_eq!(counter.load(Ordering::SeqCst), 0);

        // 2. Oversized Content-Length (> 16 MiB) -> 413 Payload Too Large over real loopback TCP
        let (listener, addr, state) = bind_test_listener(root.clone()).unwrap();
        let st_clone = Arc::clone(&state);
        let handle = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_connection(stream, &st_clone);
            }
        });

        let oversized_req = format!(
            "POST /api/save HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nX-HeyHo-Token: {}\r\nContent-Length: {}\r\n\r\n",
            addr.port(),
            state.session_token,
            MAX_BODY_BYTES + 1
        );
        let resp = send_raw_http(addr, &oversized_req);
        assert!(
            resp.starts_with("HTTP/1.1 413 Payload Too Large"),
            "expected 413, got: {resp}"
        );
        handle.join().unwrap();

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ciphergate_returns_423_locked_and_unlocks_cleanly() {
        let root = make_temp_root("gate");
        fs::write(root.join("chapter1.md"), "# Secret Draft\n").unwrap();

        // Enable CipherGate with low test iterations
        ProjectPasswordGate::enable(
            &root,
            "Correct-Horse-42!",
            Some("my hint"),
            false,
            Some(1_000),
        )
        .unwrap();

        let state = ServerState::new(root.clone(), 43210).unwrap();
        let host = "127.0.0.1:43210";
        let tok = state.session_token.as_str();

        // Locked: /api/tree, /api/file, /api/export must return 423 Locked with hint
        let (st_tree, _, _, body_tree) =
            process_request(&make_req("GET", "/api/tree", host, None, None, b""), &state);
        assert_eq!(st_tree, 423);
        let tree_str = String::from_utf8_lossy(&body_tree);
        assert!(tree_str.contains(r#""locked":true"#));
        assert!(tree_str.contains("my hint"));

        let (st_exp, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/export",
                host,
                None,
                Some(tok),
                br##"{"format":"html","markdown":"# Hi"}"##,
            ),
            &state,
        );
        assert_eq!(st_exp, 423);

        // Allowed while locked: /, /api/health, /api/gate/status
        let (st_root, _, _, body_root) =
            process_request(&make_req("GET", "/", host, None, None, b""), &state);
        assert_eq!(st_root, 200);
        assert!(String::from_utf8_lossy(&body_root).contains("window.__HEYHO_TOKEN__"));

        let (st_health, _, _, _) = process_request(
            &make_req("GET", "/api/health", host, None, None, b""),
            &state,
        );
        assert_eq!(st_health, 200);

        let (st_gstat, _, _, body_gstat) = process_request(
            &make_req("GET", "/api/gate/status", host, None, None, b""),
            &state,
        );
        assert_eq!(st_gstat, 200);
        assert!(String::from_utf8_lossy(&body_gstat).contains(r#""locked":true"#));

        // Wrong password -> 401 Unauthorized, remains locked
        let (st_bad, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/gate/unlock",
                host,
                None,
                Some(tok),
                br#"{"password":"wrong-password-1"}"#,
            ),
            &state,
        );
        assert_eq!(st_bad, 401);
        assert!(state.is_gate_blocking());

        // Valid password -> 200 OK & unlocks /api/tree and /api/file
        let (st_ok, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/gate/unlock",
                host,
                None,
                Some(tok),
                br#"{"password":"Correct-Horse-42!"}"#,
            ),
            &state,
        );
        assert_eq!(st_ok, 200);
        assert!(!state.is_gate_blocking());

        let (st_tree2, _, _, body_tree2) =
            process_request(&make_req("GET", "/api/tree", host, None, None, b""), &state);
        assert_eq!(st_tree2, 200);
        assert!(String::from_utf8_lossy(&body_tree2).contains("chapter1.md"));

        // Lock again -> returns 423 Locked
        let (st_lock, _, _, _) = process_request(
            &make_req("POST", "/api/gate/lock", host, None, Some(tok), b"{}"),
            &state,
        );
        assert_eq!(st_lock, 200);
        let (st_tree3, _, _, _) =
            process_request(&make_req("GET", "/api/tree", host, None, None, b""), &state);
        assert_eq!(st_tree3, 423);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn studio_loopback_tcp_and_all_routes_end_to_end() {
        let root = make_temp_root("e2e");
        // Seed a minimal Overleaf project subdir for /api/thesis
        let thesis_dir = root.join("sample_thesis");
        fs::create_dir_all(&thesis_dir).unwrap();
        fs::write(
            thesis_dir.join("main.tex"),
            "\\documentclass{report}\n\\title{Demo Thesis}\n\\author{Researcher}\n\\begin{document}\n\\chapter{Intro}\nHello world.\n\\end{document}\n",
        )
        .unwrap();

        let (listener, addr, state) = bind_test_listener(root.clone()).unwrap();
        let st_clone = Arc::clone(&state);
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept() {
                    let _ = handle_connection(stream, &st_clone);
                }
            }
        });

        // 1. Real TCP GET /api/health with exact Host:<port>
        let req1 = format!(
            "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        );
        let resp1 = send_raw_http(addr, &req1);
        assert!(resp1.contains("200 OK"));
        assert!(resp1.contains(r#""offline":true"#));

        // 2. Real TCP POST /api/mermaid with exact Host + X-HeyHo-Token
        let payload = r#"{"source":"flowchart TD\n  A[One] --> B[Two]","theme":"sepia"}"#;
        let req2 = format!(
            "POST /api/mermaid HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: http://localhost:{}\r\nX-HeyHo-Token: {}\r\nContent-Length: {}\r\n\r\n{payload}",
            addr.port(),
            addr.port(),
            state.session_token,
            payload.len()
        );
        let resp2 = send_raw_http(addr, &req2);
        assert!(resp2.contains("200 OK"));
        assert!(resp2.contains("<svg"));
        handle.join().unwrap();

        // 3. In-process route sweep across all Studio APIs
        let host = format!("127.0.0.1:{}", addr.port());
        let tok = state.session_token.as_str();

        // Save, tree, file, rename, mkdir, delete
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/mkdir",
                &host,
                None,
                Some(tok),
                br#"{"path":"chapters"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);

        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                &host,
                None,
                Some(tok),
                br##"{"path":"chapters/ch1.md","content":"# Chapter 1\n\nBody text.\n"}"##,
            ),
            &state,
        );
        assert_eq!(st, 200);

        let (st, _, _, body) = process_request(
            &make_req(
                "GET",
                "/api/file?path=chapters%2Fch1.md",
                &host,
                None,
                None,
                b"",
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("# Chapter 1"));

        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/rename",
                &host,
                None,
                Some(tok),
                br#"{"from":"chapters/ch1.md","to":"chapters/ch1_renamed.md"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);

        // PolyMorph /api/import
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/import",
                &host,
                None,
                Some(tok),
                br#"{"path":"chapters/ch1_renamed.md"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("Chapter 1"));

        // PolyMorph /api/import: standalone .scrivx bytes, zipped .scriv.zip bytes, and folder files[]
        let encode_base64 = |data: &[u8]| -> String {
            const TBL: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
            for chunk in data.chunks(3) {
                let b0 = u32::from(chunk[0]);
                let b1 = if chunk.len() > 1 {
                    u32::from(chunk[1])
                } else {
                    0
                };
                let b2 = if chunk.len() > 2 {
                    u32::from(chunk[2])
                } else {
                    0
                };
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(TBL[((n >> 18) & 63) as usize] as char);
                out.push(TBL[((n >> 12) & 63) as usize] as char);
                out.push(if chunk.len() > 1 {
                    TBL[((n >> 6) & 63) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    TBL[(n & 63) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let scrivx_xml = r#"<?xml version="1.0" encoding="UTF-8"?><ScrivenerProject Version="2.0"><Binder><BinderItem UUID="AAA-111" Type="Text"><Title>Prologue</Title></BinderItem></Binder></ScrivenerProject>"#;
        let rtf_scene = r"{\rtf1\ansi Opening {\b Scrivener} scene.\par}";
        let scrivx_req = format!(
            r#"{{"filename":"novel.scrivx","content_base64":"{}"}}"#,
            encode_base64(scrivx_xml.as_bytes())
        );
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/import",
                &host,
                None,
                Some(tok),
                scrivx_req.as_bytes(),
            ),
            &state,
        );
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
        let b_str = String::from_utf8_lossy(&body);
        assert!(b_str.contains("Prologue"));
        assert!(b_str.contains("warnings"));

        let mut zw = heyho_core::zip::ZipWriter::new();
        zw.add_stored("novel.scriv/novel.scrivx", scrivx_xml.as_bytes())
            .unwrap();
        zw.add_stored(
            "novel.scriv/Files/Data/AAA-111/content.rtf",
            rtf_scene.as_bytes(),
        )
        .unwrap();
        let scriv_zip = zw.finish().unwrap();
        let zip_req = format!(
            r#"{{"filename":"novel.scriv.zip","content_base64":"{}"}}"#,
            encode_base64(&scriv_zip)
        );
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/import",
                &host,
                None,
                Some(tok),
                zip_req.as_bytes(),
            ),
            &state,
        );
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
        assert!(String::from_utf8_lossy(&body).contains("**Scrivener**"));

        let folder_req = format!(
            r#"{{"folder_name":"novel.scriv","files":[{{"path":"novel.scriv/novel.scrivx","content_base64":"{}"}},{{"path":"novel.scriv/Files/Data/AAA-111/content.rtf","content_base64":"{}"}}]}}"#,
            encode_base64(scrivx_xml.as_bytes()),
            encode_base64(rtf_scene.as_bytes())
        );
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/import",
                &host,
                None,
                Some(tok),
                folder_req.as_bytes(),
            ),
            &state,
        );
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
        assert!(String::from_utf8_lossy(&body).contains("**Scrivener**"));

        // Traversal inside files[] MUST fail closed (403)
        let evil_folder_req = format!(
            r#"{{"folder_name":"evil.scriv","files":[{{"path":"../escape.scrivx","content_base64":"{}"}}]}}"#,
            encode_base64(scrivx_xml.as_bytes())
        );
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/import",
                &host,
                None,
                Some(tok),
                evil_folder_req.as_bytes(),
            ),
            &state,
        );
        assert_eq!(st, 403);

        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/delete",
                &host,
                None,
                Some(tok),
                br#"{"path":"chapters/ch1_renamed.md"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);

        // /api/export across all formats
        for (fmt, magic) in [
            ("docx", b"PK\x03\x04".as_slice()),
            ("odt", b"PK\x03\x04".as_slice()),
            ("pptx", b"PK\x03\x04".as_slice()),
            ("xlsx", b"PK\x03\x04".as_slice()),
            ("epub", b"PK\x03\x04".as_slice()),
        ] {
            let p = format!(
                r##"{{"format":"{fmt}","markdown":"# Title\n\n| A | B |\n|---|---|\n| 1 | 2 |\n"}}"##
            );
            let (st, _, _, body) = process_request(
                &make_req("POST", "/api/export", &host, None, Some(tok), p.as_bytes()),
                &state,
            );
            assert_eq!(st, 200, "export {fmt} failed");
            assert!(body.starts_with(magic));
        }

        // /api/thesis
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/thesis",
                &host,
                None,
                Some(tok),
                br#"{"path":"sample_thesis","mode":"inspect"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("Demo Thesis"));

        // /api/calc
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/calc",
                &host,
                None,
                Some(tok),
                br#"{"csv":"A,B\n10,20\n30,40\n","formula":"=AVERAGE(B2:B3)"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("30"));

        // /api/bib, /api/lint, /api/phishing, /api/doctor, /api/skills, /api/annotate, /api/planning/paradoxes
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/bib",
                &host,
                None,
                Some(tok),
                br#"{"source":"@article{k2026,author={A},title={T},journal={J},year={2026}}","style":"nature"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains(r#""count":1"#));

        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/phishing",
                &host,
                None,
                Some(tok),
                br#"{"text":"Click [https://trusted.org](https://scam.xyz) now."}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("MISMATCHED_LINK_TARGET"));

        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/doctor", &host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("checks"));

        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/skills", &host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body)
            .contains(&format!(r#""count":{}"#, OFFLINE_AI_SKILLS.len())));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wave_q_server_endpoints_and_typography_535_verified() {
        let root = make_temp_root("wave_q_srv");
        let state = ServerState::new(root.clone(), 44556).unwrap();
        let host = "127.0.0.1:44556";
        let tok = state.session_token.as_str();

        // 0. InputFormat::Pdf label
        assert_eq!(input_format_label(InputFormat::Pdf), "pdf");

        // 1. GET /api/skills -> 68 skills & 11 suites
        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/skills", host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        let skills_str = String::from_utf8_lossy(&body);
        assert!(skills_str.contains(r#""count":68"#));
        assert!(skills_str.contains(r#""suite_count":11"#));
        assert!(skills_str.contains("q8_0"));

        // 2. POST /api/skills/route (Always-On Auto-Router + manual pin)
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/skills/route",
                host,
                None,
                Some(tok),
                br#"{"prompt":"audit citations and readability","manuscript":"We tested 505 exomes [@wolberg2026].","model":"smollm2:1.7b-q8_0"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let route_str = String::from_utf8_lossy(&body);
        assert!(route_str.contains(r#""pinned":false"#));
        assert!(route_str.contains("selected_skills"));

        // Missing token on POST /api/skills/route -> 403 Forbidden
        let (st_unauth, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/skills/route",
                host,
                None,
                None,
                br#"{"prompt":"hi"}"#,
            ),
            &state,
        );
        assert_eq!(st_unauth, 403);

        // 3. GET /api/templates -> 50 FormCast templates
        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/templates", host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        let tpl_val = parse_json(&String::from_utf8_lossy(&body)).unwrap();
        assert_eq!(
            tpl_val.get("total_templates").and_then(JsonValue::as_u64),
            Some(50)
        );
        assert_eq!(
            tpl_val
                .get("templates")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(50)
        );

        // 4. POST /api/smartart -> ALL 9 FlowSketch geometric SVG layouts
        for layout in [
            "chevron",
            "cycle",
            "pyramid",
            "funnel",
            "venn",
            "matrix2x2",
            "radial",
            "concentric",
            "pillars",
        ] {
            let payload = format!(
                r##"{{"layout":"{layout}","palette":"okabe_ito","medium":"a4_thesis","outline":"# Demo\n- Alpha | Step 1\n- Beta | Step 2\n- Gamma | Step 3\n- Delta | Step 4\n"}}"##
            );
            let (st, _, _, body) = process_request(
                &make_req(
                    "POST",
                    "/api/smartart",
                    host,
                    None,
                    Some(tok),
                    payload.as_bytes(),
                ),
                &state,
            );
            assert_eq!(st, 200, "smartart layout {layout} failed");
            let s = String::from_utf8_lossy(&body);
            assert!(s.contains("<svg"), "smartart layout {layout} missing <svg");
            assert!(
                s.contains("optical_audit"),
                "smartart layout {layout} missing optical_audit"
            );
        }

        // 5. POST /api/vector/scale across all 7 physical media
        let sample_svg = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 200 100"><rect width="200" height="100" fill="#fff"/><text x="100" y="55" font-size="14">Hey-Ho</text></svg>"##;
        for med in [
            "business_card",
            "journal_single",
            "journal_double",
            "a4_thesis",
            "slide_16x9",
            "a1_poster",
            "a0_poster",
        ] {
            let mut req_map = BTreeMap::new();
            req_map.insert("svg".into(), JsonValue::String(sample_svg.into()));
            req_map.insert("medium".into(), JsonValue::String(med.into()));
            req_map.insert("bleed".into(), JsonValue::Bool(true));
            let payload = JsonValue::Object(req_map).to_compact_string();
            let (st, _, _, body) = process_request(
                &make_req(
                    "POST",
                    "/api/vector/scale",
                    host,
                    None,
                    Some(tok),
                    payload.as_bytes(),
                ),
                &state,
            );
            assert_eq!(st, 200, "vector/scale {med} failed");
            let s = String::from_utf8_lossy(&body);
            assert!(s.contains("<svg"));
            assert!(s.contains("optical_audit"));
        }

        // 6. POST /api/pdf/info (Zero-TeX native PDF inspection)
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/pdf/info",
                host,
                None,
                Some(tok),
                br##"{"markdown":"# PageLens Test\n\nBody paragraph.\n","title":"PageLens Test"}"##,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let pdf_str = String::from_utf8_lossy(&body);
        assert!(pdf_str.contains(r#""page_count":1"#));
        assert!(pdf_str.contains("PageLens"));

        // 7. POST /api/collab/merge (clean disjoint paragraph merge + conflict)
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/collab/merge",
                host,
                None,
                Some(tok),
                br#"{"base":"alpha\n\nbeta\n\ngamma\n","ours":"alpha_ours\n\nbeta\n\ngamma\n","theirs":"alpha\n\nbeta\n\ngamma_theirs\n"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let merge_str = String::from_utf8_lossy(&body);
        assert!(merge_str.contains(r#""clean":true"#), "got: {merge_str}");
        assert!(merge_str.contains("alpha_ours"));
        assert!(merge_str.contains("gamma_theirs"));

        // 8. GET /api/doctor/guide (RigCheck 6 zero-sudo tools)
        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/doctor/guide", host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        let guide_str = String::from_utf8_lossy(&body);
        for tool in [
            "pdflatex",
            "biber",
            "python3",
            "Rscript",
            "mistral.rs",
            "ollama",
        ] {
            assert!(guide_str.contains(tool), "doctor guide missing {tool}");
        }

        // 9. GET /api/typography -> >= 500 symbols (508 clean 14-cat catalog), Hebrew & Rashi fonts
        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/typography", host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        let typo_val = parse_json(&String::from_utf8_lossy(&body)).unwrap();
        let sym_count = typo_val
            .get("symbol_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        assert!(sym_count >= 500, "expected >= 500 symbols, got {sym_count}");
        let cat_count = typo_val
            .get("symbol_categories")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .unwrap_or(0);
        assert!(
            (14..=15).contains(&cat_count),
            "expected clean 14-category symbol catalog (or 15 pre-cleanup), got {cat_count}"
        );
        let font_count = typo_val
            .get("fonts")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len)
            .unwrap_or(0);
        assert!(font_count >= 26, "expected >= 26 fonts, got {font_count}");
        let typo_raw = String::from_utf8_lossy(&body);
        assert!(typo_raw.contains("Noto Rashi Hebrew"));
        assert!(typo_raw.contains("Hebrew Letters & Punctuation"));
        assert!(typo_raw.contains("Hebrew Vowelisation (Niqqud & Vocalised)"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn embedded_noto_rashi_hebrew_font_routes_served_offline() {
        let root = make_temp_root("rashi_font");
        let (listener, addr, state) = bind_test_listener(root.clone()).unwrap();
        let host = format!("127.0.0.1:{}", addr.port());

        // 1. In-process GET for ALL 3 bundled offline Hebrew script font pairs (WOFF + TTF)
        let font_routes: [(&str, &str, &[u8], &[u8]); 6] = [
            (
                "/fonts/NotoRashiHebrew-Regular.woff",
                "font/woff",
                b"wOFF",
                NOTO_RASHI_HEBREW_WOFF,
            ),
            (
                "/fonts/NotoRashiHebrew-Regular.ttf",
                "font/ttf",
                &[0x00, 0x01, 0x00, 0x00],
                NOTO_RASHI_HEBREW_TTF,
            ),
            (
                "/fonts/GveretLevin-Regular.woff",
                "font/woff",
                b"wOFF",
                GVERET_LEVIN_WOFF,
            ),
            (
                "/fonts/GveretLevin-Regular.ttf",
                "font/ttf",
                &[0x00, 0x01, 0x00, 0x00],
                GVERET_LEVIN_TTF,
            ),
            (
                "/fonts/Solitreo-Regular.woff",
                "font/woff",
                b"wOFF",
                SOLITREO_WOFF,
            ),
            (
                "/fonts/Solitreo-Regular.ttf",
                "font/ttf",
                &[0x00, 0x01, 0x00, 0x00],
                SOLITREO_TTF,
            ),
        ];
        for (route, expected_ctype, expected_magic, expected_bytes) in font_routes {
            let (st, reason, ctype, body) =
                process_request(&make_req("GET", route, &host, None, None, b""), &state);
            assert_eq!(st, 200, "route {route} must return 200 OK");
            assert_eq!(reason, "OK");
            assert_eq!(ctype, expected_ctype, "route {route} content-type mismatch");
            assert!(
                body.starts_with(expected_magic),
                "route {route} magic header mismatch"
            );
            assert_eq!(
                body.len(),
                expected_bytes.len(),
                "route {route} byte length mismatch"
            );
        }

        // 2. Real loopback TCP GET /fonts/NotoRashiHebrew-Regular.woff -> HTTP/1.1 200 OK + Content-Type: font/woff + b"wOFF"
        let st_clone = Arc::clone(&state);
        let handle = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let _ = handle_connection(stream, &st_clone);
            }
        });
        let raw_req = format!(
            "GET /fonts/NotoRashiHebrew-Regular.woff HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        );
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(raw_req.as_bytes()).unwrap();
        let mut resp_bytes = Vec::new();
        let _ = s.read_to_end(&mut resp_bytes);
        handle.join().unwrap();

        let hdr_end = find_header_end(&resp_bytes).expect("response must have header delimiter");
        let hdr_str = String::from_utf8_lossy(&resp_bytes[..hdr_end]);
        let payload = &resp_bytes[hdr_end + 4..];
        assert!(
            hdr_str.starts_with("HTTP/1.1 200 OK\r\n"),
            "got header: {hdr_str}"
        );
        assert!(
            hdr_str.contains("Content-Type: font/woff\r\n"),
            "expected Content-Type: font/woff, got: {hdr_str}"
        );
        assert!(
            payload.starts_with(b"wOFF"),
            "TCP payload must start with wOFF magic"
        );
        assert_eq!(payload.len(), NOTO_RASHI_HEBREW_WOFF.len());

        // 3. CipherGate locked: all 6 bundled offline Hebrew script fonts remain accessible (200 OK)
        ProjectPasswordGate::enable(&root, "StrongPass!2026", Some("hint"), false, Some(1_000))
            .unwrap();
        state.session_unlocked.store(false, Ordering::SeqCst);
        for (route, expected_ctype, expected_magic, _) in font_routes {
            let (st, _, ctype, body) =
                process_request(&make_req("GET", route, &host, None, None, b""), &state);
            assert_eq!(
                st, 200,
                "locked CipherGate must still serve bundled font {route}"
            );
            assert_eq!(ctype, expected_ctype);
            assert!(body.starts_with(expected_magic));
        }

        // 4. Studio SPA declares offline @font-face and RTL classes for all 3 Hebrew script fonts
        assert!(STUDIO_HTML.contains("@font-face"));
        assert!(STUDIO_HTML.contains("Noto Rashi Hebrew"));
        assert!(STUDIO_HTML.contains("Gveret Levin"));
        assert!(STUDIO_HTML.contains("Solitreo"));
        assert!(STUDIO_HTML.contains("/fonts/NotoRashiHebrew-Regular.woff"));
        assert!(STUDIO_HTML.contains("/fonts/GveretLevin-Regular.woff"));
        assert!(STUDIO_HTML.contains("/fonts/Solitreo-Regular.woff"));
        assert!(STUDIO_HTML.contains(".rashi-hebrew"));
        assert!(STUDIO_HTML.contains(".ktav-hebrew"));
        assert!(STUDIO_HTML.contains(".solitreo-hebrew"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn critical_2_blocks_internal_symlink_into_dotgit_and_hidden_dirs_with_403() {
        use std::os::unix::fs::symlink;

        let root = make_temp_root("sym_dotgit");
        let git_dir = root.join(".git");
        let github_dir = root.join(".github");
        let vscode_dir = root.join(".vscode");
        let sub_dir = root.join("sub");
        fs::create_dir_all(&git_dir).unwrap();
        fs::create_dir_all(&github_dir).unwrap();
        fs::create_dir_all(&vscode_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(git_dir.join("config"), "[core]\n\tbare = false\n").unwrap();
        fs::write(github_dir.join("workflow.yml"), "name: ci\n").unwrap();
        fs::write(vscode_dir.join("settings.json"), "{}\n").unwrap();
        fs::write(root.join(".heyho-gate.json"), "{\"secret\":true}\n").unwrap();

        // Internal symlinks that stay inside root (passing safe_join) but land in hidden protected dirs!
        symlink("../.git", sub_dir.join("link_git_dir")).unwrap();
        symlink("../.github", sub_dir.join("link_github")).unwrap();
        symlink("../.vscode", sub_dir.join("link_vscode")).unwrap();
        symlink("../.heyho-gate.json", sub_dir.join("link_gate")).unwrap();

        let state = ServerState::new(root.clone(), 45678).unwrap();
        // Mark session unlocked so requests bypass the 423 CipherGate check (triggered by our dummy
        // .heyho-gate.json fixture) and directly exercise resolve_safe_workspace_path's 403 jail.
        state.session_unlocked.store(true, Ordering::SeqCst);
        let host = "127.0.0.1:45678";
        let tok = state.session_token.as_str();

        // 1. GET /api/file via internal symlink to .git/config -> 403 Forbidden
        let (st_get_git, _, _, _) = process_request(
            &make_req(
                "GET",
                "/api/file?path=sub%2Flink_git_dir%2Fconfig",
                host,
                None,
                None,
                b"",
            ),
            &state,
        );
        assert_eq!(
            st_get_git, 403,
            "GET via internal symlink to .git/config must return 403"
        );

        // 2. POST /api/save via internal symlink to non-existent .git/pwn -> 403 Forbidden & file NOT created
        let (st_save_git, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                host,
                None,
                Some(tok),
                br#"{"path":"sub/link_git_dir/pwn","content":"evil"}"#,
            ),
            &state,
        );
        assert_eq!(
            st_save_git, 403,
            "POST /api/save via internal symlink to .git/pwn must return 403"
        );
        assert!(
            !git_dir.join("pwn").exists(),
            ".git/pwn must NOT be created"
        );

        // 3. Nested non-existent leaf under symlinked .git -> 403 Forbidden
        let (st_save_nested, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/save",
                host,
                None,
                Some(tok),
                br##"{"path":"sub/link_git_dir/hooks/pre-commit","content":"#!/bin/sh"}"##,
            ),
            &state,
        );
        assert_eq!(st_save_nested, 403);

        // 4. .github, .vscode, and .heyho-gate.json internal symlinks -> 403 Forbidden
        for rel in [
            "sub%2Flink_github%2Fworkflow.yml",
            "sub%2Flink_vscode%2Fsettings.json",
            "sub%2Flink_gate",
        ] {
            let (st, _, _, _) = process_request(
                &make_req(
                    "GET",
                    &format!("/api/file?path={rel}"),
                    host,
                    None,
                    None,
                    b"",
                ),
                &state,
            );
            assert_eq!(st, 403, "expected 403 for internal symlink GET {rel}");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parity_37_of_37_all_13_new_api_endpoints_verified() {
        let root = make_temp_root("parity37");
        fs::write(
            root.join("note_a.md"),
            "# Note A\n\nLinks to [[Note B]] #research/cnv.\n",
        )
        .unwrap();
        fs::write(
            root.join("note_b.md"),
            "# Note B\n\nMentions Note A and [[Note A]] #genomics.\n",
        )
        .unwrap();

        let state = ServerState::new(root.clone(), 46789).unwrap();
        let host = "127.0.0.1:46789";
        let tok = state.session_token.as_str();

        // Auth guard check: missing token on a new endpoint -> 403
        let (st_unauth, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/scenescript",
                host,
                None,
                None,
                br#"{"source":"INT. LAB - DAY"}"#,
            ),
            &state,
        );
        assert_eq!(st_unauth, 403);

        // 1. POST /api/scenescript
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/scenescript",
                host,
                None,
                Some(tok),
                br#"{"source":"Title: Demo Script\nAuthor: Writer\n\nINT. LAB - NIGHT\n\nDR. MOKOENA\nWe found the locus.\n"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("SceneScript"));
        assert!(s.contains("DR. MOKOENA"));
        assert!(s.contains("html_preview"));

        // 2. POST /api/fractal
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/fractal",
                host,
                None,
                Some(tok),
                br#"{"title":"Genome Odyssey","author":"YAW","one_sentence_premise":"A bioinformatician unites eight callers.","scene_spreadsheet":[{"id":"s1","chapter":1,"order":1,"pov_character":"Mokoena","title":"Anomaly","summary":"First CNV discovery","word_target":1500}]}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("FractalPlan"));
        assert!(s.contains("corkboard_cards"));
        assert!(s.contains("compiled_markdown"));

        // 3. POST /api/castbook
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/castbook",
                host,
                None,
                Some(tok),
                br#"{"characters":[{"name":"Dr. Mokoena","aka":"Mokoena","description":"Lead geneticist"}],"locations":[{"name":"Johannesburg Lab","description":"Genomics center"}],"manuscript":"Dr. Mokoena entered the Johannesburg Lab. Mokoena checked the exome."}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("CastBook"));
        assert!(s.contains("yw7_xml"));
        assert!(s.contains(r#""total_mentions":3"#), "got: {s}");

        // 4. POST /api/prosepulse
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/prosepulse",
                host,
                None,
                Some(tok),
                br##"{"text":"# Chapter 1\n\n\"Look at the plot,\" she said. The curve climbed steeply. Then silence fell across the bench.\n\n# Chapter 2\n\nThe validation cohort was analyzed carefully using robust statistical inference."}"##,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("ProsePulse"));
        assert!(s.contains("burstiness"));
        assert!(s.contains("<svg"));

        // 5. POST /api/dataloom
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/dataloom",
                host,
                None,
                Some(tok),
                br#"{"csv":"Caller,Cohort,F1\nA,UK,0.81\nB,UK,0.91\nC,AFR,0.95\n","action":"filter","column":"F1","op":"gt","value":0.85}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("DataLoom"));
        assert!(s.contains(r#""output_rows":2"#), "got: {s}");
        assert!(s.contains("output_sha256"));

        // 6. POST /api/statlens (all 5 tests)
        for payload in [
            r#"{"test":"descriptive","x":[10,20,30,40,50]}"#,
            r#"{"test":"welch_t","x":[10,12,11,13],"y":[20,22,21,23]}"#,
            r#"{"test":"pearson","x":[1,2,3,4,5],"y":[2,4,6,8,10]}"#,
            r#"{"test":"ols","x":[1,2,3,4,5],"y":[3,5,7,9,11]}"#,
            r#"{"test":"anova","groups":[[1,2,3],[10,11,12],[20,21,22]]}"#,
        ] {
            let (st, _, _, body) = process_request(
                &make_req(
                    "POST",
                    "/api/statlens",
                    host,
                    None,
                    Some(tok),
                    payload.as_bytes(),
                ),
                &state,
            );
            assert_eq!(st, 200, "statlens failed for {payload}");
            assert!(String::from_utf8_lossy(&body).contains("StatLens"));
        }

        // 7. POST /api/metricboard
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/metricboard",
                host,
                None,
                Some(tok),
                br##"{"markdown":"# Title\n\nBody [@ref2026].\n\n![fig](a.svg)\n\n| A | B |\n|---|---|\n| 1 | 2 |\n","csv":"A,B\n1,2\n3,4\n"}"##,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("MetricBoard"));
        assert!(s.contains("dashboard_html"));
        assert!(s.contains(r#""citations":1"#));

        // 8. POST /api/labbench
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/labbench",
                host,
                None,
                Some(tok),
                br#"{"source":"```python\nimport math\n=SUM(A2:A3)\n```","csv":"A\n10\n20\n","language":"python"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("LabBench"));
        assert!(s.contains("python_available"));
        assert!(s.contains("r_available"));
        assert!(s.contains("30"));

        // 9. POST /api/nexusgraph
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/nexusgraph",
                host,
                None,
                Some(tok),
                br#"{"scan_workspace":true}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("NexusGraph"));
        assert!(s.contains("<svg"));
        assert!(s.contains(r#""note_count":2"#), "got: {s}");

        // 10. POST /api/memodeck (extract + SM-2 review)
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/memodeck",
                host,
                None,
                Some(tok),
                br#"{"action":"extract","text":"Q: What is F1?\nA: Harmonic mean of precision and recall.\n\nThe {{c1::CatBoost}} classifier filters CNVs.\n"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("MemoDeck"));
        assert!(s.contains(r#""card_count":2"#), "got: {s}");

        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/memodeck",
                host,
                None,
                Some(tok),
                br#"{"action":"review","card_id":"c1","quality":5,"repetitions":1,"interval_days":1,"ease_factor":2.5}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains(r#""interval_days":6"#));

        // 11. POST /api/trackboard
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/trackboard",
                host,
                None,
                Some(tok),
                br##"{"markdown":"# PhD Board\n\n## Drafting [col:draft] [wip:2]\n- [ ] [id:t1] [P:High] Ch 4 [start:2026-06-01] [due:2026-06-15] [progress:50%]\n","today":"2026-06-05","deadline":"2026-06-30","word_current":25000,"word_target":50000}"##,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("TrackBoard"));
        assert!(s.contains("<svg"));
        assert!(s.contains(r#""days_remaining":25"#), "got: {s}");

        // 12. POST /api/proofseal (seal + valid verify + tamper detect)
        let (st, _, _, seal_body) = process_request(
            &make_req(
                "POST",
                "/api/proofseal",
                host,
                None,
                Some(tok),
                br#"{"action":"seal","content":"Verified manuscript v1","label":"draft.md"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let seal_val = parse_json(&String::from_utf8_lossy(&seal_body)).unwrap();
        let rcpt = seal_val.get("receipt").unwrap().clone();

        let mut verify_ok_map = BTreeMap::new();
        verify_ok_map.insert("action".into(), JsonValue::String("verify".into()));
        verify_ok_map.insert("receipt".into(), rcpt.clone());
        verify_ok_map.insert(
            "content".into(),
            JsonValue::String("Verified manuscript v1".into()),
        );
        let (st, _, _, vbody) = process_request(
            &make_req(
                "POST",
                "/api/proofseal",
                host,
                None,
                Some(tok),
                JsonValue::Object(verify_ok_map)
                    .to_compact_string()
                    .as_bytes(),
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&vbody).contains(r#""is_valid":true"#));

        let mut verify_bad_map = BTreeMap::new();
        verify_bad_map.insert("action".into(), JsonValue::String("verify".into()));
        verify_bad_map.insert("receipt".into(), rcpt);
        verify_bad_map.insert(
            "content".into(),
            JsonValue::String("Verified manuscript v2 TAMPERED".into()),
        );
        let (st, _, _, vbody_bad) = process_request(
            &make_req(
                "POST",
                "/api/proofseal",
                host,
                None,
                Some(tok),
                JsonValue::Object(verify_bad_map)
                    .to_compact_string()
                    .as_bytes(),
            ),
            &state,
        );
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&vbody_bad).contains(r#""is_valid":false"#));

        // 13. POST /api/chronodiff
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/chronodiff",
                host,
                None,
                Some(tok),
                br#"{"old_text":"Line one\nLine two\n","new_text":"Line one\nLine two edited\nLine three\n"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let s = String::from_utf8_lossy(&body);
        assert!(s.contains("ChronoDiff"));
        assert!(s.contains("unified_diff"));
        assert!(s.contains("critic_markup"));

        // Verify Studio SPA includes all 13 new endpoints + RelaySync + RT2 security hardening (#13, #18)
        for ep in [
            "/api/scenescript",
            "/api/fractal",
            "/api/castbook",
            "/api/prosepulse",
            "/api/dataloom",
            "/api/statlens",
            "/api/metricboard",
            "/api/labbench",
            "/api/nexusgraph",
            "/api/memodeck",
            "/api/trackboard",
            "/api/proofseal",
            "/api/chronodiff",
            "/api/collab/merge",
        ] {
            assert!(
                STUDIO_HTML.contains(ep),
                "studio.html missing endpoint {ep}"
            );
        }
        assert!(STUDIO_HTML.contains("safeHexColor"));
        assert!(STUDIO_HTML.contains("&#39;"));
        assert!(!STUDIO_HTML.contains("<pre[\\s\\S]*?"));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn rt3_h1_blocks_delete_and_rename_on_symlink_targets_preserving_real_dir() {
        use std::os::unix::fs::symlink;

        let root = make_temp_root("rt3_h1_symlink");
        let real_dir = root.join("real_dir");
        let sub_dir = root.join("sub");
        fs::create_dir_all(&real_dir).unwrap();
        fs::create_dir_all(&sub_dir).unwrap();
        let keep_path = real_dir.join("keep.md");
        fs::write(&keep_path, "# Precious Manuscript\n").unwrap();

        // Internal symlinks inside workspace root
        symlink("../real_dir", sub_dir.join("link_dir")).unwrap();
        symlink("../real_dir/keep.md", sub_dir.join("link_file.md")).unwrap();

        let state = ServerState::new(root.clone(), 47123).unwrap();
        let host = "127.0.0.1:47123";
        let tok = state.session_token.as_str();

        // 1. POST /api/delete on sub/link_dir -> 403 Forbidden & real_dir/keep.md untouched
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/delete",
                host,
                None,
                Some(tok),
                br#"{"path":"sub/link_dir"}"#,
            ),
            &state,
        );
        assert_eq!(
            st, 403,
            "POST /api/delete on directory symlink must return 403"
        );
        assert!(keep_path.exists(), "real_dir/keep.md must remain untouched");
        assert_eq!(
            fs::read_to_string(&keep_path).unwrap(),
            "# Precious Manuscript\n"
        );

        // 2. POST /api/delete traversing through sub/link_dir/keep.md -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/delete",
                host,
                None,
                Some(tok),
                br#"{"path":"sub/link_dir/keep.md"}"#,
            ),
            &state,
        );
        assert_eq!(
            st, 403,
            "POST /api/delete traversing intermediate symlink must return 403"
        );
        assert!(keep_path.exists(), "real_dir/keep.md must remain untouched");

        // 3. POST /api/delete on file symlink sub/link_file.md -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/delete",
                host,
                None,
                Some(tok),
                br#"{"path":"sub/link_file.md"}"#,
            ),
            &state,
        );
        assert_eq!(st, 403, "POST /api/delete on file symlink must return 403");
        assert!(keep_path.exists(), "real_dir/keep.md must remain untouched");

        // 4. POST /api/rename from sub/link_dir -> 403 Forbidden & real_dir/keep.md untouched
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/rename",
                host,
                None,
                Some(tok),
                br#"{"from":"sub/link_dir","to":"sub/moved_dir"}"#,
            ),
            &state,
        );
        assert_eq!(
            st, 403,
            "POST /api/rename from directory symlink must return 403"
        );
        assert!(keep_path.exists(), "real_dir/keep.md must remain untouched");
        assert!(!sub_dir.join("moved_dir").exists());

        // 5. POST /api/rename from sub/link_dir/keep.md (intermediate symlink) -> 403 Forbidden
        let (st, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/rename",
                host,
                None,
                Some(tok),
                br#"{"from":"sub/link_dir/keep.md","to":"sub/stolen.md"}"#,
            ),
            &state,
        );
        assert_eq!(
            st, 403,
            "POST /api/rename from intermediate symlink path must return 403"
        );
        assert!(keep_path.exists(), "real_dir/keep.md must remain untouched");

        // 6. POST /api/rename into sub/link_dir/pwn.md and onto sub/link_dir -> 403 Forbidden
        for payload in [
            br#"{"from":"real_dir/keep.md","to":"sub/link_dir/pwn.md"}"#.as_slice(),
            br#"{"from":"real_dir/keep.md","to":"sub/link_dir"}"#.as_slice(),
            br#"{"from":"real_dir/keep.md","to":"sub/link_file.md"}"#.as_slice(),
        ] {
            let (st, _, _, _) = process_request(
                &make_req("POST", "/api/rename", host, None, Some(tok), payload),
                &state,
            );
            assert_eq!(
                st, 403,
                "POST /api/rename targeting symlink must return 403"
            );
            assert!(keep_path.exists(), "real_dir/keep.md must remain untouched");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rt3_m2_blocks_control_chars_in_workspace_paths() {
        let root = make_temp_root("rt3_m2_ctrl");
        let state = ServerState::new(root.clone(), 47124).unwrap();
        let host = "127.0.0.1:47124";
        let tok = state.session_token.as_str();

        for (label, raw_json) in [
            (
                "embedded LF",
                br#"{"path":"bad\nname.md","content":"hello"}"#.as_slice(),
            ),
            (
                "embedded CR",
                br#"{"path":"bad\rname.md","content":"hello"}"#.as_slice(),
            ),
            (
                "embedded TAB",
                br#"{"path":"bad\tname.md","content":"hello"}"#.as_slice(),
            ),
            (
                "trailing LF",
                br#"{"path":"bad.md\n","content":"hello"}"#.as_slice(),
            ),
            (
                "leading TAB",
                br#"{"path":"\tbad.md","content":"hello"}"#.as_slice(),
            ),
            (
                "embedded NUL",
                br#"{"path":"bad\u0000name.md","content":"hello"}"#.as_slice(),
            ),
            (
                "embedded ESC",
                br#"{"path":"bad\u001bname.md","content":"hello"}"#.as_slice(),
            ),
        ] {
            let (st, _, _, _) = process_request(
                &make_req("POST", "/api/save", host, None, Some(tok), raw_json),
                &state,
            );
            assert_eq!(
                st, 403,
                "POST /api/save with {label} must return 403 Forbidden"
            );
        }

        for bad_path in [
            "bad\nname.md",
            "bad\rname.md",
            "bad\tname.md",
            "bad\0name.md",
            "bad.md\n",
        ] {
            assert!(
                matches!(
                    resolve_safe_workspace_path(&root, bad_path),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "resolve_safe_workspace_path must reject {bad_path:?}"
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn studio_html_has_localmuse_ai_help_modal_and_routes_work() {
        // 1. Top-bar ? Help button + 2-tab LocalMuse AI Help & Keyboard Shortcuts modal invariants
        for needle in [
            r#"id="btnHelpModal""#,
            r#"title="AI-Powered LocalMuse Help &amp; Keyboard Shortcuts (?)""#,
            ">? Help</button>",
            r#"id="shortcutsModal""#,
            "Ask LocalMuse Help",
            "Keyboard Shortcuts",
            "Powered by LocalMuse Suite A (App Mastery) + 68-Skill Auto-Router",
            r#"id="help-ai-input""#,
            r#"id="btn-help-ai-ask""#,
            r#"data-help-q="Insert equation &amp; LOF/LOT""#,
            r#"data-help-q="Use Cursive Hebrew Ktav / Rashi""#,
            r#"data-help-q="Export Word / PDF / Overleaf""#,
            r#"data-help-q="Password-lock project (CipherGate)""#,
            r#"data-help-q="Set up local AI (mistral.rs / Ollama)""#,
            r#"data-help-q="Troubleshoot error or crash recovery""#,
            "data-help-jump=",
            "runStudioAiHelp",
        ] {
            assert!(
                STUDIO_HTML.contains(needle),
                "studio.html missing LocalMuse Help requirement: {needle}"
            );
        }

        // 2. Script hygiene: exactly 1 <script> / </script>, zero inline onclick=/onerror= in JS
        assert_eq!(STUDIO_HTML.matches("<script>").count(), 1);
        assert_eq!(STUDIO_HTML.matches("</script>").count(), 1);
        let js = STUDIO_HTML
            .split("<script>")
            .nth(1)
            .and_then(|s| s.split("</script>").next())
            .expect("embedded script block");
        let js_lower = js.to_ascii_lowercase();
        assert!(
            !js_lower.contains("onclick="),
            "JS must not emit inline onclick="
        );
        assert!(
            !js_lower.contains("onerror="),
            "JS must not emit inline onerror="
        );
        assert!(
            !js_lower.contains("onload="),
            "JS must not emit inline onload="
        );
        assert!(!js_lower.contains("eval("), "JS must not call eval()");

        // 3. Live in-process verification of POST /api/skills/route + POST /api/ai/run for Suite A Help
        let root = make_temp_root("localmuse_help_routes");
        let state = ServerState::new(root.clone(), 47125).unwrap();
        let host = "127.0.0.1:47125";
        let tok = state.session_token.as_str();

        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/skills/route",
                host,
                None,
                Some(tok),
                br##"{"prompt":"Suite A App Mastery Help: Password-lock project (CipherGate) <img src=x onerror=alert(1)>","manuscript":"# Draft\n\nTest manuscript.","model":"smollm2:1.7b-q8_0"}"##,
            ),
            &state,
        );
        assert_eq!(st, 200, "POST /api/skills/route must succeed");
        let route_s = String::from_utf8_lossy(&body);
        assert!(
            route_s.contains("selected_skills"),
            "missing selected_skills: {route_s}"
        );
        assert!(
            route_s.contains("project_health_safety_advisor"),
            "expected Suite A safety skill: {route_s}"
        );

        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/ai/run",
                host,
                None,
                Some(tok),
                br##"{"skill":"workspace_onboarding_coach","manuscript":"# Draft\n\n$$E=mc^2$$","model":"smollm2:1.7b-q8_0"}"##,
            ),
            &state,
        );
        assert_eq!(st, 200, "POST /api/ai/run must succeed for Suite A skill");
        let ai_s = String::from_utf8_lossy(&body);
        assert!(
            ai_s.contains("workspace_onboarding_coach"),
            "missing Suite A skill id: {ai_s}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn studio_html_has_module_taskbar_modern_localmuse_and_cookbook() {
        for needle in [
            r#"id="module-taskbar""#,
            r#"id="taskbar-shared""#,
            r#"id="taskbar-module""#,
            "function renderModuleTaskbar(",
            "data-tb-action=",
            r#"id="tab-localmuse""#,
            r#"id="lm-chat-thread""#,
            r#"id="lm-pill-composer""#,
            r#"id="lm-slash-menu""#,
            r#"id="lm-inline-builder""#,
            r#"id="lm-attached-chips""#,
            r#"id="btn-lm-send""#,
            "data-lm-starter=",
            r#"id="aiPrompt""#,
            r#"id="aiSkillSelect""#,
            r#"id="aiBackend""#,
            r#"id="aiOut""#,
            "async function runAi(",
            "async function verifyAiDiff(",
            "Prompt Cookbook &amp; Builder",
            "Prompt Cookbook",
            r#"id="helpTabCookbook""#,
            r#"id="helpPanelCookbook""#,
            r#"id="helpPromptBuilder""#,
            "function buildDynamicPrompt(",
        ] {
            assert!(
                STUDIO_HTML.contains(needle),
                "studio.html missing taskbar/LocalMuse/Cookbook requirement: {needle}"
            );
        }

        // Verify all 11 Suites A-K have 36 curated prompts total (Suite C = 6, others = 3)
        let mut total_prompts = 0usize;
        for suite in ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K'] {
            let pat = format!("suite: '{suite}',");
            let count = STUDIO_HTML.matches(&pat).count();
            let expected = if suite == 'C' { 6 } else { 3 };
            assert_eq!(
                count, expected,
                "expected {expected} curated prompts for Suite {suite}, got {count}"
            );
            total_prompts += count;
        }
        assert_eq!(
            total_prompts, 36,
            "expected 36 curated Prompt Cookbook entries"
        );

        // Strict HTML + JS security hygiene: ZERO inline on*= across entire studio.html!
        assert_eq!(STUDIO_HTML.matches("<script>").count(), 1);
        assert_eq!(STUDIO_HTML.matches("</script>").count(), 1);
        let html_lower = STUDIO_HTML.to_ascii_lowercase();
        for forbidden in [
            "onclick=",
            "onerror=",
            "onload=",
            "onchange=",
            "oninput=",
            "eval(",
            "new function",
        ] {
            assert!(
                !html_lower.contains(forbidden),
                "studio.html must not contain {forbidden}"
            );
        }
        for phi in ["egaf", "egan", "d3s"] {
            assert!(
                !html_lower.contains(phi),
                "studio.html must not contain PHI token {phi}"
            );
        }
    }

    #[test]
    fn forensics_2026_watermark_c2pa_and_3source_thesis_routes_and_ciphergate_423_verified() {
        let root = make_temp_root("forensics_2026_srv");
        let state = ServerState::new(root.clone(), 47128).unwrap();
        let host = "127.0.0.1:47128";
        let tok = state.session_token.as_str();

        // 1. Seed synthetic PNG with C2PA caBX + sidecar, plus a .docx thesis source
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        let cabx = b"jumb c2pa.actions.v2 c2pa.hash.data trainedAlgorithmicMedia ML-DSA COSE";
        png.extend_from_slice(&(cabx.len() as u32).to_be_bytes());
        png.extend_from_slice(b"caBX");
        png.extend_from_slice(cabx);
        png.extend_from_slice(&[0u8; 4]);
        fs::write(root.join("fig_c2pa.png"), &png).unwrap();

        let thesis_md = "---\ntitle: UK Thesis\nauthor: Candidate\n---\n\n# Abstract\n\nSummary.\n\n# Chapter 1: Introduction\n\nBody prose.\n";
        let thesis_docx = markdown_to_docx_bytes(thesis_md, &DocxOptions::default()).unwrap();
        fs::write(root.join("Specimen.docx"), &thesis_docx).unwrap();

        // 2. POST /api/watermark (short-text abstention + Unicode hygiene + leaked cruft + UK default)
        let wm_body = br#"{"text":"Short\u200B text with color and https://x.org/ppl-ai-file-upload/a.pdf.","locale":"en-GB","asset_path":"fig_c2pa.png"}"#;
        let (st, _, _, body) = process_request(
            &make_req("POST", "/api/watermark", host, None, Some(tok), wm_body),
            &state,
        );
        assert_eq!(st, 200);
        let wm_json = parse_json(&String::from_utf8_lossy(&body)).unwrap();
        assert_eq!(
            wm_json
                .get("knowledge_baseline_date")
                .and_then(JsonValue::as_str),
            Some("2026-12-24")
        );
        assert_eq!(
            wm_json.get("locale").and_then(JsonValue::as_str),
            Some("en-GB")
        );
        assert_eq!(
            wm_json
                .get("watermark_audit")
                .and_then(|a| a.get("abstained"))
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            wm_json
                .get("c2pa_probe")
                .and_then(|c| c.get("c2pa_manifest_detected"))
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(wm_json
            .get("humanised_text")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .contains("{--color--}{++colour++}"));

        // 3. POST /api/c2pa-probe (workspace jailed file + path traversal blocked with 403)
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/c2pa-probe",
                host,
                None,
                Some(tok),
                br#"{"path":"fig_c2pa.png"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let c2pa_s = String::from_utf8_lossy(&body);
        assert!(c2pa_s.contains("trainedAlgorithmicMedia"));
        assert!(c2pa_s.contains("ML-DSA"));

        let (st_trav, _, _, _) = process_request(
            &make_req(
                "POST",
                "/api/c2pa-probe",
                host,
                None,
                Some(tok),
                br#"{"path":"../etc/passwd"}"#,
            ),
            &state,
        );
        assert_eq!(st_trav, 403);

        // 4. POST /api/thesis 3-Source (.docx -> all: Full PDF + Full DOCX + Split DOCX)
        let (st, _, _, body) = process_request(
            &make_req(
                "POST",
                "/api/thesis",
                host,
                None,
                Some(tok),
                br#"{"path":"Specimen.docx","mode":"all","out_dir":"thesis_out"}"#,
            ),
            &state,
        );
        assert_eq!(st, 200);
        let th_s = String::from_utf8_lossy(&body);
        assert!(th_s.contains(r#""input_kind":"docx""#));
        assert!(th_s.contains("Specimen.pdf"));
        assert!(th_s.contains("Specimen_full.docx"));
        assert!(th_s.contains("01_Chapter_1.docx"));

        // 5. CipherGate lock -> ALL three routes return 423 Locked!
        let _ = ProjectPasswordGate::enable(&root, "Strong-Gate-Pass-2026!", None, false, None)
            .unwrap();
        let locked_state = ServerState::new(root.clone(), 47129).unwrap();
        let ltok = locked_state.session_token.as_str();
        for (ep, payload) in [
            ("/api/watermark", br#"{"text":"hello"}"#.as_slice()),
            ("/api/c2pa-probe", br#"{"path":"fig_c2pa.png"}"#.as_slice()),
            (
                "/api/thesis",
                br#"{"path":"Specimen.docx","mode":"inspect"}"#.as_slice(),
            ),
        ] {
            let (st_locked, _, _, _) = process_request(
                &make_req("POST", ep, "127.0.0.1:47129", None, Some(ltok), payload),
                &locked_state,
            );
            assert_eq!(st_locked, 423, "CipherGate must lock {ep} with 423");
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rt4_server_ciphergate_423_root_override_and_jail_across_all_routes() {
        let root = make_temp_root("rt4_server_sec");
        let outside = make_temp_root("rt4_server_outside");
        fs::write(outside.join("secret.txt"), "OUTSIDE_SECRET").unwrap();
        fs::write(
            outside.join("evil.c2pa"),
            b"jumb c2pa.actions trainedAlgorithmicMedia ML-DSA",
        )
        .unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), "[core]\n").unwrap();
        fs::write(
            root.join("clean.png"),
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00IEND\xaeB`\x82",
        )
        .unwrap();
        fs::write(
            root.join("leak.tex"),
            "\\documentclass{report}\n\\begin{document}\n\\input{.git/config}\n\\end{document}\n",
        )
        .unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("link_escape.md"))
                .unwrap();
            std::os::unix::fs::symlink(outside.join("evil.c2pa"), root.join("clean.png.c2pa"))
                .unwrap();
        }

        let state = ServerState::new(root.clone(), 47133).unwrap();
        let host = "127.0.0.1:47133";
        let tok = state.session_token.as_str();

        // 1. Strict <project_root> jail on /api/watermark, /api/c2pa-probe, /api/thesis, /api/sql
        for (ep, payload) in [
            ("/api/watermark", br#"{"path":"../etc/passwd"}"#.as_slice()),
            ("/api/watermark", br#"{"path":".git/config"}"#.as_slice()),
            (
                "/api/watermark",
                br#"{"text":"hi","asset_path":"../etc/passwd"}"#.as_slice(),
            ),
            (
                "/api/watermark",
                br#"{"text":"hi","root":"/etc"}"#.as_slice(),
            ),
            ("/api/c2pa-probe", br#"{"path":"../etc/passwd"}"#.as_slice()),
            ("/api/c2pa-probe", br#"{"path":".git/config"}"#.as_slice()),
            (
                "/api/c2pa-probe",
                br#"{"path":"clean.png","root":"/etc"}"#.as_slice(),
            ),
            (
                "/api/thesis",
                br#"{"path":"../etc","mode":"inspect"}"#.as_slice(),
            ),
            (
                "/api/thesis",
                br#"{"path":"leak.tex","mode":"inspect"}"#.as_slice(),
            ),
            (
                "/api/thesis",
                br#"{"path":".","figures_dir":"../outside","mode":"inspect"}"#.as_slice(),
            ),
            (
                "/api/thesis",
                br#"{"path":".","tables_dir":"../outside","mode":"inspect"}"#.as_slice(),
            ),
            (
                "/api/thesis",
                br#"{"path":".","out_dir":"../escape_out","mode":"docx"}"#.as_slice(),
            ),
            (
                "/api/sql",
                br#"{"db_path":"../etc/passwd","sql":"SELECT 1"}"#.as_slice(),
            ),
            (
                "/api/chart",
                br#"{"csv":"A,B\nX,1","root":"/etc"}"#.as_slice(),
            ),
            ("/api/lint", br#"{"text":"ok","root":"/etc"}"#.as_slice()),
            (
                "/api/mermaid",
                br#"{"source":"graph TD; A-->B","root":"/etc"}"#.as_slice(),
            ),
        ] {
            let (st, _, _, _) = process_request(
                &make_req("POST", ep, host, None, Some(tok), payload),
                &state,
            );
            assert_eq!(
                st,
                403,
                "expected 403 jail/root-override block on {ep} payload={}",
                String::from_utf8_lossy(payload)
            );
        }

        // Symlink escape on /api/watermark path blocked with 403; symlink .c2pa sidecar never followed
        #[cfg(unix)]
        {
            let (st_sym, _, _, _) = process_request(
                &make_req(
                    "POST",
                    "/api/watermark",
                    host,
                    None,
                    Some(tok),
                    br#"{"path":"link_escape.md"}"#,
                ),
                &state,
            );
            assert_eq!(st_sym, 403);

            let (st_c2pa, _, _, body_c2pa) = process_request(
                &make_req(
                    "POST",
                    "/api/c2pa-probe",
                    host,
                    None,
                    Some(tok),
                    br#"{"path":"clean.png"}"#,
                ),
                &state,
            );
            assert_eq!(st_c2pa, 200);
            let s = String::from_utf8_lossy(&body_c2pa);
            assert!(s.contains(r#""sidecar_found":false"#), "got {s}");
            assert!(s.contains(r#""c2pa_manifest_detected":false"#), "got {s}");
            assert!(s.contains(r#""crypto_markers":[]"#), "got {s}");
        }

        // 2. CipherGate LOCKED -> EVERY protected route returns 423 Locked!
        let _ = ProjectPasswordGate::enable(&root, "RT4-Gate-Passphrase-99!", None, false, None)
            .unwrap();
        let locked_state = ServerState::new(root.clone(), 47134).unwrap();
        let lhost = "127.0.0.1:47134";
        let ltok = locked_state.session_token.as_str();
        for (method, ep, payload) in [
            ("GET", "/api/tree", b"".as_slice()),
            ("GET", "/api/file?path=clean.png", b"".as_slice()),
            ("GET", "/api/doctor", b"".as_slice()),
            ("GET", "/api/skills", b"".as_slice()),
            ("GET", "/api/templates", b"".as_slice()),
            ("POST", "/api/watermark", br#"{"text":"hi"}"#.as_slice()),
            (
                "POST",
                "/api/c2pa-probe",
                br#"{"path":"clean.png"}"#.as_slice(),
            ),
            (
                "POST",
                "/api/thesis",
                br#"{"path":".","mode":"inspect"}"#.as_slice(),
            ),
            (
                "POST",
                "/api/sql",
                br#"{"db_path":"db.sqlite","sql":"SELECT 1"}"#.as_slice(),
            ),
            ("POST", "/api/chart", br#"{"csv":"A,B\nX,1"}"#.as_slice()),
            ("POST", "/api/lint", br#"{"text":"hi"}"#.as_slice()),
            (
                "POST",
                "/api/skills/route",
                br#"{"prompt":"hi"}"#.as_slice(),
            ),
            (
                "POST",
                "/api/export",
                br#"{"format":"html","markdown":"hi"}"#.as_slice(),
            ),
            (
                "POST",
                "/api/save",
                br#"{"path":"a.md","content":"x"}"#.as_slice(),
            ),
        ] {
            let tok_opt = if method == "POST" { Some(ltok) } else { None };
            let (st_l, _, _, _) = process_request(
                &make_req(method, ep, lhost, None, tok_opt, payload),
                &locked_state,
            );
            assert_eq!(
                st_l, 423,
                "CipherGate MUST return 423 Locked for {method} {ep}"
            );
        }

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }
}
