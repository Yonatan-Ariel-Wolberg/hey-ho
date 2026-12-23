//! Zero-cloud, strictly `127.0.0.1`-bound embedded Rust HTTP/1.1 Studio server.
//!
//! Security hardening:
//! - CB-01: Strict `Host` (`127.0.0.1:<port>` / `localhost:<port>`) and `Origin` validation,
//!   per-process CSPRNG `X-HeyHo-Token` verified in constant time (`ct_eq`) on every
//!   mutating request, zero client-supplied `root` overrides, strict workspace jail via
//!   `safe_join` + canonical symlink verification, and hard block on `.git`, `.heyho-gate.json`,
//!   `.heyho.lock`, `.heyho-wal`, and all hidden dot-paths.
//! - CB-10: Hard connection concurrency cap (`MAX_CONCURRENT_CONNECTIONS = 32`) via
//!   `Arc<AtomicUsize>` + RAII drop guard (`503 Service Unavailable`), 5-second read/write
//!   timeouts & slowloris deadline, and hard 16 MiB request body cap (`413 Payload Too Large`).
//! - CipherGate: Enforces `423 Locked` across all protected `/api/*` endpoints whenever
//!   `ProjectPasswordGate::is_enabled(&root_dir)` is active and the session is locked.

use heyho_core::collab::merge_three_way_labeled;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write_bytes, safe_join};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::lan_i18n::I18nCatalog;
use heyho_core::planning::PlanningWorkspace;
use heyho_core::vault::{
    csprng_bytes, ct_eq, enforce_rootless_unprivileged, scan_phishing_and_scam_links,
    GateVerifyOutcome, PrivacyPreflightScanner, ProjectPasswordGate,
};
use heyho_core::versioning::WalTransaction;
use heyho_engines::ai_runtime::{estimate_model_ram_gb, DEFAULT_MISTRALRS_ENDPOINT, DEFAULT_OLLAMA_ENDPOINT};
use heyho_engines::ai_skills::{
    chunk_manuscript, get_skill, load_custom_skills, run_auto_routed_skill, run_offline_skill,
    AI_SKILL_SUITES, MAX_AUTO_ROUTE_PROMPT_TOKENS, OFFLINE_AI_SKILLS,
};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, find_duplicates, format_bibliography, parse_bibtex, parse_ris,
    CitationStyle,
};
use heyho_engines::calc_notebook::CalcSheet;
use heyho_engines::charts::{chart_from_csv, render_chart};
use heyho_engines::csl_pdf::{format_in_text_citation, render_csl_bundle_json};
use heyho_engines::data::query_sqlite_readonly;
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_engines::smartart::{
    parse_smartart_outline, render_smartart, SmartArtLayout, SmartArtNode, SmartArtPalette,
    SmartArtSpec,
};
use heyho_engines::svg_annotator::SvgCanvas;
use heyho_engines::typography::typography_catalog_to_json;
use heyho_engines::vector_scale::{
    audit_svg_optical_legibility, scale_svg_for_medium, PHYSICAL_MEDIUM_SPECS,
};
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{
    markdown_to_docx_bytes, sanitize_and_validate_svg, DocxOptions,
};
use heyho_formats::epub::markdown_to_epub_bytes;
use heyho_formats::html::markdown_to_html;
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::omml::{latex_to_omml, omml_to_latex};
use heyho_formats::overleaf::{
    compile_overleaf_to_docx, compile_overleaf_to_pdf, write_overleaf_docx,
    write_overleaf_split_docx, OverleafPartKind, OverleafProject,
};
use heyho_formats::pdf_native::markdown_to_native_pdf_bytes;
use heyho_formats::pdf_toolkit::{
    extract_pdf_annotations, inspect_pdf_pages, read_pdf_metadata,
};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{calculate_kdp_spine, PaperStock};
use heyho_formats::templates::{get_template, templates_catalog_json};
use heyho_formats::universal_import::{
    detect_format, import_any_to_markdown, import_bytes_to_markdown, InputFormat,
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
use std::time::{Duration, Instant};

const STUDIO_HTML: &str = include_str!("../assets/studio.html");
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
        counter
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                if cur < max {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .ok()
            .map(|_| Self {
                counter: Arc::clone(counter),
            })
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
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

    println!(
        "Hey-Ho Studio listening strictly on http://{addr}/ (air-gapped loopback only)"
    );
    println!("Workspace root (jailed): {}", state.root_dir.display());
    if state.is_gate_blocking() {
        println!("CipherGate: LOCKED (unlock in Studio UI or via `hey-ho gate unlock`)");
    }
    println!("Press Ctrl+C to stop.");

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
    Ok(())
}

/// Spawns a loopback listener and jailed `ServerState` for automated tests.
#[cfg(test)]
pub fn bind_test_listener(root_dir: PathBuf) -> Result<(TcpListener, SocketAddr, Arc<ServerState>)> {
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
                    error_json(
                        "HH-E005",
                        "missing or invalid X-HeyHo-Token session header",
                    ),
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

    // 4. CipherGate enforcement: when gated & locked, ONLY /, /index.html, /api/health,
    //    /api/gate/status, and /api/gate/unlock are accessible. Everything else returns 423 Locked.
    if state.is_gate_blocking() {
        let allowed_while_locked = matches!(
            (method, clean_path),
            ("GET", "/")
                | ("GET", "/index.html")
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
                JsonValue::String("MIT OR Apache-2.0".into()),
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
            let st = ProjectPasswordGate::change_password(
                &state.root_dir,
                cur,
                next,
                hint,
                iterations,
            )?;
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

            // Crash-safe write via SafeLedger WalTransaction
            let mut wal = WalTransaction::begin(&state.root_dir)?;
            wal.stage_write(rel, content.as_bytes())?;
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
            let src = resolve_safe_workspace_path(&state.root_dir, from_rel)?;
            let dst = resolve_safe_workspace_path(&state.root_dir, to_rel)?;
            if !src.exists() {
                return Err(HeyHoError::NotFound(format!("source path not found: {from_rel}")));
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

            let bytes: Vec<u8> = if let Some(b64) = v.get("content_base64").and_then(JsonValue::as_str) {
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
                        "supply either 'path', 'content_base64', or 'content'".into(),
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
        // Typeset Studio (`POST /api/thesis` via OverleafProject)
        // -------------------------------------------------------------------
        ("POST", "/api/thesis") => handle_json_body(body, |v| {
            reject_root_override(v)?;
            let rel = v.get("path").and_then(JsonValue::as_str).unwrap_or(".");
            let src_path = if rel.trim().is_empty() || rel.trim() == "." {
                state.root_dir.clone()
            } else {
                resolve_safe_workspace_path(&state.root_dir, rel)?
            };
            let proj = load_overleaf_readonly(&src_path)?;
            let mode = v
                .get("mode")
                .and_then(JsonValue::as_str)
                .unwrap_or("inspect")
                .to_ascii_lowercase();

            if mode == "docx" && v.get("out_dir").is_none() {
                let opts = DocxOptions::default().with_base_dir(&state.root_dir);
                let bytes = compile_overleaf_to_docx(&proj, &opts)?;
                return Ok((
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    bytes,
                ));
            }

            let mut m = BTreeMap::new();
            m.insert("root_name".into(), JsonValue::String(proj.root_name.clone()));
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

            if let Some(out_rel) = v.get("out_dir").and_then(JsonValue::as_str) {
                let out_dir = resolve_safe_workspace_path(&state.root_dir, out_rel)?;
                verify_parent_inside_jail(&state.root_dir, &out_dir)?;
                fs::create_dir_all(&out_dir)?;
                let mut written = Vec::new();
                let opts = DocxOptions::default().with_base_dir(&state.root_dir);
                if matches!(mode.as_str(), "docx" | "all") {
                    let full_docx = out_dir.join(format!("{}_full.docx", proj.root_name));
                    write_overleaf_docx(&proj, &full_docx, &opts)?;
                    written.push(format!("{out_rel}/{}_full.docx", proj.root_name));
                }
                if matches!(mode.as_str(), "split_docx" | "split-docx" | "all") {
                    let files = write_overleaf_split_docx(&proj, &out_dir, &opts)?;
                    for f in files {
                        if let Some(name) = f.file_name().and_then(|n| n.to_str()) {
                            written.push(format!("{out_rel}/{name}"));
                        }
                    }
                }
                if matches!(mode.as_str(), "pdf" | "all") {
                    let pdf_src = if src_path.is_file()
                        && src_path
                            .extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("tex"))
                    {
                        src_path.parent().unwrap_or(&state.root_dir).to_path_buf()
                    } else {
                        src_path.clone()
                    };
                    let pdf_out = out_dir.join(format!("{}.pdf", proj.root_name));
                    let rep = compile_overleaf_to_pdf(&pdf_src, &pdf_out)?;
                    written.push(format!("{out_rel}/{}.pdf", proj.root_name));
                    m.insert(
                        "pdf_pages".into(),
                        JsonValue::Number(rep.page_count_estimate as f64),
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
            let formula = v
                .get("formula")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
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
            m.insert(
                "row_count".into(),
                JsonValue::Number(tbl.rows.len() as f64),
            );
            m.insert("markdown".into(), JsonValue::String(tbl.to_markdown()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/mermaid") => handle_json_body(body, |v| {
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
                let src = v
                    .get("source")
                    .or_else(|| v.get("bibtex"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                let style_str = v
                    .get("style")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("apa7");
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
        // StyleGuard, ShieldScan, PressForge, CareKit
        // -------------------------------------------------------------------
        ("POST", "/api/lint") => handle_json_body(body, |v| {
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
            if let Some(t) = v.get("title").and_then(JsonValue::as_str).filter(|s| !s.trim().is_empty()) {
                spec.title = t.to_string();
            }
            let rendered = render_smartart(&spec)?;
            let include_bleed = v.get("bleed").and_then(JsonValue::as_bool).unwrap_or(false);
            let mut obj = match rendered.to_json() {
                JsonValue::Object(m) => m,
                _ => BTreeMap::new(),
            };
            if let Some(med_str) = v.get("medium").and_then(JsonValue::as_str).filter(|s| !s.trim().is_empty()) {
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
                let title = v.get("title").and_then(JsonValue::as_str).unwrap_or("Document");
                markdown_to_native_pdf_bytes(md, title)?
            } else {
                return Err(HeyHoError::InvalidFormat(
                    "supply 'path', 'content_base64', or 'markdown' for PageLens PDF info".into(),
                ));
            };
            let pages = inspect_pdf_pages(&bytes)?;
            let meta = read_pdf_metadata(&bytes)?;
            let annots = extract_pdf_annotations(&bytes).unwrap_or_default();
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
            m.insert("page_count".into(), JsonValue::Number(pages.len() as f64));
            m.insert("bytes".into(), JsonValue::Number(bytes.len() as f64));
            m.insert("metadata".into(), JsonValue::Object(meta_map));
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
            let ours_lbl = v.get("ours_label").and_then(JsonValue::as_str).unwrap_or("OURS");
            let theirs_lbl = v.get("theirs_label").and_then(JsonValue::as_str).unwrap_or("THEIRS");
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
            let pages = v
                .get("pages")
                .and_then(JsonValue::as_f64)
                .unwrap_or(200.0) as u32;
            let (trim_w, trim_h) = match v.get("trim").and_then(JsonValue::as_str) {
                Some("5x8") => (5.0, 8.0),
                Some("5.5x8.5") => (5.5, 8.5),
                Some("8.5x11") => (8.5, 11.0),
                _ => (
                    v.get("trim_width_in").and_then(JsonValue::as_f64).unwrap_or(6.0),
                    v.get("trim_height_in").and_then(JsonValue::as_f64).unwrap_or(9.0),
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
            m.insert(
                "paradox_count".into(),
                JsonValue::Number(arr.len() as f64),
            );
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
                    sm.insert("skill_count".into(), JsonValue::Number(su.skill_count as f64));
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
            root.insert("max_prompt_tokens".into(), JsonValue::Number(MAX_AUTO_ROUTE_PROMPT_TOKENS as f64));
            root.insert("turbo_eco_quantization".into(), JsonValue::String("q8_0".into()));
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
            let custom_skills = load_custom_skills(&state.root_dir).unwrap_or_default();
            let res = run_auto_routed_skill(prompt, doc_text, model, pin, &custom_skills, None)?;
            let ram = estimate_model_ram_gb(model);
            let mut obj = match res.to_json() {
                JsonValue::Object(m) => m,
                _ => BTreeMap::new(),
            };
            obj.insert("module".into(), JsonValue::String("LocalMuse".into()));
            obj.insert("max_prompt_tokens".into(), JsonValue::Number(MAX_AUTO_ROUTE_PROMPT_TOKENS as f64));
            obj.insert("turbo_eco_quantization".into(), JsonValue::String("q8_0".into()));
            let mut rm = BTreeMap::new();
            rm.insert("model".into(), JsonValue::String(ram.model));
            rm.insert("estimated_ram_gb".into(), JsonValue::Number((ram.estimated_ram_gb * 100.0).round() / 100.0));
            rm.insert("fits_default_16gb".into(), JsonValue::Bool(ram.fits_default_16gb));
            obj.insert("ram_estimate".into(), JsonValue::Object(rm));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(obj).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/skills/prompt") | ("POST", "/api/ai/run") => handle_json_body(body, |v| {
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
            let evidence = v.get("evidence").and_then(JsonValue::as_str).unwrap_or("");
            let prose = v.get("prose").and_then(JsonValue::as_str).unwrap_or("");
            let original = v.get("original").and_then(JsonValue::as_str).unwrap_or("");
            let revised = v.get("revised").and_then(JsonValue::as_str).unwrap_or(prose);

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
        ("GET", "/api/typography") => json_ok(typography_catalog_to_json()),
        ("GET", "/api/i18n") => {
            let cat = I18nCatalog::builtin();
            let loc = parse_query_param(full_path, "locale").unwrap_or_else(|| "en".into());
            json_ok(cat.locale_to_json(&loc))
        }
        ("POST", "/api/i18n") => handle_json_body(body, |v| {
            let loc = v.get("locale").and_then(JsonValue::as_str).unwrap_or("en");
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

/// Validates that `rel` is a portable relative workspace path that NEVER touches `.git`,
/// `.heyho-gate.json`, `.heyho.lock`, `.heyho-wal`, or any hidden system dot-entry,
/// then resolves and verifies containment inside `root` via `safe_join`.
pub fn resolve_safe_workspace_path(root: &Path, rel: &str) -> Result<PathBuf> {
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
        let lower = segment.to_ascii_lowercase();
        if segment.starts_with('.')
            || matches!(
                lower.as_str(),
                ".git"
                    | ".heyho"
                    | ".heyho-gate.json"
                    | ".heyho.lock"
                    | ".heyho.lock.reclaim"
                    | ".heyho-wal"
            )
        {
            return Err(HeyHoError::SecurityViolation(format!(
                "access to protected hidden/system path '{rel}' is blocked"
            )));
        }
    }
    for comp in Path::new(trimmed).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(HeyHoError::SecurityViolation(format!(
                "path traversal component rejected: '{rel}'"
            )));
        }
    }
    safe_join(root, trimmed)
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
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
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
            _ => Err(HeyHoError::InvalidFormat(format!(
                "Typeset Studio expects a project directory, .zip, or .tex file: {}",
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
    m.insert("hint".into(), JsonValue::String(e.remediation_hint().into()));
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

fn read_http_request(stream: &mut TcpStream) -> std::result::Result<ParsedHttpRequest, ReadRequestError> {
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
            return Err(ReadRequestError::BadRequest("malformed HTTP header line".into()));
        };
        let key_lower = k.trim().to_ascii_lowercase();
        let val_trimmed = v.trim().to_string();
        if key_lower == "transfer-encoding" && val_trimmed.to_ascii_lowercase().contains("chunked") {
            return Err(ReadRequestError::LengthRequired);
        }
        if key_lower == "content-length" {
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
            Err(e) => return Err(ReadRequestError::BadRequest(format!("body read error: {e}"))),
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

fn decode_base64(input: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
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
                    _ => {
                        return Err(HeyHoError::InvalidFormat(
                            "invalid base64 character".into(),
                        ))
                    }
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
        let dir = std::env::temp_dir().join(format!(
            "heyho_srv_{label}_{}_{}",
            std::process::id(),
            seq
        ));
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
            &make_req("GET", "/api/health", "evil.example.com:41234", None, None, b""),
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
                &make_req("POST", "/api/save", valid_host, None, Some(tok), payload.as_bytes()),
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
            &make_req("GET", "/api/file?path=..%2Fetc%2Fpasswd", valid_host, None, None, b""),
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
        ProjectPasswordGate::enable(&root, "Correct-Horse-42!", Some("my hint"), false, Some(1_000))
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

        let (st_health, _, _, _) =
            process_request(&make_req("GET", "/api/health", host, None, None, b""), &state);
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
            &make_req("POST", "/api/mkdir", &host, None, Some(tok), br#"{"path":"chapters"}"#),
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
            &make_req("GET", "/api/file?path=chapters%2Fch1.md", &host, None, None, b""),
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

        let (st, _, _, _) = process_request(
            &make_req("POST", "/api/delete", &host, None, Some(tok), br#"{"path":"chapters/ch1_renamed.md"}"#),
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

        let (st, _, _, body) =
            process_request(&make_req("GET", "/api/doctor", &host, None, None, b""), &state);
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains("checks"));

        let (st, _, _, body) =
            process_request(&make_req("GET", "/api/skills", &host, None, None, b""), &state);
        assert_eq!(st, 200);
        assert!(String::from_utf8_lossy(&body).contains(&format!(r#""count":{}"#, OFFLINE_AI_SKILLS.len())));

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

        // 1. GET /api/skills -> 66 skills & 11 suites
        let (st, _, _, body) =
            process_request(&make_req("GET", "/api/skills", host, None, None, b""), &state);
        assert_eq!(st, 200);
        let skills_str = String::from_utf8_lossy(&body);
        assert!(skills_str.contains(r#""count":66"#));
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
            &make_req("POST", "/api/skills/route", host, None, None, br#"{"prompt":"hi"}"#),
            &state,
        );
        assert_eq!(st_unauth, 403);

        // 3. GET /api/templates -> 50 FormCast templates
        let (st, _, _, body) =
            process_request(&make_req("GET", "/api/templates", host, None, None, b""), &state);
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
                &make_req("POST", "/api/smartart", host, None, Some(tok), payload.as_bytes()),
                &state,
            );
            assert_eq!(st, 200, "smartart layout {layout} failed");
            let s = String::from_utf8_lossy(&body);
            assert!(s.contains("<svg"), "smartart layout {layout} missing <svg");
            assert!(s.contains("optical_audit"), "smartart layout {layout} missing optical_audit");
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
                &make_req("POST", "/api/vector/scale", host, None, Some(tok), payload.as_bytes()),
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

        // 8. GET /api/doctor/guide (CareKit 6 zero-sudo tools)
        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/doctor/guide", host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        let guide_str = String::from_utf8_lossy(&body);
        for tool in ["pdflatex", "biber", "python3", "Rscript", "mistral.rs", "ollama"] {
            assert!(guide_str.contains(tool), "doctor guide missing {tool}");
        }

        // 9. GET /api/typography -> 535 symbols, 15 categories, 26 fonts incl. Noto Rashi Hebrew
        let (st, _, _, body) = process_request(
            &make_req("GET", "/api/typography", host, None, None, b""),
            &state,
        );
        assert_eq!(st, 200);
        let typo_val = parse_json(&String::from_utf8_lossy(&body)).unwrap();
        assert_eq!(typo_val.get("symbol_count").and_then(JsonValue::as_u64), Some(535));
        assert_eq!(
            typo_val
                .get("symbol_categories")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(15)
        );
        assert_eq!(
            typo_val
                .get("fonts")
                .and_then(JsonValue::as_array)
                .map(<[JsonValue]>::len),
            Some(26)
        );
        let typo_raw = String::from_utf8_lossy(&body);
        assert!(typo_raw.contains("Noto Rashi Hebrew"));
        assert!(typo_raw.contains("Hebrew Letters & Punctuation"));
        assert!(typo_raw.contains("Hebrew Vowelisation (Niqqud & Vocalised)"));
        assert!(typo_raw.contains("Hebrew Rashi Script (27 Letters)"));

        let _ = fs::remove_dir_all(&root);
    }
}
