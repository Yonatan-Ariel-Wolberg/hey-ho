//! Zero-cloud, strictly `127.0.0.1`-bound embedded Rust HTTP/1.1 Studio server.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write, safe_join};
use heyho_core::json::{parse_json, JsonValue};
use heyho_core::lan_i18n::I18nCatalog;
use heyho_core::vault::PrivacyPreflightScanner;
use heyho_engines::ai_skills::{run_offline_skill, OFFLINE_AI_SKILLS};
use heyho_engines::bibtex::{
    clean_mendeley_bibtex, find_duplicates, format_bibliography, parse_bibtex, parse_ris,
    CitationStyle,
};
use heyho_engines::charts::{chart_from_csv, render_chart};
use heyho_engines::csl_pdf::render_csl_bundle_json;
use heyho_engines::linter::{lint_text, LintConfig, SpellingLocale};
use heyho_engines::mermaid::{compile_mermaid, MermaidTheme};
use heyho_engines::typography::typography_catalog_to_json;
use heyho_formats::audit::audit_docx;
use heyho_formats::docx::{markdown_to_docx_bytes, DocxOptions};
use heyho_formats::epub::markdown_to_epub_bytes;
use heyho_formats::html::markdown_to_html;
use heyho_formats::latex::markdown_to_latex;
use heyho_formats::odt::markdown_to_odt_bytes;
use heyho_formats::omml::{latex_to_omml, omml_to_latex};
use heyho_formats::pptx::markdown_to_pptx_bytes;
use heyho_formats::preflight::{calculate_kdp_spine, PaperStock};
use heyho_formats::xlsx::{export_xlsx_bytes, spreadsheet_from_markdown_or_csv};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
#[cfg(test)]
use std::net::SocketAddr;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

const STUDIO_HTML: &str = include_str!("../assets/studio.html");
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Runs the embedded Studio server strictly bound to `127.0.0.1:<port>`.
pub fn run_server(port: u16) -> Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    println!("Hey-Ho Studio listening strictly on http://{addr}/ (air-gapped loopback only)");
    println!("Press Ctrl+C to stop.");

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                thread::spawn(move || {
                    let _ = handle_connection(stream);
                });
            }
            Err(e) => {
                eprintln!("accept error: {e}");
            }
        }
    }
    Ok(())
}

/// Spawns a single-request or short-lived loopback server for automated testing.
#[cfg(test)]
pub fn bind_test_listener() -> Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    let addr = listener.local_addr()?;
    Ok((listener, addr))
}

/// Handles a single HTTP/1.1 connection cleanly.
pub fn handle_connection(mut stream: TcpStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;

    let (method, path, body) = match read_http_request(&mut stream) {
        Ok(req) => req,
        Err(e) => {
            write_response(
                &mut stream,
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                format!("{e}").as_bytes(),
            )?;
            return Ok(());
        }
    };

    let (status, reason, ctype, resp_bytes) = dispatch(&method, &path, &body);
    write_response(&mut stream, status, reason, ctype, &resp_bytes)?;
    Ok(())
}

fn dispatch(method: &str, path: &str, body: &[u8]) -> (u16, &'static str, &'static str, Vec<u8>) {
    let clean_path = path.split('?').next().unwrap_or(path);
    match (method, clean_path) {
        ("GET", "/") | ("GET", "/index.html") => (
            200,
            "OK",
            "text/html; charset=utf-8",
            STUDIO_HTML.as_bytes().to_vec(),
        ),
        ("GET", "/api/health") => {
            let mut m = BTreeMap::new();
            m.insert("status".into(), JsonValue::String("ok".into()));
            m.insert(
                "version".into(),
                JsonValue::String(env!("CARGO_PKG_VERSION").into()),
            );
            m.insert("bind".into(), JsonValue::String("127.0.0.1".into()));
            m.insert("offline".into(), JsonValue::Bool(true));
            m.insert("license".into(), JsonValue::String("MIT OR Apache-2.0".into()));
            (
                200,
                "OK",
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            )
        }
        ("POST", "/api/export/docx") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let bytes = markdown_to_docx_bytes(md, &DocxOptions::default())?;
            Ok((
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                bytes,
            ))
        }),
        ("POST", "/api/export/odt") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let bytes = markdown_to_odt_bytes(md)?;
            Ok(("application/vnd.oasis.opendocument.text", bytes))
        }),
        ("POST", "/api/export/pptx") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let bytes = markdown_to_pptx_bytes(md)?;
            Ok((
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                bytes,
            ))
        }),
        ("POST", "/api/export/xlsx") => handle_json_body(body, |v| {
            let src = v
                .get("csv")
                .or_else(|| v.get("markdown"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let book = spreadsheet_from_markdown_or_csv(src);
            let bytes = export_xlsx_bytes(&book)?;
            Ok((
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                bytes,
            ))
        }),
        ("POST", "/api/export/epub") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let bytes = markdown_to_epub_bytes(md)?;
            Ok(("application/epub+zip", bytes))
        }),
        ("POST", "/api/export/latex") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let tex = markdown_to_latex(md, true);
            Ok(("text/plain; charset=utf-8", tex.into_bytes()))
        }),
        ("POST", "/api/export/html") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let fragment = v
                .get("fragment")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let html = markdown_to_html(md, !fragment);
            Ok(("text/html; charset=utf-8", html.into_bytes()))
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
        ("POST", "/api/bibtex") => handle_json_body(body, |v| {
            let src = v.get("source").and_then(JsonValue::as_str).unwrap_or("");
            let style = v
                .get("style")
                .and_then(JsonValue::as_str)
                .map(CitationStyle::parse)
                .unwrap_or(CitationStyle::Apa7);
            let (cleaned, _stats, citations) = if src.contains("TY  - ") {
                let cits = parse_ris(src);
                (heyho_engines::bibtex::to_bibtex(&cits), 0usize, cits)
            } else {
                let (cl, st) = clean_mendeley_bibtex(src);
                let cits = parse_bibtex(&cl);
                (cl, st.fields_stripped, cits)
            };
            let formatted = format_bibliography(&citations, style);
            let dups = find_duplicates(&citations);

            let mut m = BTreeMap::new();
            m.insert("style".into(), JsonValue::String(style.as_str().into()));
            m.insert("count".into(), JsonValue::Number(citations.len() as f64));
            m.insert("cleaned_bibtex".into(), JsonValue::String(cleaned));
            m.insert(
                "formatted".into(),
                JsonValue::Array(formatted.into_iter().map(JsonValue::String).collect()),
            );
            m.insert(
                "duplicates".into(),
                JsonValue::Array(
                    dups.into_iter()
                        .map(|d| JsonValue::String(format!("{}: {}", d.reason, d.keys.join(", "))))
                        .collect(),
                ),
            );
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/audit") => handle_json_body(body, |v| {
            let md = v.get("markdown").and_then(JsonValue::as_str).unwrap_or("");
            let bytes = markdown_to_docx_bytes(md, &DocxOptions::default())?;
            let report = audit_docx(&bytes, Some(md));
            Ok((
                "application/json; charset=utf-8",
                report.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/privacy") => handle_json_body(body, |v| {
            let text = v.get("text").and_then(JsonValue::as_str).unwrap_or("");
            let report = PrivacyPreflightScanner::new().scan_text(text, Some("studio"));
            Ok((
                "application/json; charset=utf-8",
                report.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/omml") => handle_json_body(body, |v| {
            let expr = v.get("latex").and_then(JsonValue::as_str).unwrap_or("");
            let display = v.get("display").and_then(JsonValue::as_bool).unwrap_or(false);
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
        ("POST", "/api/preflight/kdp") => handle_json_body(body, |v| {
            let pages = v.get("pages").and_then(JsonValue::as_f64).unwrap_or(200.0) as u32;
            let w = v.get("trim_width_in").and_then(JsonValue::as_f64).unwrap_or(6.0);
            let h = v.get("trim_height_in").and_then(JsonValue::as_f64).unwrap_or(9.0);
            let stock = v
                .get("stock")
                .and_then(JsonValue::as_str)
                .map(PaperStock::parse)
                .unwrap_or(PaperStock::White);
            let spec = calculate_kdp_spine(pages, w, h, stock, 0.125)?;
            Ok((
                "application/json; charset=utf-8",
                spec.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("GET", "/api/ai/skills") => {
            let list: Vec<JsonValue> = OFFLINE_AI_SKILLS
                .iter()
                .map(|s| {
                    let mut m = BTreeMap::new();
                    m.insert("id".into(), JsonValue::String(s.id.into()));
                    m.insert("name".into(), JsonValue::String(s.name.into()));
                    m.insert("category".into(), JsonValue::String(s.category.into()));
                    JsonValue::Object(m)
                })
                .collect();
            (
                200,
                "OK",
                "application/json; charset=utf-8",
                JsonValue::Array(list).to_compact_string().into_bytes(),
            )
        }
        ("POST", "/api/ai/run") => handle_json_body(body, |v| {
            let skill = v.get("skill").and_then(JsonValue::as_str).unwrap_or("plain_english");
            let text = v.get("text").and_then(JsonValue::as_str).unwrap_or("");
            let model = v.get("model").and_then(JsonValue::as_str).unwrap_or("smollm2:1.7b");
            let res = run_offline_skill(skill, text, model, None)?;
            Ok((
                "application/json; charset=utf-8",
                res.to_json().to_compact_string().into_bytes(),
            ))
        }),
        ("GET", "/api/typography") => (
            200,
            "OK",
            "application/json; charset=utf-8",
            typography_catalog_to_json().to_compact_string().into_bytes(),
        ),
        ("POST", "/api/csl") => handle_json_body(body, |v| {
            let bib = v.get("bibtex").and_then(JsonValue::as_str).unwrap_or("");
            let style = v.get("style").and_then(JsonValue::as_str).unwrap_or("apa7");
            Ok((
                "application/json; charset=utf-8",
                render_csl_bundle_json(bib, style)
                    .to_compact_string()
                    .into_bytes(),
            ))
        }),
        ("GET", "/api/i18n") => {
            let cat = I18nCatalog::builtin();
            let mut m = BTreeMap::new();
            m.insert(
                "locales".into(),
                JsonValue::Array(
                    ["en", "es", "fr", "de", "ar", "he"]
                        .iter()
                        .map(|s| JsonValue::String((*s).into()))
                        .collect(),
                ),
            );
            m.insert("rtl_ar".into(), JsonValue::Bool(I18nCatalog::is_rtl("ar")));
            m.insert("rtl_he".into(), JsonValue::Bool(I18nCatalog::is_rtl("he")));
            m.insert("ar".into(), cat.locale_to_json("ar"));
            (
                200,
                "OK",
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            )
        }
        ("GET", "/api/files/tree") => {
            let root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            let tree = build_project_tree_json(&root, &root, 0);
            (
                200,
                "OK",
                "application/json; charset=utf-8",
                tree.to_compact_string().into_bytes(),
            )
        }
        ("POST", "/api/files/tree") => handle_json_body(body, |v| {
            let root_str = v.get("root").and_then(JsonValue::as_str).unwrap_or(".");
            let root = PathBuf::from(root_str);
            if !root.is_dir() {
                return Err(HeyHoError::InvalidFormat("project root directory does not exist".into()));
            }
            let tree = build_project_tree_json(&root, &root, 0);
            Ok((
                "application/json; charset=utf-8",
                tree.to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/files/read") => handle_json_body(body, |v| {
            let root = PathBuf::from(v.get("root").and_then(JsonValue::as_str).unwrap_or("."));
            let rel = v.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let target = safe_join(&root, rel)?;
            let content = fs::read_to_string(&target)?;
            let mut m = BTreeMap::new();
            m.insert("path".into(), JsonValue::String(rel.to_string()));
            m.insert("content".into(), JsonValue::String(content));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/files/write") => handle_json_body(body, |v| {
            let root = PathBuf::from(v.get("root").and_then(JsonValue::as_str).unwrap_or("."));
            let rel = v.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let content = v.get("content").and_then(JsonValue::as_str).unwrap_or("");
            let target = safe_join(&root, rel)?;
            atomic_write(&target, content)?;
            let mut m = BTreeMap::new();
            m.insert("saved".into(), JsonValue::Bool(true));
            m.insert("path".into(), JsonValue::String(rel.to_string()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        ("POST", "/api/files/mkdir") => handle_json_body(body, |v| {
            let root = PathBuf::from(v.get("root").and_then(JsonValue::as_str).unwrap_or("."));
            let rel = v.get("path").and_then(JsonValue::as_str).unwrap_or("");
            let target = safe_join(&root, rel)?;
            fs::create_dir_all(&target)?;
            let mut m = BTreeMap::new();
            m.insert("created".into(), JsonValue::Bool(true));
            m.insert("path".into(), JsonValue::String(rel.to_string()));
            Ok((
                "application/json; charset=utf-8",
                JsonValue::Object(m).to_compact_string().into_bytes(),
            ))
        }),
        _ => (
            404,
            "Not Found",
            "application/json; charset=utf-8",
            br#"{"error":"endpoint not found"}"#.to_vec(),
        ),
    }
}

/// Recursively lists constituent project files & nested directories as JSON.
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
                    m.insert("children".into(), build_project_tree_json(root, &path, depth + 1));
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

fn handle_json_body<F>(body: &[u8], f: F) -> (u16, &'static str, &'static str, Vec<u8>)
where
    F: FnOnce(&JsonValue) -> Result<(&'static str, Vec<u8>)>,
{
    let body_str = match std::str::from_utf8(body) {
        Ok(s) => s,
        Err(_) => {
            return (
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                b"request body is not valid UTF-8".to_vec(),
            )
        }
    };
    let val = match parse_json(body_str) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                "Bad Request",
                "text/plain; charset=utf-8",
                format!("invalid JSON body: {e}").into_bytes(),
            )
        }
    };
    match f(&val) {
        Ok((ctype, bytes)) => (200, "OK", ctype, bytes),
        Err(e) => (
            422,
            "Unprocessable Entity",
            "text/plain; charset=utf-8",
            format!("{e}").into_bytes(),
        ),
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;

    loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(HeyHoError::InvalidFormat("empty HTTP request".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(HeyHoError::SecurityViolation(
                "HTTP header section too large".into(),
            ));
        }
    }

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HeyHoError::InvalidFormat("non-UTF-8 HTTP headers".into()))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| HeyHoError::InvalidFormat("missing HTTP request line".into()))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| HeyHoError::InvalidFormat("missing HTTP method".into()))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| HeyHoError::InvalidFormat("missing HTTP path".into()))?
        .to_string();

    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0);
            }
        }
    }
    if content_len > MAX_BODY_BYTES {
        return Err(HeyHoError::SecurityViolation(
            "HTTP request body exceeds 16 MiB cap".into(),
        ));
    }

    let body_start = header_end + 4;
    let mut body = buf[body_start..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Ok((method, path, body))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn studio_loopback_health_and_mermaid_api() {
        let (listener, addr) = bind_test_listener().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((stream, _)) = listener.accept() {
                    let _ = handle_connection(stream);
                }
            }
        });

        // 1. GET /api/health
        let mut s1 = TcpStream::connect(addr).unwrap();
        s1.write_all(b"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.contains("200 OK"));
        assert!(resp1.contains(r#""offline":true"#));

        // 2. POST /api/mermaid
        let payload = r#"{"source":"flowchart TD\n  A[One] --> B[Two]","theme":"sepia"}"#;
        let mut s2 = TcpStream::connect(addr).unwrap();
        let req2 = format!(
            "POST /api/mermaid HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        s2.write_all(req2.as_bytes()).unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.contains("200 OK"));
        assert!(resp2.contains("<svg"));

        handle.join().unwrap();
    }

    #[test]
    fn studio_all_rest_endpoints_succeed_in_process() {
        let (st_root, _, ct_root, body_root) = dispatch("GET", "/", b"");
        assert_eq!(st_root, 200);
        assert!(ct_root.starts_with("text/html"));
        assert!(String::from_utf8_lossy(&body_root).contains("Hey-Ho Studio"));

        let md_json = br##"{"markdown":"# Title\n\nBody text.\n\n| A | B |\n|---|---|\n| 1 | 2 |\n"}"##;
        for (ep, magic) in [
            ("/api/export/docx", b"PK\x03\x04".as_slice()),
            ("/api/export/odt", b"PK\x03\x04".as_slice()),
            ("/api/export/pptx", b"PK\x03\x04".as_slice()),
            ("/api/export/xlsx", b"PK\x03\x04".as_slice()),
            ("/api/export/epub", b"PK\x03\x04".as_slice()),
        ] {
            let (st, _, _, body) = dispatch("POST", ep, md_json);
            assert_eq!(st, 200, "endpoint {ep} failed");
            assert!(body.starts_with(magic), "endpoint {ep} did not return ZIP");
        }

        let (st_tex, _, _, body_tex) = dispatch("POST", "/api/export/latex", md_json);
        assert_eq!(st_tex, 200);
        assert!(String::from_utf8_lossy(&body_tex).contains("\\usepackage{pdflscape}"));

        let (st_lint, _, _, body_lint) =
            dispatch("POST", "/api/lint", br#"{"text":"The color was analyzed.","locale":"gb"}"#);
        assert_eq!(st_lint, 200);
        assert!(String::from_utf8_lossy(&body_lint).contains("spelling_issue_count"));

        let (st_bib, _, _, body_bib) = dispatch(
            "POST",
            "/api/bibtex",
            br#"{"source":"@article{k2026,author={A},title={T},journal={J},year={2026}}","style":"nature"}"#,
        );
        assert_eq!(st_bib, 200);
        assert!(String::from_utf8_lossy(&body_bib).contains(r#""count":1"#));

        let (st_chart, _, _, body_chart) = dispatch(
            "POST",
            "/api/chart",
            br#"{"csv":"X,Y\nA,1\nB,2\n","kind":"bar","title":"Demo"}"#,
        );
        assert_eq!(st_chart, 200);
        assert!(String::from_utf8_lossy(&body_chart).contains("<svg"));

        let (st_audit, _, _, body_audit) = dispatch("POST", "/api/audit", md_json);
        assert_eq!(st_audit, 200);
        assert!(String::from_utf8_lossy(&body_audit).contains(r#""passed":true"#));

        // Project File Explorer REST API + path traversal jail check
        let tmp = std::env::temp_dir().join("heyho_file_tree_test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("chapters")).unwrap();
        let root_str = tmp.to_string_lossy().replace('\\', "/");

        let write_body = format!(r##"{{"root":"{root_str}","path":"chapters/ch1.md","content":"# Chapter 1"}}"##);
        let (st_w, _, _, _) = dispatch("POST", "/api/files/write", write_body.as_bytes());
        assert_eq!(st_w, 200);

        let tree_body = format!(r#"{{"root":"{root_str}"}}"#);
        let (st_t, _, _, body_t) = dispatch("POST", "/api/files/tree", tree_body.as_bytes());
        assert_eq!(st_t, 200);
        let tree_str = String::from_utf8_lossy(&body_t);
        assert!(tree_str.contains("chapters/ch1.md"));

        let read_body = format!(r#"{{"root":"{root_str}","path":"chapters/ch1.md"}}"#);
        let (st_r, _, _, body_r) = dispatch("POST", "/api/files/read", read_body.as_bytes());
        assert_eq!(st_r, 200);
        assert!(String::from_utf8_lossy(&body_r).contains("# Chapter 1"));

        let trav_body = format!(r#"{{"root":"{root_str}","path":"../etc/passwd"}}"#);
        let (st_bad, _, _, _) = dispatch("POST", "/api/files/read", trav_body.as_bytes());
        assert_eq!(st_bad, 422);
        let _ = fs::remove_dir_all(&tmp);
    }
}
