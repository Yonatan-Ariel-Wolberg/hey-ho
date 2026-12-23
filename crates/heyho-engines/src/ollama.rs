//! Pure-Rust Local Offline Ollama Loopback Client (`127.0.0.1:11434` raw HTTP/1.1
//! over `std::net::TcpStream`) with strict loopback air-gap guard and 16 GB RAM-safe tiers.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

const MAX_OLLAMA_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SAFE_MODEL_PARAMS_B: f64 = 14.0;
/// Default idle keep-alive window so model RAM is automatically freed after 3 minutes of inactivity.
pub const TURBO_ECO_KEEP_ALIVE: &str = "3m";
/// High-accuracy 8-bit KV-cache quantization (~50% KV RAM reduction with negligible accuracy drift).
pub const TURBO_ECO_KV_CACHE_TYPE: &str = "q8_0";

/// Task context scope for adaptive `num_ctx` sizing within 16 GB RAM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskContextScope {
    /// Paragraph or selection rewrite (fast `4096`-token window).
    Selection,
    /// Full chapter or section audit (`8192`-token window).
    Chapter,
    /// Multi-chapter synthesis (`16384`-token window when RAM headroom >= 6 GB, else capped to `8192`).
    MultiChapter,
}

/// Accuracy-safe 16 GB laptop Turbo-Eco runtime profile for `LocalMuse` (Ollama & `mistral.rs`).
///
/// Protects host hardware (physical-core-safe thread cap, single loaded model, 3-minute RAM
/// auto-unload) while preserving model accuracy (`q8_0` KV cache, stable prefix reuse, grounded
/// low temperature, adaptive `num_ctx`). Strictly rootless — applied per child process / HTTP call.
#[derive(Clone, Debug, PartialEq)]
pub struct TurboEcoProfile {
    pub flash_attention: bool,
    pub kv_cache_type: &'static str,
    pub max_loaded_models: u8,
    pub num_parallel: u8,
    pub num_thread: usize,
    pub num_ctx: u32,
    pub keep_alive: &'static str,
    pub temperature: f64,
    pub stable_prefix_cache: bool,
}

impl TurboEcoProfile {
    /// Computes an accuracy-safe Turbo-Eco profile tailored to the task scope, logical core count,
    /// and available RAM headroom (GB).
    #[must_use]
    pub fn compute(
        scope: TaskContextScope,
        logical_cores: usize,
        available_ram_gb: Option<f64>,
        creative_mode: bool,
    ) -> Self {
        let num_thread = safe_physical_thread_count(logical_cores);
        let ram_ok_16k = available_ram_gb.map(|gb| gb >= 6.0).unwrap_or(true);
        let num_ctx = match scope {
            TaskContextScope::Selection => 4_096,
            TaskContextScope::Chapter => 8_192,
            TaskContextScope::MultiChapter => {
                if ram_ok_16k {
                    16_384
                } else {
                    8_192
                }
            }
        };
        Self {
            flash_attention: true,
            kv_cache_type: TURBO_ECO_KV_CACHE_TYPE,
            max_loaded_models: 1,
            num_parallel: 1,
            num_thread,
            num_ctx,
            keep_alive: TURBO_ECO_KEEP_ALIVE,
            temperature: if creative_mode { 0.35 } else { 0.2 },
            stable_prefix_cache: true,
        }
    }

    /// Selects a safe adaptive profile based on prompt byte length and detected host parallelism.
    #[must_use]
    pub fn for_prompt_len(prompt_bytes: usize) -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let scope = if prompt_bytes <= 6_000 {
            TaskContextScope::Selection
        } else if prompt_bytes <= 22_000 {
            TaskContextScope::Chapter
        } else {
            TaskContextScope::MultiChapter
        };
        Self::compute(scope, cores, None, false)
    }

    /// Returns rootless child-process environment overrides for Ollama startup
    /// (never modifies system-wide `/etc` or Windows Registry).
    #[must_use]
    pub fn ollama_env_vars(&self) -> Vec<(&'static str, String)> {
        vec![
            (
                "OLLAMA_FLASH_ATTENTION",
                if self.flash_attention { "1" } else { "0" }.to_string(),
            ),
            ("OLLAMA_KV_CACHE_TYPE", self.kv_cache_type.to_string()),
            (
                "OLLAMA_MAX_LOADED_MODELS",
                self.max_loaded_models.to_string(),
            ),
            ("OLLAMA_NUM_PARALLEL", self.num_parallel.to_string()),
            ("OLLAMA_KEEP_ALIVE", self.keep_alive.to_string()),
        ]
    }

    /// Serializes per-request Ollama `options` JSON (`num_ctx`, `num_thread`, `temperature`).
    #[must_use]
    pub fn to_ollama_options_json(&self) -> JsonValue {
        let mut opts = BTreeMap::new();
        opts.insert("num_ctx".into(), JsonValue::Number(f64::from(self.num_ctx)));
        opts.insert(
            "num_thread".into(),
            JsonValue::Number(self.num_thread as f64),
        );
        opts.insert("temperature".into(), JsonValue::Number(self.temperature));
        JsonValue::Object(opts)
    }
}

/// Computes a hardware-protective CPU thread count (`2..=6`, targeting physical cores with OS headroom)
/// to avoid hyperthread cache thrashing, thermal throttling, and editor lag on 16 GB laptops.
#[must_use]
pub fn safe_physical_thread_count(logical_cores: usize) -> usize {
    let half = logical_cores / 2;
    half.clamp(2, 6)
}

/// 16 GB RAM-safe local model tier metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModelTier {
    pub id: &'static str,
    pub model: &'static str,
    pub approx_ram_gb: u8,
    pub role: &'static str,
}

/// Curated 16 GB RAM-safe local open-weight model tiers (zero disallowed vendors).
pub const SAFE_LOCAL_TIERS: [ModelTier; 3] = [
    ModelTier {
        id: "eco",
        model: "smollm2:1.7b",
        approx_ram_gb: 2,
        role: "Fast inline grammar & concise checks",
    },
    ModelTier {
        id: "balanced_16gb",
        model: "phi4-mini",
        approx_ram_gb: 4,
        role: "Balanced academic reasoning & editing",
    },
    ModelTier {
        id: "deep_16gb",
        model: "mistral:7b-instruct",
        approx_ram_gb: 6,
        role: "Deep synthesis & structural review within 16 GB RAM",
    },
];

/// Validates that an Ollama endpoint is strictly bound to IPv4/IPv6 loopback (`127.0.0.1` / `[::1]` / `localhost`).
/// Rejects `0.0.0.0`, external IPs, `https://` TLS downgrade, and cloud domains to enforce air-gapped operation.
pub fn validate_loopback_endpoint(endpoint: &str) -> Result<SocketAddr> {
    let trimmed = endpoint.trim();
    if trimmed.to_ascii_lowercase().starts_with("https://") {
        return Err(HeyHoError::SecurityViolation(format!(
            "HTTPS endpoint '{endpoint}' rejected by plaintext loopback client (use http://127.0.0.1 or http://[::1])"
        )));
    }
    let stripped = trimmed
        .strip_prefix("http://")
        .unwrap_or(trimmed)
        .trim_end_matches('/');

    let host_port = stripped.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err(HeyHoError::SecurityViolation("empty Ollama endpoint".into()));
    }

    if let Some(rest) = host_port.strip_prefix("localhost") {
        let port = if let Some(p) = rest.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| HeyHoError::InvalidFormat("invalid port in Ollama endpoint".into()))?
        } else if rest.is_empty() {
            11434
        } else {
            return Err(HeyHoError::SecurityViolation(format!(
                "non-loopback endpoint rejected: {endpoint}"
            )));
        };
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }

    let addr: SocketAddr = host_port.parse().map_err(|_| {
        HeyHoError::SecurityViolation(format!(
            "air-gap guard rejected non-loopback host '{endpoint}' (only 127.0.0.1 / [::1] allowed)"
        ))
    })?;

    match addr.ip() {
        IpAddr::V4(v4) if v4.is_loopback() => Ok(addr),
        IpAddr::V6(v6) if v6.is_loopback() => Ok(addr),
        _ => Err(HeyHoError::SecurityViolation(format!(
            "air-gap guard rejected non-loopback IP '{}' (loopback only)",
            addr.ip()
        ))),
    }
}

/// Validates a model tag against local-only policy (strictly allows approved 16 GB RAM-safe
/// open-weight local models and blocks cloud/external vendor prefixes or oversized >14B tags).
pub fn validate_safe_local_model(model: &str) -> Result<()> {
    let lower = model.trim().to_ascii_lowercase();
    if lower.is_empty() || lower.contains("://") || lower.contains(' ') {
        return Err(HeyHoError::InvalidFormat(format!(
            "invalid local model identifier: '{model}'"
        )));
    }
    let allowed_prefixes = [
        "smollm2",
        "phi4",
        "phi3",
        "mistral",
        "llama3",
        "gemma",
        "granite",
        "nomic-embed",
    ];
    if !allowed_prefixes.iter().any(|p| lower.starts_with(p)) {
        return Err(HeyHoError::SecurityViolation(format!(
            "model '{model}' is not in the approved local open-weight allowlist"
        )));
    }
    if let Some((_, tag)) = lower.split_once(':') {
        for part in tag.split(|c: char| !c.is_ascii_alphanumeric() && c != '.') {
            if let Some(num_str) = part.strip_suffix('b') {
                if let Ok(params_b) = num_str.parse::<f64>() {
                    if params_b > MAX_SAFE_MODEL_PARAMS_B {
                        return Err(HeyHoError::SecurityViolation(format!(
                            "model '{model}' ({params_b}B parameters) exceeds 16 GB RAM-safe ceiling ({MAX_SAFE_MODEL_PARAMS_B}B)"
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Air-gapped local Ollama client using raw HTTP/1.1 over `TcpStream`.
#[derive(Clone, Debug)]
pub struct OllamaClient {
    addr: SocketAddr,
    timeout: Duration,
}

impl OllamaClient {
    /// Constructs a loopback-validated client (defaults to `http://127.0.0.1:11434`).
    pub fn new(endpoint: &str, timeout_secs: u64) -> Result<Self> {
        let addr = validate_loopback_endpoint(endpoint)?;
        Ok(Self {
            addr,
            timeout: Duration::from_secs(timeout_secs.max(1)),
        })
    }

    /// Default client bound strictly to `127.0.0.1:11434`.
    #[must_use]
    pub fn default_loopback() -> Self {
        Self {
            addr: SocketAddr::from(([127, 0, 0, 1], 11434)),
            timeout: Duration::from_secs(30),
        }
    }

    /// Returns the validated loopback socket address.
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Checks whether a local Ollama daemon is listening on `127.0.0.1:11434`.
    #[must_use]
    pub fn is_available(&self) -> bool {
        self.http_request("GET", "/api/tags", None).is_ok()
    }

    /// Lists locally installed Ollama model names from `GET /api/tags`.
    pub fn list_models(&self) -> Result<Vec<String>> {
        let body = self.http_request("GET", "/api/tags", None)?;
        let val = parse_json(&body)?;
        let mut names = Vec::new();
        if let Some(arr) = val.get("models").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(name) = item.get("name").and_then(JsonValue::as_str) {
                    names.push(name.to_string());
                }
            }
        }
        Ok(names)
    }

    /// Sends a non-streaming `POST /api/generate` request to local Ollama using adaptive
    /// 16 GB laptop Turbo-Eco defaults (`num_ctx`, physical-core-safe `num_thread`, `keep_alive: "3m"`).
    pub fn generate(&self, model: &str, prompt: &str, system: Option<&str>) -> Result<String> {
        let profile = TurboEcoProfile::for_prompt_len(prompt.len());
        self.generate_with_profile(model, prompt, system, &profile)
    }

    /// Sends a non-streaming `POST /api/generate` request with an explicit [`TurboEcoProfile`].
    pub fn generate_with_profile(
        &self,
        model: &str,
        prompt: &str,
        system: Option<&str>,
        profile: &TurboEcoProfile,
    ) -> Result<String> {
        validate_safe_local_model(model)?;
        let mut payload = BTreeMap::new();
        payload.insert("model".into(), JsonValue::String(model.to_string()));
        payload.insert("prompt".into(), JsonValue::String(prompt.to_string()));
        payload.insert("stream".into(), JsonValue::Bool(false));
        payload.insert(
            "keep_alive".into(),
            JsonValue::String(profile.keep_alive.to_string()),
        );
        payload.insert("options".into(), profile.to_ollama_options_json());
        if let Some(sys) = system {
            payload.insert("system".into(), JsonValue::String(sys.to_string()));
        }
        let body_json = JsonValue::Object(payload).to_compact_string();
        let resp_body = self.http_request("POST", "/api/generate", Some(&body_json))?;
        let val = parse_json(&resp_body)?;
        val.get("response")
            .and_then(JsonValue::as_str)
            .map(ToString::to_string)
            .ok_or_else(|| HeyHoError::InvalidFormat("Ollama response missing 'response' field".into()))
    }

    fn http_request(&self, method: &str, path: &str, body: Option<&str>) -> Result<String> {
        let mut stream = match TcpStream::connect_timeout(&self.addr, self.timeout) {
            Ok(s) => s,
            Err(first_err) if self.addr.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST) => {
                let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), self.addr.port());
                TcpStream::connect_timeout(&v6_addr, self.timeout).map_err(|_| first_err)?
            }
            Err(e) => return Err(e.into()),
        };
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;

        let body_bytes = body.unwrap_or("").as_bytes();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            body_bytes.len()
        );
        stream.write_all(req.as_bytes())?;
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes)?;
        }

        let mut raw = Vec::new();
        stream
            .take((MAX_OLLAMA_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_OLLAMA_RESPONSE_BYTES {
            return Err(HeyHoError::Other(
                "Ollama HTTP response exceeded 16 MiB safety cap".into(),
            ));
        }
        parse_http_response(&raw)
    }
}

fn parse_http_response(raw: &[u8]) -> Result<String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| HeyHoError::InvalidFormat("malformed HTTP response from Ollama".into()))?;
    let headers_str = String::from_utf8_lossy(&raw[..header_end]);
    let body_bytes = &raw[header_end + 4..];

    let status_line = headers_str.lines().next().unwrap_or("");
    let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
    if status_code != "200" {
        return Err(HeyHoError::Other(format!(
            "Ollama returned non-200 status: {status_line}"
        )));
    }

    let is_chunked = headers_str.lines().skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    });

    if is_chunked {
        let decoded = decode_chunked_body(body_bytes)?;
        Ok(String::from_utf8_lossy(&decoded).into_owned())
    } else {
        Ok(String::from_utf8_lossy(body_bytes).into_owned())
    }
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err(HeyHoError::InvalidFormat(
                "malformed HTTP chunked encoding: missing size CRLF".into(),
            ));
        };
        let size_line = std::str::from_utf8(&data[..crlf])
            .map_err(|_| HeyHoError::InvalidFormat("non-UTF-8 HTTP chunk size".into()))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HeyHoError::InvalidFormat(format!("invalid chunk size '{hex_part}'")))?;
        data = &data[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_OLLAMA_RESPONSE_BYTES {
            return Err(HeyHoError::Other(
                "chunked Ollama response exceeded 16 MiB safety cap".into(),
            ));
        }
        if data.len() < chunk_len + 2 || &data[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(HeyHoError::InvalidFormat(
                "truncated HTTP chunk payload".into(),
            ));
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len + 2..];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn airgap_guard_allows_loopback_and_blocks_external() {
        assert!(validate_loopback_endpoint("http://127.0.0.1:11434").is_ok());
        assert!(validate_loopback_endpoint("http://localhost:11434").is_ok());
        assert!(validate_loopback_endpoint("http://[::1]:11434").is_ok());
        assert!(matches!(
            validate_loopback_endpoint("http://0.0.0.0:11434"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_loopback_endpoint("https://api.example.com:443"),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn model_policy_accepts_16gb_tiers_and_blocks_unlisted_vendors() {
        for tier in SAFE_LOCAL_TIERS {
            assert!(validate_safe_local_model(tier.model).is_ok());
        }
        assert!(matches!(
            validate_safe_local_model("external-cloud-model:latest"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_safe_local_model("llama3:70b"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_safe_local_model("gemma:27b"),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn http_response_parser_decodes_chunked_and_rfc9112_empty_reason() {
        let raw = b"HTTP/1.1 200\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"ok\": \r\n5;ext=1\r\ntrue}\r\n0\r\n\r\n";
        let body = parse_http_response(raw).unwrap();
        assert_eq!(body, "{\"ok\": true}");
        assert!(matches!(
            validate_loopback_endpoint("https://127.0.0.1:11434"),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn turbo_eco_profile_protects_16gb_laptop_and_preserves_accuracy() {
        // Physical-core-safe thread clamping (never oversubscribes laptop cores)
        assert_eq!(safe_physical_thread_count(2), 2);
        assert_eq!(safe_physical_thread_count(8), 4);
        assert_eq!(safe_physical_thread_count(12), 6);
        assert_eq!(safe_physical_thread_count(32), 6);

        // Adaptive num_ctx + high-accuracy q8_0 KV cache (never aggressive q4_0 by default)
        let sel = TurboEcoProfile::compute(TaskContextScope::Selection, 8, Some(10.0), false);
        assert_eq!(sel.num_ctx, 4_096);
        assert_eq!(sel.num_thread, 4);
        assert_eq!(sel.kv_cache_type, "q8_0");
        assert_eq!(sel.keep_alive, "3m");
        assert_eq!(sel.max_loaded_models, 1);
        assert_eq!(sel.num_parallel, 1);
        assert!(sel.flash_attention);
        assert!((sel.temperature - 0.2).abs() < 1e-9);

        let ch = TurboEcoProfile::compute(TaskContextScope::Chapter, 16, Some(10.0), true);
        assert_eq!(ch.num_ctx, 8_192);
        assert_eq!(ch.num_thread, 6);
        assert!((ch.temperature - 0.35).abs() < 1e-9);

        // Multi-chapter uses 16K when RAM headroom >= 6 GB, safely caps to 8K when RAM is tight
        let mc_ok = TurboEcoProfile::compute(TaskContextScope::MultiChapter, 8, Some(8.0), false);
        assert_eq!(mc_ok.num_ctx, 16_384);
        let mc_tight =
            TurboEcoProfile::compute(TaskContextScope::MultiChapter, 8, Some(4.5), false);
        assert_eq!(mc_tight.num_ctx, 8_192);

        // Rootless child-process environment overrides
        let env_map: BTreeMap<_, _> = sel.ollama_env_vars().into_iter().collect();
        assert_eq!(env_map["OLLAMA_FLASH_ATTENTION"], "1");
        assert_eq!(env_map["OLLAMA_KV_CACHE_TYPE"], "q8_0");
        assert_eq!(env_map["OLLAMA_MAX_LOADED_MODELS"], "1");
        assert_eq!(env_map["OLLAMA_NUM_PARALLEL"], "1");
        assert_eq!(env_map["OLLAMA_KEEP_ALIVE"], "3m");

        // Live loopback mock test verifying keep_alive + options JSON are sent
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"response\":\"grounded ok\"}";
            sock.write_all(resp.as_bytes()).unwrap();
            req
        });
        let client = OllamaClient::new(&format!("http://{addr}"), 5).unwrap();
        let out = client
            .generate("smollm2:1.7b", "Check Table 1.", Some("Stay grounded."))
            .unwrap();
        assert_eq!(out, "grounded ok");
        let captured_req = server.join().unwrap();
        assert!(captured_req.contains("\"keep_alive\":\"3m\""));
        assert!(captured_req.contains("\"num_ctx\":4096"));
        assert!(captured_req.contains("\"num_thread\":"));
    }
}
