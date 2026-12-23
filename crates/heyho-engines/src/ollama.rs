//! Pure-Rust Local Offline Ollama Loopback Client (`127.0.0.1:11434` raw HTTP/1.1
//! over `std::net::TcpStream`) with strict loopback air-gap guard and 16 GB RAM-safe tiers.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::{parse_json, JsonValue};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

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
/// Rejects `0.0.0.0`, external IPs, and cloud domains to enforce air-gapped operation.
pub fn validate_loopback_endpoint(endpoint: &str) -> Result<SocketAddr> {
    let stripped = endpoint
        .trim()
        .strip_prefix("http://")
        .or_else(|| endpoint.trim().strip_prefix("https://"))
        .unwrap_or(endpoint.trim())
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
/// open-weight local models and blocks cloud/external vendor prefixes).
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
    if allowed_prefixes.iter().any(|p| lower.starts_with(p)) {
        return Ok(());
    }
    Err(HeyHoError::SecurityViolation(format!(
        "model '{model}' is not in the approved local open-weight allowlist"
    )))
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

    /// Sends a non-streaming `POST /api/generate` request to local Ollama.
    pub fn generate(&self, model: &str, prompt: &str, system: Option<&str>) -> Result<String> {
        validate_safe_local_model(model)?;
        let mut payload = BTreeMap::new();
        payload.insert("model".into(), JsonValue::String(model.to_string()));
        payload.insert("prompt".into(), JsonValue::String(prompt.to_string()));
        payload.insert("stream".into(), JsonValue::Bool(false));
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
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)?;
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
        stream.read_to_end(&mut raw)?;
        let resp = String::from_utf8_lossy(&raw);
        let Some((headers, body_part)) = resp.split_once("\r\n\r\n") else {
            return Err(HeyHoError::InvalidFormat("malformed HTTP response from Ollama".into()));
        };
        let status_line = headers.lines().next().unwrap_or("");
        if !status_line.contains(" 200 ") {
            return Err(HeyHoError::Other(format!(
                "Ollama returned non-200 status: {status_line}"
            )));
        }
        Ok(body_part.to_string())
    }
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
    }
}
