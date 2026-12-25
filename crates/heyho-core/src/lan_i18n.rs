//! **`RelaySync` LAN Peer Sync, i18n/RTL, Plugin Trust Gate & OS Associations**.
//!
//! - **Crate / Layer:** `heyho-core` (Zero-Cloud Sync, Localization & Extension Security Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; enforces strict loopback/RFC1918/ULA-only
//!   peer addresses (blocking cloud metadata `169.254.169.254` SSRF and DNS resolution),
//!   per-envelope salted PBKDF2 + Encrypt-then-MAC + monotonic sequence/replay-window protection,
//!   4 MiB frame cap, and SHA-256 + permission-allowlist local plugin trust gating.
//! - **Key Public APIs:** `LAN_REPLAY_WINDOW_SECS`, `LAN_PBKDF2_ITERS`, `DEFAULT_LOCALE`,
//!   `SUPPORTED_ENGLISH_LOCALES`, `SUPPORTED_LOCALES`, `ALLOWED_PLUGIN_PERMS`,
//!   `validate_lan_peer_addr`, `validate_peer_id`, `LanSyncEnvelope`, `LanReplayGuard`,
//!   `send_lan_envelope`, `receive_lan_envelope`, `TextDirection`, `I18nCatalog`,
//!   `PluginManifest`, `PluginRegistry`, `FileAssociationBundle`, `generate_file_associations`,
//!   `write_file_associations`.
//!
//! Combines encrypted local-LAN peer sync, 10-locale UI internationalisation (`en-GB` UK English
//! default, `en-US`, `en-IN`, `en-AU`, `en-ZA`, `es`, `fr`, `de`, `ar` RTL, `he` RTL + custom
//! overlays), SHA-256 trust-gated local plugins, and rootless OS file associations.

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::sha256_file;
use crate::vault::{
    ct_eq, hmac_sha256, hmac_sha256_two, pbkdf2_hmac_sha256, random_bytes, sha256_ctr_xor,
    zeroize_bytes,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Default clock-skew / replay freshness window for LAN sync envelopes (5 minutes).
pub const LAN_REPLAY_WINDOW_SECS: u64 = 300;
/// PBKDF2-HMAC-SHA256 iterations for per-envelope salted LAN key derivation.
pub const LAN_PBKDF2_ITERS: u32 = 10_000;
const MAX_LAN_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 1. Encrypted Loopback / RFC1918 Zero-Cloud LAN Peer Sync
// ---------------------------------------------------------------------------

/// Validates that a peer socket address is strictly loopback (`127.0.0.0/8`, `::1`),
/// RFC1918 private LAN (`10/8`, `172.16/12`, `192.168/16`), or IPv6 ULA (`fc00::/7`).
///
/// Explicitly rejects all public/cloud IPs, DNS hostnames, and IPv4 link-local (`169.254.0.0/16`)
/// to prevent cloud instance metadata service (`169.254.169.254`) SSRF.
pub fn validate_lan_peer_addr(endpoint: &str) -> Result<SocketAddr> {
    let clean = endpoint
        .trim()
        .strip_prefix("tcp://")
        .or_else(|| endpoint.trim().strip_prefix("http://"))
        .unwrap_or(endpoint.trim());
    let addr: SocketAddr = clean.parse().map_err(|_| {
        HeyHoError::SecurityViolation(format!(
            "LAN sync requires literal loopback or RFC1918 IP:port (DNS/cloud rejected): '{endpoint}'"
        ))
    })?;
    let allowed = match addr.ip() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || a == 10
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00
        }
    };
    if !allowed {
        return Err(HeyHoError::SecurityViolation(format!(
            "air-gap LAN guard rejected non-RFC1918 or link-local address '{}'",
            addr.ip()
        )));
    }
    Ok(addr)
}

/// Validates and sanitizes a LAN `peer_id` (strictly `[A-Za-z0-9._-]`, 1..=128 bytes).
pub fn validate_peer_id(peer_id: &str) -> Result<()> {
    if peer_id.is_empty() || peer_id.len() > 128 {
        return Err(HeyHoError::SecurityViolation(
            "LAN peer_id must be 1..=128 characters".into(),
        ));
    }
    if !peer_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(HeyHoError::SecurityViolation(format!(
            "LAN peer_id contains disallowed delimiter or control characters: '{peer_id}'"
        )));
    }
    Ok(())
}

/// Authenticated and encrypted LAN peer sync envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanSyncEnvelope {
    pub peer_id: String,
    pub seq: u64,
    pub timestamp_epoch: u64,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub mac_hex: String,
}

impl LanSyncEnvelope {
    /// Encrypts and HMAC-SHA256 authenticates `payload` for zero-cloud LAN peer sync
    /// using per-envelope salted PBKDF2-HMAC-SHA256 key derivation and length-prefixed header MAC.
    pub fn seal(shared_secret: &str, peer_id: &str, seq: u64, payload: &[u8]) -> Result<Self> {
        if shared_secret.len() < 8 {
            return Err(HeyHoError::SecurityViolation(
                "LAN sync shared secret must be at least 8 bytes".into(),
            ));
        }
        validate_peer_id(peer_id)?;
        let nonce: [u8; 16] = random_bytes()?;
        let (mut enc_key, mut mac_key) = derive_lan_keys(shared_secret, &nonce);
        let ts = now_epoch_secs();
        let ct = sha256_ctr_xor(&enc_key, &nonce, payload);
        let nonce_hex = to_hex(&nonce);
        let header = format_lan_mac_header(peer_id, seq, ts, &nonce_hex);
        let mac = hmac_sha256_two(&mac_key, header.as_bytes(), &ct);

        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);

        Ok(Self {
            peer_id: peer_id.to_string(),
            seq,
            timestamp_epoch: ts,
            nonce_hex,
            ciphertext_hex: to_hex(&ct),
            mac_hex: to_hex(&mac),
        })
    }

    /// Constant-time HMAC-SHA256 verification and decryption of a LAN sync envelope,
    /// enforcing `peer_id` sanitization and the default [`LAN_REPLAY_WINDOW_SECS`] timestamp window.
    pub fn open(&self, shared_secret: &str) -> Result<Vec<u8>> {
        self.open_with_replay_check(shared_secret, None, LAN_REPLAY_WINDOW_SECS)
    }

    /// Verifies `peer_id`, monotonic `seq > last_seen_seq`, timestamp freshness within
    /// `±max_clock_skew_secs`, constant-time HMAC-SHA256, and decrypts the envelope.
    pub fn open_with_replay_check(
        &self,
        shared_secret: &str,
        last_seen_seq: Option<u64>,
        max_clock_skew_secs: u64,
    ) -> Result<Vec<u8>> {
        validate_peer_id(&self.peer_id)?;
        let now = now_epoch_secs();
        if now.abs_diff(self.timestamp_epoch) > max_clock_skew_secs {
            return Err(HeyHoError::SecurityViolation(format!(
                "LAN sync replay window exceeded (envelope epoch {}, local epoch {now}, max skew {max_clock_skew_secs}s)",
                self.timestamp_epoch
            )));
        }
        if let Some(prev_seq) = last_seen_seq {
            if self.seq <= prev_seq {
                return Err(HeyHoError::SecurityViolation(format!(
                    "LAN sync replay detected for peer '{}': seq {} <= last seen {prev_seq}",
                    self.peer_id, self.seq
                )));
            }
        }

        let nonce_vec = from_hex(&self.nonce_hex)?;
        if nonce_vec.len() != 16 {
            return Err(HeyHoError::InvalidFormat(
                "invalid LAN sync nonce length".into(),
            ));
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nonce_vec);
        let ct = from_hex(&self.ciphertext_hex)?;
        let mac = from_hex(&self.mac_hex)?;

        let (mut enc_key, mut mac_key) = derive_lan_keys(shared_secret, &nonce);
        let header = format_lan_mac_header(
            &self.peer_id,
            self.seq,
            self.timestamp_epoch,
            &self.nonce_hex,
        );
        let expected = hmac_sha256_two(&mac_key, header.as_bytes(), &ct);
        let valid = ct_eq(&expected, &mac);
        let result = if valid {
            Ok(sha256_ctr_xor(&enc_key, &nonce, &ct))
        } else {
            Err(HeyHoError::IntegrityError(
                "LAN sync envelope HMAC verification failed".into(),
            ))
        };
        zeroize_bytes(&mut enc_key);
        zeroize_bytes(&mut mac_key);
        result
    }

    /// Serializes envelope to compact JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("peer_id".into(), JsonValue::String(self.peer_id.clone()));
        m.insert("seq".into(), JsonValue::Number(self.seq as f64));
        m.insert(
            "timestamp_epoch".into(),
            JsonValue::Number(self.timestamp_epoch as f64),
        );
        m.insert(
            "nonce_hex".into(),
            JsonValue::String(self.nonce_hex.clone()),
        );
        m.insert(
            "ciphertext_hex".into(),
            JsonValue::String(self.ciphertext_hex.clone()),
        );
        m.insert("mac_hex".into(), JsonValue::String(self.mac_hex.clone()));
        JsonValue::Object(m)
    }

    /// Parses envelope from JSON.
    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let get = |k: &str| {
            v.get(k)
                .and_then(JsonValue::as_str)
                .map(ToString::to_string)
                .ok_or_else(|| {
                    HeyHoError::InvalidFormat(format!("missing LAN envelope field '{k}'"))
                })
        };
        let peer_id = get("peer_id")?;
        validate_peer_id(&peer_id)?;
        Ok(Self {
            peer_id,
            seq: v
                .get("seq")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| HeyHoError::InvalidFormat("missing LAN envelope 'seq'".into()))?,
            timestamp_epoch: v
                .get("timestamp_epoch")
                .and_then(JsonValue::as_u64)
                .unwrap_or(0),
            nonce_hex: get("nonce_hex")?,
            ciphertext_hex: get("ciphertext_hex")?,
            mac_hex: get("mac_hex")?,
        })
    }
}

/// Stateful per-peer replay guard enforcing strictly increasing `seq` numbers and clock-skew bounds.
#[derive(Clone, Debug)]
pub struct LanReplayGuard {
    last_seq_by_peer: BTreeMap<String, u64>,
    max_clock_skew_secs: u64,
}

impl Default for LanReplayGuard {
    fn default() -> Self {
        Self::new(LAN_REPLAY_WINDOW_SECS)
    }
}

impl LanReplayGuard {
    /// Creates a replay guard with the specified maximum clock-skew window in seconds.
    #[must_use]
    pub fn new(max_clock_skew_secs: u64) -> Self {
        Self {
            last_seq_by_peer: BTreeMap::new(),
            max_clock_skew_secs,
        }
    }

    /// Verifies freshness, monotonic sequence number, and HMAC before decrypting and recording `seq`.
    pub fn verify_and_open(
        &mut self,
        env: &LanSyncEnvelope,
        shared_secret: &str,
    ) -> Result<Vec<u8>> {
        let last_seq = self.last_seq_by_peer.get(&env.peer_id).copied();
        let plaintext =
            env.open_with_replay_check(shared_secret, last_seq, self.max_clock_skew_secs)?;
        self.last_seq_by_peer.insert(env.peer_id.clone(), env.seq);
        Ok(plaintext)
    }
}

/// Sends an encrypted [`LanSyncEnvelope`] over TCP strictly to a validated loopback/RFC1918 peer.
pub fn send_lan_envelope(endpoint: &str, env: &LanSyncEnvelope) -> Result<()> {
    let addr = validate_lan_peer_addr(endpoint)?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let body = env.to_json().to_compact_string();
    stream.write_all(body.as_bytes())?;
    stream.flush()?;
    Ok(())
}

/// Reads and parses a [`LanSyncEnvelope`] from an accepted local TCP connection.
/// Explicitly rejects payloads exceeding `MAX_LAN_ENVELOPE_BYTES` (4 MiB) instead of truncating.
pub fn receive_lan_envelope(stream: TcpStream) -> Result<LanSyncEnvelope> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    // Read at most `MAX_LAN_ENVELOPE_BYTES + 1` bytes so oversized frames are detected and
    // rejected cleanly rather than either causing unbounded RAM allocation or silent truncation.
    let mut raw = Vec::new();
    stream
        .take((MAX_LAN_ENVELOPE_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_LAN_ENVELOPE_BYTES {
        return Err(HeyHoError::SecurityViolation(format!(
            "LAN sync envelope exceeds {MAX_LAN_ENVELOPE_BYTES}-byte maximum payload limit"
        )));
    }
    let s = std::str::from_utf8(&raw)
        .map_err(|_| HeyHoError::InvalidFormat("LAN sync payload is not valid UTF-8".into()))?;
    let val = parse_json(s)?;
    LanSyncEnvelope::from_json(&val)
}

fn format_lan_mac_header(peer_id: &str, seq: u64, ts: u64, nonce_hex: &str) -> String {
    // Length-prefix `peer_id` in the authenticated MAC header to eliminate field-boundary
    // ambiguity across peer IDs, sequence numbers, and timestamps.
    format!(
        "v2:{}:{}:{}:{}:{}",
        peer_id.len(),
        peer_id,
        seq,
        ts,
        nonce_hex
    )
}

fn derive_lan_keys(secret: &str, nonce: &[u8; 16]) -> ([u8; 32], [u8; 32]) {
    // Domain-separated per-envelope key schedule: stretch the shared secret with the fresh 16-byte
    // nonce via PBKDF2-HMAC-SHA256, then split distinct encryption and MAC subkeys before zeroizing `master`.
    let mut salt = Vec::with_capacity(17 + 16);
    salt.extend_from_slice(b"HEYHO-LAN-KDF-V2:");
    salt.extend_from_slice(nonce);
    let mut master = pbkdf2_hmac_sha256(secret.as_bytes(), &salt, LAN_PBKDF2_ITERS, 32);
    let enc_key = hmac_sha256(&master, b"HEYHO-LAN-ENC-V2");
    let mac_key = hmac_sha256(&master, b"HEYHO-LAN-MAC-V2");
    zeroize_bytes(&mut master);
    (enc_key, mac_key)
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 2. 10-Locale JSON i18n & RTL Engine (en-GB Default + 5 English Variants + es/fr/de/ar/he)
// ---------------------------------------------------------------------------

/// UI text layout direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextDirection {
    Ltr,
    Rtl,
}

impl TextDirection {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// Default built-in UI locale (UK English).
pub const DEFAULT_LOCALE: &str = "en-GB";

/// Supported built-in regional English variants (`en-GB` UK English default, plus US, IN, AU, ZA).
pub const SUPPORTED_ENGLISH_LOCALES: [&str; 5] = ["en-GB", "en-US", "en-IN", "en-AU", "en-ZA"];

/// Supported built-in locale codes (5 regional English variants + 5 international locales).
pub const SUPPORTED_LOCALES: [&str; 10] = [
    "en-GB", "en-US", "en-IN", "en-AU", "en-ZA", "es", "fr", "de", "ar", "he",
];

/// In-memory & JSON-serialisable multi-locale UI catalogue with UK English (`en-GB`) default,
/// 5 regional English variants (`en-GB`, `en-US`, `en-IN`, `en-AU`, `en-ZA`), RTL detection,
/// and custom JSON overlay support.
#[derive(Clone, Debug)]
pub struct I18nCatalog {
    bundles: BTreeMap<String, BTreeMap<String, String>>,
}

impl Default for I18nCatalog {
    fn default() -> Self {
        Self::builtin()
    }
}

impl I18nCatalog {
    /// Constructs the built-in 10-locale catalogue (`en-GB` UK English default, `en-US`, `en-IN`,
    /// `en-AU`, `en-ZA`, `es`, `fr`, `de`, `ar`, `he`).
    #[must_use]
    pub fn builtin() -> Self {
        let mut bundles = BTreeMap::new();
        let commonwealth_en = |locale_name: &str,
                               paper_size: &str,
                               date_format: &str,
                               currency: &str|
         -> BTreeMap<String, String> {
            BTreeMap::from([
                ("app_title".into(), "Hey-Ho Studio".into()),
                ("locale_name".into(), locale_name.into()),
                ("tab_write".into(), "Write".into()),
                ("tab_planning".into(), "Planning & Chronology".into()),
                ("tab_diagrams".into(), "Diagrams & Annotator".into()),
                ("tab_slides".into(), "Slides".into()),
                ("tab_refs".into(), "References (CSL)".into()),
                ("tab_data".into(), "Data, Calc & Charts".into()),
                ("tab_skills".into(), "Offline AI Skills".into()),
                ("tab_quality".into(), "Quality & Privacy".into()),
                ("export_docx".into(), "Export .docx".into()),
                ("welcome_title".into(), "Quick-Start Welcome Hub".into()),
                ("shortcuts_title".into(), "Keyboard Shortcuts".into()),
                ("colour".into(), "Colour".into()),
                ("centre".into(), "Centre".into()),
                ("analyse".into(), "Analyse".into()),
                ("summarise".into(), "Summarise".into()),
                ("optimise".into(), "Optimise".into()),
                ("customise".into(), "Customise".into()),
                ("visualise".into(), "Visualise".into()),
                ("organise".into(), "Organise".into()),
                ("humaniser".into(), "De-AI / Anti-Slop Humaniser".into()),
                ("paper_size".into(), paper_size.into()),
                ("date_format".into(), date_format.into()),
                ("currency".into(), currency.into()),
            ])
        };

        bundles.insert(
            "en-GB".into(),
            commonwealth_en("English (UK)", "A4", "DD/MM/YYYY", "GBP (£)"),
        );
        bundles.insert(
            "en-US".into(),
            BTreeMap::from([
                ("app_title".into(), "Hey-Ho Studio".into()),
                ("locale_name".into(), "English (US)".into()),
                ("tab_write".into(), "Write".into()),
                ("tab_planning".into(), "Planning & Chronology".into()),
                ("tab_diagrams".into(), "Diagrams & Annotator".into()),
                ("tab_slides".into(), "Slides".into()),
                ("tab_refs".into(), "References (CSL)".into()),
                ("tab_data".into(), "Data, Calc & Charts".into()),
                ("tab_skills".into(), "Offline AI Skills".into()),
                ("tab_quality".into(), "Quality & Privacy".into()),
                ("export_docx".into(), "Export .docx".into()),
                ("welcome_title".into(), "Quick-Start Welcome Hub".into()),
                ("shortcuts_title".into(), "Keyboard Shortcuts".into()),
                ("colour".into(), "Color".into()),
                ("centre".into(), "Center".into()),
                ("analyse".into(), "Analyze".into()),
                ("summarise".into(), "Summarize".into()),
                ("optimise".into(), "Optimize".into()),
                ("customise".into(), "Customize".into()),
                ("visualise".into(), "Visualize".into()),
                ("organise".into(), "Organize".into()),
                ("humaniser".into(), "De-AI / Anti-Slop Humanizer".into()),
                ("paper_size".into(), "US Letter".into()),
                ("date_format".into(), "MM/DD/YYYY".into()),
                ("currency".into(), "USD ($)".into()),
            ]),
        );
        bundles.insert(
            "en-IN".into(),
            commonwealth_en("English (India)", "A4", "DD/MM/YYYY", "INR (₹)"),
        );
        bundles.insert(
            "en-AU".into(),
            commonwealth_en("English (Australia)", "A4", "DD/MM/YYYY", "AUD (A$)"),
        );
        bundles.insert(
            "en-ZA".into(),
            commonwealth_en("English (South Africa)", "A4", "YYYY-MM-DD", "ZAR (R)"),
        );
        bundles.insert(
            "es".into(),
            BTreeMap::from([
                ("app_title".into(), "Estudio Hey-Ho".into()),
                ("locale_name".into(), "Español".into()),
                ("tab_write".into(), "Escribir".into()),
                ("tab_planning".into(), "Planificación y Cronología".into()),
                ("tab_diagrams".into(), "Diagramas y Anotador".into()),
                ("tab_slides".into(), "Diapositivas".into()),
                ("tab_refs".into(), "Referencias (CSL)".into()),
                ("tab_data".into(), "Datos, Cálculo y Gráficos".into()),
                ("tab_skills".into(), "Habilidades IA Sin Conexión".into()),
                ("tab_quality".into(), "Calidad y Privacidad".into()),
                ("export_docx".into(), "Exportar .docx".into()),
                ("welcome_title".into(), "Centro de Inicio Rápido".into()),
                ("shortcuts_title".into(), "Atajos de Teclado".into()),
                ("colour".into(), "Color".into()),
                ("centre".into(), "Centrar".into()),
                ("analyse".into(), "Analizar".into()),
                ("summarise".into(), "Resumir".into()),
                ("optimise".into(), "Optimizar".into()),
                ("customise".into(), "Personalizar".into()),
                ("visualise".into(), "Visualizar".into()),
                ("organise".into(), "Organizar".into()),
            ]),
        );
        bundles.insert(
            "fr".into(),
            BTreeMap::from([
                ("app_title".into(), "Studio Hey-Ho".into()),
                ("locale_name".into(), "Français".into()),
                ("tab_write".into(), "Rédiger".into()),
                ("tab_planning".into(), "Planification et Chronologie".into()),
                ("tab_diagrams".into(), "Diagrammes et Annotateur".into()),
                ("tab_slides".into(), "Diapositives".into()),
                ("tab_refs".into(), "Références (CSL)".into()),
                ("tab_data".into(), "Données, Calcul et Graphiques".into()),
                ("tab_skills".into(), "Compétences IA Hors Ligne".into()),
                ("tab_quality".into(), "Qualité et Confidentialité".into()),
                ("export_docx".into(), "Exporter .docx".into()),
                ("welcome_title".into(), "Accueil Démarrage Rapide".into()),
                ("shortcuts_title".into(), "Raccourcis Clavier".into()),
                ("colour".into(), "Couleur".into()),
                ("centre".into(), "Centrer".into()),
                ("analyse".into(), "Analyser".into()),
                ("summarise".into(), "Résumer".into()),
                ("optimise".into(), "Optimiser".into()),
                ("customise".into(), "Personnaliser".into()),
                ("visualise".into(), "Visualiser".into()),
                ("organise".into(), "Organiser".into()),
            ]),
        );
        bundles.insert(
            "de".into(),
            BTreeMap::from([
                ("app_title".into(), "Hey-Ho Studio".into()),
                ("locale_name".into(), "Deutsch".into()),
                ("tab_write".into(), "Schreiben".into()),
                ("tab_planning".into(), "Planung & Chronologie".into()),
                ("tab_diagrams".into(), "Diagramme & Annotator".into()),
                ("tab_slides".into(), "Folien".into()),
                ("tab_refs".into(), "Literatur (CSL)".into()),
                ("tab_data".into(), "Daten, Calc & Diagramme".into()),
                ("tab_skills".into(), "Offline-KI-Module".into()),
                ("tab_quality".into(), "Qualität & Datenschutz".into()),
                ("export_docx".into(), "Als .docx exportieren".into()),
                ("welcome_title".into(), "Schnellstart-Zentrale".into()),
                ("shortcuts_title".into(), "Tastaturkürzel".into()),
                ("colour".into(), "Farbe".into()),
                ("centre".into(), "Zentrieren".into()),
                ("analyse".into(), "Analysieren".into()),
                ("summarise".into(), "Zusammenfassen".into()),
                ("optimise".into(), "Optimieren".into()),
                ("customise".into(), "Anpassen".into()),
                ("visualise".into(), "Visualisieren".into()),
                ("organise".into(), "Organisieren".into()),
            ]),
        );
        bundles.insert(
            "ar".into(),
            BTreeMap::from([
                ("app_title".into(), "استوديو هاي-هو".into()),
                ("locale_name".into(), "العربية".into()),
                ("tab_write".into(), "الكتابة".into()),
                ("tab_planning".into(), "التخطيط والتسلسل الزمني".into()),
                ("tab_diagrams".into(), "المخططات والتعليق التوضيحي".into()),
                ("tab_slides".into(), "الشرائح".into()),
                ("tab_refs".into(), "المراجع (CSL)".into()),
                ("tab_data".into(), "البيانات والجداول والرسوم".into()),
                ("tab_skills".into(), "مهارات الذكاء المحلي".into()),
                ("tab_quality".into(), "الجودة والخصوصية".into()),
                ("export_docx".into(), "تصدير .docx".into()),
                ("welcome_title".into(), "مركز البدء السريع".into()),
                ("shortcuts_title".into(), "اختصارات لوحة المفاتيح".into()),
                ("colour".into(), "اللون".into()),
                ("centre".into(), "توسيط".into()),
                ("analyse".into(), "تحليل".into()),
                ("summarise".into(), "تلخيص".into()),
                ("optimise".into(), "تحسين".into()),
                ("customise".into(), "تخصيص".into()),
                ("visualise".into(), "تصور".into()),
                ("organise".into(), "تنظيم".into()),
            ]),
        );
        bundles.insert(
            "he".into(),
            BTreeMap::from([
                ("app_title".into(), "סטודיו היי-הו".into()),
                ("locale_name".into(), "עברית".into()),
                ("tab_write".into(), "כתיבה".into()),
                ("tab_planning".into(), "תכנון וכרונולוגיה".into()),
                ("tab_diagrams".into(), "תרשימים והערות איור".into()),
                ("tab_slides".into(), "מצגות".into()),
                ("tab_refs".into(), "מקורות (CSL)".into()),
                ("tab_data".into(), "נתונים, חישוב וגרפים".into()),
                ("tab_skills".into(), "כישורי AI מקומיים".into()),
                ("tab_quality".into(), "איכות ופרטיות".into()),
                ("export_docx".into(), "ייצוא .docx".into()),
                ("welcome_title".into(), "מרכז התחלה מהירה".into()),
                ("shortcuts_title".into(), "קיצורי מקלדת".into()),
                ("colour".into(), "צבע".into()),
                ("centre".into(), "מרכוז".into()),
                ("analyse".into(), "ניתוח".into()),
                ("summarise".into(), "סיכום".into()),
                ("optimise".into(), "אופטימיזציה".into()),
                ("customise".into(), "התאמה אישית".into()),
                ("visualise".into(), "הדמיה".into()),
                ("organise".into(), "ארגון".into()),
            ]),
        );
        Self { bundles }
    }

    /// Normalises a locale string to a canonical built-in BCP-47 code when recognised,
    /// mapping bare `"en"` / `"gb"` / `"uk"` smoothly to the UK English default `"en-GB"`.
    #[must_use]
    pub fn normalize_locale(locale: &str) -> String {
        let lower = locale.trim().to_ascii_lowercase().replace('_', "-");
        match lower.as_str() {
            "" | "en" | "en-gb" | "gb" | "uk" | "british" => "en-GB".to_string(),
            "en-us" | "us" | "american" => "en-US".to_string(),
            "en-in" | "in" | "indian" => "en-IN".to_string(),
            "en-au" | "au" | "australian" => "en-AU".to_string(),
            "en-za" | "za" | "south-african" => "en-ZA".to_string(),
            "iw" => "he".to_string(),
            other => other.to_string(),
        }
    }

    /// Returns whether `locale` uses right-to-left script (`ar`, `he`, `fa`, `ur`).
    #[must_use]
    pub fn direction(locale: &str) -> TextDirection {
        match primary_locale_subtag(locale).as_str() {
            "ar" | "he" | "fa" | "ur" => TextDirection::Rtl,
            _ => TextDirection::Ltr,
        }
    }

    /// Returns `true` for RTL locales (`ar`, `he`, `fa`, `ur`).
    #[must_use]
    pub fn is_rtl(locale: &str) -> bool {
        Self::direction(locale) == TextDirection::Rtl
    }

    /// Resolves `locale` against loaded bundles (including custom JSON overlays) before falling
    /// back to [`DEFAULT_LOCALE`] (`"en-GB"`). Maps legacy `"en"` smoothly to `"en-GB"`.
    fn resolve_loaded_locale(&self, locale: &str) -> String {
        let canonical = Self::normalize_locale(locale);
        if self.bundles.contains_key(&canonical) {
            return canonical;
        }
        let lower_full = locale.trim().to_ascii_lowercase().replace('_', "-");
        if self.bundles.contains_key(&lower_full) {
            return lower_full;
        }
        let primary = primary_locale_subtag(locale);
        if primary == "en" {
            return DEFAULT_LOCALE.to_string();
        }
        if self.bundles.contains_key(&primary) {
            primary
        } else {
            DEFAULT_LOCALE.to_string()
        }
    }

    /// Translates `key` in `locale`, falling back to `en-GB`, then returning `key`.
    #[must_use]
    pub fn translate<'a>(&'a self, locale: &str, key: &'a str) -> &'a str {
        let code = self.resolve_loaded_locale(locale);
        self.bundles
            .get(&code)
            .and_then(|m| m.get(key))
            .or_else(|| self.bundles.get(DEFAULT_LOCALE).and_then(|m| m.get(key)))
            .map(String::as_str)
            .unwrap_or(key)
    }

    /// Returns JSON payload for one locale including `dir`, `default_locale`, and all translated strings.
    #[must_use]
    pub fn locale_to_json(&self, locale: &str) -> JsonValue {
        let code = self.resolve_loaded_locale(locale);
        let mut root = BTreeMap::new();
        root.insert("locale".into(), JsonValue::String(code.clone()));
        root.insert(
            "default_locale".into(),
            JsonValue::String(DEFAULT_LOCALE.into()),
        );
        root.insert(
            "dir".into(),
            JsonValue::String(Self::direction(&code).as_str().into()),
        );
        root.insert("rtl".into(), JsonValue::Bool(Self::is_rtl(&code)));
        let strings: BTreeMap<String, JsonValue> = self
            .bundles
            .get(&code)
            .or_else(|| self.bundles.get(DEFAULT_LOCALE))
            .map(|b| {
                b.iter()
                    .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                    .collect()
            })
            .unwrap_or_default();
        root.insert("strings".into(), JsonValue::Object(strings));
        JsonValue::Object(root)
    }

    /// Loads or merges custom JSON locale bundles (`{"pt": {"app_title": "Estúdio Hey-Ho"}}`).
    pub fn load_json_overlay(&mut self, raw_json: &str) -> Result<usize> {
        let val = parse_json(raw_json)?;
        let obj = val
            .as_object()
            .ok_or_else(|| HeyHoError::InvalidFormat("i18n JSON must be an object".into()))?;
        let mut count = 0usize;
        for (loc, entries) in obj {
            if let Some(map) = entries.as_object() {
                let normalized = Self::normalize_locale(loc);
                let target = self.bundles.entry(normalized).or_default();
                for (k, v) in map {
                    if let Some(s) = v.as_str() {
                        target.insert(k.clone(), s.to_string());
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }
}

fn primary_locale_subtag(locale: &str) -> String {
    let lower = locale.trim().to_ascii_lowercase();
    let sub = lower.split(['-', '_']).next().unwrap_or("");
    match sub {
        "iw" => "he".to_string(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// 3. SHA-256 Trust-Gated Local Plugin SDK Manifest Registry
// ---------------------------------------------------------------------------

/// Local plugin manifest gated by pinned SHA-256 digest and strict air-gap permission allowlist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub entry_rel_path: String,
    pub expected_sha256: String,
    pub permissions: Vec<String>,
    pub license: String,
}

/// Strict allowlist of safe air-gapped local plugin permissions.
pub const ALLOWED_PLUGIN_PERMS: &[&str] = &[
    "read_doc",
    "format_doc",
    "lint_doc",
    "export_local",
    "analyze_local",
];

/// Trust-gated local plugin registry.
#[derive(Clone, Debug, Default)]
pub struct PluginRegistry {
    pub plugins: Vec<PluginManifest>,
}

impl PluginRegistry {
    /// Verifies and registers a plugin inside `plugins_root`.
    /// Rejects path traversal, any permission outside [`ALLOWED_PLUGIN_PERMS`], and SHA-256 mismatch.
    pub fn register_verified(
        &mut self,
        plugins_root: &Path,
        manifest: PluginManifest,
    ) -> Result<String> {
        if manifest.id.trim().is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "plugin id must not be empty".into(),
            ));
        }
        for perm in &manifest.permissions {
            let p = perm.trim().to_ascii_lowercase();
            if !ALLOWED_PLUGIN_PERMS.contains(&p.as_str()) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "plugin '{}' requests non-allowlisted air-gap permission '{perm}'",
                    manifest.id
                )));
            }
        }
        let entry_path = safe_join(plugins_root, &manifest.entry_rel_path)?;
        let actual_hash = sha256_file(&entry_path)?;
        let expected_lower = manifest.expected_sha256.trim().to_ascii_lowercase();
        if !ct_eq(actual_hash.as_bytes(), expected_lower.as_bytes()) {
            return Err(HeyHoError::IntegrityError(format!(
                "plugin '{}' SHA-256 mismatch: expected {expected_lower}, actual {actual_hash}",
                manifest.id
            )));
        }
        self.plugins.retain(|p| p.id != manifest.id);
        self.plugins.push(manifest);
        Ok(actual_hash)
    }

    /// Re-verifies every registered plugin on disk before execution.
    pub fn verify_all(&self, plugins_root: &Path) -> Result<usize> {
        for p in &self.plugins {
            let entry_path = safe_join(plugins_root, &p.entry_rel_path)?;
            let actual = sha256_file(&entry_path)?;
            let expected = p.expected_sha256.trim().to_ascii_lowercase();
            if !ct_eq(actual.as_bytes(), expected.as_bytes()) {
                return Err(HeyHoError::IntegrityError(format!(
                    "registered plugin '{}' tampered on disk",
                    p.id
                )));
            }
        }
        Ok(self.plugins.len())
    }

    /// Atomically saves the registry JSON to `path`.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let arr: Vec<JsonValue> = self
            .plugins
            .iter()
            .map(|p| {
                let mut m = BTreeMap::new();
                m.insert("id".into(), JsonValue::String(p.id.clone()));
                m.insert("name".into(), JsonValue::String(p.name.clone()));
                m.insert("version".into(), JsonValue::String(p.version.clone()));
                m.insert(
                    "entry_rel_path".into(),
                    JsonValue::String(p.entry_rel_path.clone()),
                );
                m.insert(
                    "expected_sha256".into(),
                    JsonValue::String(p.expected_sha256.clone()),
                );
                m.insert(
                    "permissions".into(),
                    JsonValue::Array(
                        p.permissions
                            .iter()
                            .map(|x| JsonValue::String(x.clone()))
                            .collect(),
                    ),
                );
                m.insert("license".into(), JsonValue::String(p.license.clone()));
                JsonValue::Object(m)
            })
            .collect();
        let mut root = BTreeMap::new();
        root.insert(
            "schema".into(),
            JsonValue::String("heyho-plugin-registry-v1".into()),
        );
        root.insert("plugins".into(), JsonValue::Array(arr));
        atomic_write(path, &JsonValue::Object(root).to_pretty_string())
    }
}

// ---------------------------------------------------------------------------
// 4. OS File-Type Association Generator (Linux XDG, macOS Info.plist, Windows HKCU .reg)
// ---------------------------------------------------------------------------

/// Generated OS file-association manifest artifacts.
#[derive(Clone, Debug)]
pub struct FileAssociationBundle {
    pub linux_desktop: String,
    pub linux_mime_xml: String,
    pub macos_info_plist: String,
    pub windows_hkcu_reg: String,
}

impl FileAssociationBundle {
    /// Encodes `windows_hkcu_reg` as UTF-16LE with BOM (standard Windows Registry Editor v5.00 format).
    #[must_use]
    pub fn windows_hkcu_reg_utf16le(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + self.windows_hkcu_reg.len() * 2);
        out.extend_from_slice(&[0xff, 0xfe]); // UTF-16LE BOM
        for unit in self.windows_hkcu_reg.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
}

/// Sanitizes binary path against newline/control injection, quotes XDG `.desktop` `Exec`
/// cleanly per Freedesktop Desktop Entry Specification, and escapes Windows `.reg` paths.
fn sanitize_binary_path(binary_path: &str) -> String {
    let cleaned: String = binary_path
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    if cleaned.is_empty() {
        "hey-ho".to_string()
    } else {
        cleaned
    }
}

/// Escapes an executable path for double-quoted inclusion inside a Freedesktop `.desktop` `Exec=` key.
fn escape_desktop_exec_arg(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 4);
    for ch in arg.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '`' => out.push_str("\\`"),
            '$' => out.push_str("\\$"),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escapes a path for inclusion inside a quoted Windows `.reg` string value (`\` and `"`).
fn escape_windows_reg_string(s: &str) -> String {
    let normalized = s.replace('/', "\\");
    let mut out = String::with_capacity(normalized.len() + 8);
    for ch in normalized.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

/// Generates offline desktop file-association descriptors for Linux XDG, macOS `Info.plist`,
/// and Windows HKCU `.reg` covering `.heyho`, `.hhvault`, `.md`, `.tex`, `.docx`, `.scriv`.
#[must_use]
pub fn generate_file_associations(binary_path: &str) -> FileAssociationBundle {
    let bin = sanitize_binary_path(binary_path);
    let desktop_bin = escape_desktop_exec_arg(&bin);

    let linux_desktop = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Hey-Ho Studio\n\
         Comment=100% Pure-Rust Offline Writing and Publishing Suite\n\
         Exec=\"{desktop_bin}\" serve %f\n\
         Terminal=false\n\
         Categories=Office;Publishing;TextEditor;\n\
         MimeType=application/x-heyho-project;application/x-heyho-vault;text/markdown;text/x-tex;application/vnd.openxmlformats-officedocument.wordprocessingml.document;\n"
    );

    let linux_mime_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-heyho-project">
    <comment>Hey-Ho Binder Project</comment>
    <glob pattern="*.heyho"/>
  </mime-type>
  <mime-type type="application/x-heyho-vault">
    <comment>Hey-Ho Encrypted Project Vault</comment>
    <glob pattern="*.hhvault"/>
  </mime-type>
</mime-info>
"#
    .to_string();

    let macos_info_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>org.heyho.studio</string>
  <key>CFBundleName</key>
  <string>Hey-Ho Studio</string>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeName</key>
      <string>Hey-Ho Project</string>
      <key>CFBundleTypeRole</key>
      <string>Editor</string>
      <key>CFBundleTypeExtensions</key>
      <array><string>heyho</string><string>hhvault</string><string>md</string><string>tex</string><string>docx</string></array>
    </dict>
  </array>
  <key>UTExportedTypeDeclarations</key>
  <array>
    <dict>
      <key>UTTypeIdentifier</key>
      <string>org.heyho.vault</string>
      <key>UTTypeDescription</key>
      <string>Hey-Ho Encrypted Vault</string>
      <key>UTTypeConformsTo</key>
      <array><string>public.data</string></array>
      <key>UTTypeTagSpecification</key>
      <dict>
        <key>public.filename-extension</key>
        <array><string>hhvault</string></array>
      </dict>
    </dict>
  </array>
</dict>
</plist>
"#
    .to_string();

    let win_bin = escape_windows_reg_string(&bin);
    let windows_hkcu_reg = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\.heyho]\r\n\
         @=\"HeyHo.Project\"\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\.hhvault]\r\n\
         @=\"HeyHo.Vault\"\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\HeyHo.Project\\shell\\open\\command]\r\n\
         @=\"\\\"{win_bin}\\\" serve \\\"%1\\\"\"\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\HeyHo.Vault\\shell\\open\\command]\r\n\
         @=\"\\\"{win_bin}\\\" serve --vault \\\"%1\\\"\"\r\n"
    );

    FileAssociationBundle {
        linux_desktop,
        linux_mime_xml,
        macos_info_plist,
        windows_hkcu_reg,
    }
}

/// Writes requested OS file-association artifacts atomically into `out_dir`.
pub fn write_file_associations(
    os_filter: &str,
    binary_path: &str,
    out_dir: &Path,
) -> Result<Vec<String>> {
    fs::create_dir_all(out_dir)?;
    let bundle = generate_file_associations(binary_path);
    let mut written = Vec::new();
    let mode = os_filter.trim().to_ascii_lowercase();

    if matches!(mode.as_str(), "linux" | "all") {
        let p1 = out_dir.join("hey-ho.desktop");
        atomic_write(&p1, &bundle.linux_desktop)?;
        written.push("hey-ho.desktop".into());
        let p2 = out_dir.join("hey-ho-mime.xml");
        atomic_write(&p2, &bundle.linux_mime_xml)?;
        written.push("hey-ho-mime.xml".into());
    }
    if matches!(mode.as_str(), "macos" | "mac" | "all") {
        let p = out_dir.join("Info.plist");
        atomic_write(&p, &bundle.macos_info_plist)?;
        written.push("Info.plist".into());
    }
    if matches!(mode.as_str(), "windows" | "win" | "all") {
        let p = out_dir.join("hey-ho-assoc.reg");
        atomic_write(&p, &bundle.windows_hkcu_reg)?;
        written.push("hey-ho-assoc.reg".into());
    }
    if written.is_empty() {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported --os '{os_filter}' (use linux, macos, windows, or all)"
        )));
    }
    Ok(written)
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn from_hex(hex: &str) -> Result<Vec<u8>> {
    let b = hex.as_bytes();
    if b.len() % 2 != 0 {
        return Err(HeyHoError::InvalidFormat("odd-length hex string".into()));
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(HeyHoError::InvalidFormat(format!(
            "invalid hex byte 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256::sha256_hex;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn lan_sync_enforces_rfc1918_blocks_metadata_ssrf_and_replays() {
        assert!(validate_lan_peer_addr("127.0.0.1:9444").is_ok());
        assert!(validate_lan_peer_addr("10.0.0.15:9444").is_ok());
        assert!(validate_lan_peer_addr("172.16.4.2:9444").is_ok());
        assert!(validate_lan_peer_addr("192.168.1.42:9444").is_ok());
        // Cloud metadata SSRF 169.254.0.0/16 MUST be blocked!
        assert!(matches!(
            validate_lan_peer_addr("169.254.169.254:80"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_lan_peer_addr("169.254.1.2:9444"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_lan_peer_addr("8.8.8.8:443"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_lan_peer_addr("sync.cloud.example:443"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Disallow delimiter injection in peer_id
        assert!(matches!(
            LanSyncEnvelope::seal("lan-secret-2026", "peer|injected", 1, b"x"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let env =
            LanSyncEnvelope::seal("lan-secret-2026", "peer-alpha", 7, b"Chapter diff").unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let recv_thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            receive_lan_envelope(stream).unwrap()
        });
        send_lan_envelope(&addr.to_string(), &env).unwrap();
        let received = recv_thread.join().unwrap();

        // Replay guard accepts first delivery and rejects replay of same or lower seq
        let mut guard = LanReplayGuard::default();
        assert_eq!(
            guard.verify_and_open(&received, "lan-secret-2026").unwrap(),
            b"Chapter diff"
        );
        assert!(matches!(
            guard.verify_and_open(&received, "lan-secret-2026"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Reject expired timestamp outside replay window
        let mut stale = received.clone();
        stale.timestamp_epoch = stale.timestamp_epoch.saturating_sub(3600);
        assert!(matches!(
            stale.open("lan-secret-2026"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        assert!(received.open("wrong-secret-99").is_err());

        let mut tampered = received;
        tampered.seq += 1;
        assert!(tampered.open("lan-secret-2026").is_err());
    }

    #[test]
    fn six_locale_i18n_and_rtl_detection_and_overlays() {
        let mut cat = I18nCatalog::builtin();
        for loc in SUPPORTED_LOCALES {
            assert!(!cat.translate(loc, "app_title").is_empty());
        }
        assert!(!I18nCatalog::is_rtl("en"));
        assert!(!I18nCatalog::is_rtl("es"));
        assert!(!I18nCatalog::is_rtl("fr"));
        assert!(!I18nCatalog::is_rtl("de"));
        assert!(I18nCatalog::is_rtl("ar"));
        assert!(I18nCatalog::is_rtl("Ar-SA"));
        assert!(I18nCatalog::is_rtl("he"));
        // Must not misclassify "est" as "es" or "arc" as "ar"
        assert!(!I18nCatalog::is_rtl("arc"));
        assert_eq!(cat.translate("est", "tab_write"), "Write");

        // Custom locale overlay works
        cat.load_json_overlay(r#"{"pt": {"tab_write": "Escrever"}}"#)
            .unwrap();
        assert_eq!(cat.translate("pt-BR", "tab_write"), "Escrever");

        let he_json = cat.locale_to_json("he");
        assert_eq!(he_json.get("dir").and_then(JsonValue::as_str), Some("rtl"));
    }

    #[test]
    fn uk_english_default_and_five_regional_english_variants_work() {
        let cat = I18nCatalog::builtin();
        assert_eq!(DEFAULT_LOCALE, "en-GB");
        assert_eq!(
            SUPPORTED_ENGLISH_LOCALES,
            ["en-GB", "en-US", "en-IN", "en-AU", "en-ZA"]
        );

        // Legacy bare "en" maps smoothly to UK English ("en-GB")
        let en_json = cat.locale_to_json("en");
        assert_eq!(
            en_json.get("locale").and_then(JsonValue::as_str),
            Some("en-GB")
        );
        assert_eq!(
            en_json.get("default_locale").and_then(JsonValue::as_str),
            Some("en-GB")
        );

        // UK English labels on en-GB, en-IN, en-AU, en-ZA (and bare "en")
        for loc in ["en", "en-GB", "en_gb", "en-IN", "en-AU", "en-ZA"] {
            assert_eq!(cat.translate(loc, "colour"), "Colour");
            assert_eq!(cat.translate(loc, "centre"), "Centre");
            assert_eq!(cat.translate(loc, "analyse"), "Analyse");
            assert_eq!(cat.translate(loc, "summarise"), "Summarise");
            assert_eq!(cat.translate(loc, "optimise"), "Optimise");
            assert_eq!(cat.translate(loc, "customise"), "Customise");
            assert_eq!(cat.translate(loc, "visualise"), "Visualise");
            assert_eq!(cat.translate(loc, "organise"), "Organise");
            assert_eq!(
                cat.translate(loc, "humaniser"),
                "De-AI / Anti-Slop Humaniser"
            );
        }

        // American English (en-US) labels
        assert_eq!(cat.translate("en-US", "colour"), "Color");
        assert_eq!(cat.translate("en-US", "centre"), "Center");
        assert_eq!(cat.translate("en-US", "analyse"), "Analyze");
        assert_eq!(cat.translate("en-US", "summarise"), "Summarize");
        assert_eq!(cat.translate("en-US", "optimise"), "Optimize");
        assert_eq!(cat.translate("en-US", "customise"), "Customize");
        assert_eq!(cat.translate("en-US", "visualise"), "Visualize");
        assert_eq!(cat.translate("en-US", "organise"), "Organize");
        assert_eq!(cat.translate("en-US", "paper_size"), "US Letter");

        // Regional variant metadata
        assert_eq!(cat.translate("en-GB", "currency"), "GBP (£)");
        assert_eq!(cat.translate("en-IN", "currency"), "INR (₹)");
        assert_eq!(cat.translate("en-AU", "currency"), "AUD (A$)");
        assert_eq!(cat.translate("en-ZA", "currency"), "ZAR (R)");
        assert_eq!(cat.translate("en-ZA", "date_format"), "YYYY-MM-DD");
        assert_eq!(
            cat.locale_to_json("en-ZA")
                .get("locale")
                .and_then(JsonValue::as_str),
            Some("en-ZA")
        );
    }

    #[test]
    fn plugin_registry_trust_gate_and_file_associations() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("heyho_plugins_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&root).unwrap();
        let plugin_script = root.join("formatter.json");
        let content = br#"{"op":"trim"}"#;
        atomic_write(&plugin_script, std::str::from_utf8(content).unwrap()).unwrap();
        let good_hash = sha256_hex(content);

        let mut reg = PluginRegistry::default();
        for bad_perm in ["network", "http", "exec", "shell", "subprocess"] {
            assert!(reg
                .register_verified(
                    &root,
                    PluginManifest {
                        id: "bad-net".into(),
                        name: "Disallowed Plugin".into(),
                        version: "1.0.0".into(),
                        entry_rel_path: "formatter.json".into(),
                        expected_sha256: good_hash.clone(),
                        permissions: vec![bad_perm.into()],
                        license: "MIT".into(),
                    }
                )
                .is_err());
        }

        assert!(reg
            .register_verified(
                &root,
                PluginManifest {
                    id: "bad-hash".into(),
                    name: "Tampered".into(),
                    version: "1.0.0".into(),
                    entry_rel_path: "formatter.json".into(),
                    expected_sha256: "0".repeat(64),
                    permissions: vec!["read_doc".into()],
                    license: "MIT".into(),
                }
            )
            .is_err());

        reg.register_verified(
            &root,
            PluginManifest {
                id: "trimmer".into(),
                name: "Whitespace Trimmer".into(),
                version: "1.0.0".into(),
                entry_rel_path: "formatter.json".into(),
                expected_sha256: good_hash,
                permissions: vec!["read_doc".into()],
                license: "MIT".into(),
            },
        )
        .unwrap();
        assert_eq!(reg.verify_all(&root).unwrap(), 1);

        // Verify .desktop quoting, newline stripping, and .reg quote escaping
        let tricky = generate_file_associations("/opt/My \"App\"\nEvil=1/hey-ho");
        assert!(tricky
            .linux_desktop
            .contains("Exec=\"/opt/My \\\"App\\\"Evil=1/hey-ho\" serve %f"));
        assert!(!tricky.linux_desktop.contains("\nEvil=1"));
        assert!(tricky
            .windows_hkcu_reg
            .contains("\\\\opt\\\\My \\\"App\\\"Evil=1\\\\hey-ho"));
        assert!(tricky.windows_hkcu_reg_utf16le().starts_with(&[0xff, 0xfe]));

        let assoc_dir = root.join("assoc");
        let written = write_file_associations("all", "/usr/local/bin/hey-ho", &assoc_dir).unwrap();
        assert_eq!(written.len(), 4);
        assert!(fs::read_to_string(assoc_dir.join("hey-ho.desktop"))
            .unwrap()
            .contains("[Desktop Entry]"));
        assert!(fs::read_to_string(assoc_dir.join("Info.plist"))
            .unwrap()
            .contains("CFBundleDocumentTypes"));
        assert!(fs::read_to_string(assoc_dir.join("hey-ho-assoc.reg"))
            .unwrap()
            .contains("HKEY_CURRENT_USER"));
        let _ = fs::remove_dir_all(&root);
    }
}
