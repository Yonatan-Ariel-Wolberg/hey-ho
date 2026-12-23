//! Zero-cloud LAN Peer Sync (Loopback / RFC1918 only, HMAC-SHA256 authenticated),
//! 6-Locale JSON i18n & RTL Engine (`en`, `es`, `fr`, `de`, `ar` RTL, `he` RTL),
//! SHA-256 Trust-Gated Local Plugin SDK Registry, and OS File-Type Association Generator.

use crate::error::{HeyHoError, Result};
use crate::fs_safe::{atomic_write, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::{sha256_bytes, sha256_file};
use crate::vault::{ct_eq, hmac_sha256_two, random_bytes, sha256_ctr_xor};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// 1. Encrypted Loopback / RFC1918 Zero-Cloud LAN Peer Sync
// ---------------------------------------------------------------------------

/// Validates that a peer socket address is strictly loopback (`127.0.0.0/8`, `::1`),
/// RFC1918 private LAN (`10/8`, `172.16/12`, `192.168/16`), or IPv6 ULA (`fc00::/7`) /
/// link-local (`fe80::/10`). Rejects all public/cloud IPs and external DNS names.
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
                || (a == 169 && b == 254)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    };
    if !allowed {
        return Err(HeyHoError::SecurityViolation(format!(
            "air-gap LAN guard rejected non-RFC1918 public address '{}'",
            addr.ip()
        )));
    }
    Ok(addr)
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
    /// Encrypts and HMAC-SHA256 authenticates `payload` for zero-cloud LAN peer sync.
    pub fn seal(shared_secret: &str, peer_id: &str, seq: u64, payload: &[u8]) -> Result<Self> {
        if shared_secret.len() < 8 {
            return Err(HeyHoError::SecurityViolation(
                "LAN sync shared secret must be at least 8 bytes".into(),
            ));
        }
        let enc_key = derive_lan_subkey(shared_secret, b"HEYHO-LAN-ENC");
        let mac_key = derive_lan_subkey(shared_secret, b"HEYHO-LAN-MAC");
        let nonce: [u8; 16] = random_bytes()?;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ct = sha256_ctr_xor(&enc_key, &nonce, payload);
        let header = format!("{peer_id}|{seq}|{ts}|{}", to_hex(&nonce));
        let mac = hmac_sha256_two(&mac_key, header.as_bytes(), &ct);

        Ok(Self {
            peer_id: peer_id.to_string(),
            seq,
            timestamp_epoch: ts,
            nonce_hex: to_hex(&nonce),
            ciphertext_hex: to_hex(&ct),
            mac_hex: to_hex(&mac),
        })
    }

    /// Constant-time HMAC-SHA256 verification and decryption of a LAN sync envelope.
    pub fn open(&self, shared_secret: &str) -> Result<Vec<u8>> {
        let enc_key = derive_lan_subkey(shared_secret, b"HEYHO-LAN-ENC");
        let mac_key = derive_lan_subkey(shared_secret, b"HEYHO-LAN-MAC");
        let nonce_vec = from_hex(&self.nonce_hex)?;
        if nonce_vec.len() != 16 {
            return Err(HeyHoError::InvalidFormat("invalid LAN sync nonce length".into()));
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nonce_vec);
        let ct = from_hex(&self.ciphertext_hex)?;
        let mac = from_hex(&self.mac_hex)?;

        let header = format!(
            "{}|{}|{}|{}",
            self.peer_id, self.seq, self.timestamp_epoch, self.nonce_hex
        );
        let expected = hmac_sha256_two(&mac_key, header.as_bytes(), &ct);
        if !ct_eq(&expected, &mac) {
            return Err(HeyHoError::IntegrityError(
                "LAN sync envelope HMAC verification failed".into(),
            ));
        }
        Ok(sha256_ctr_xor(&enc_key, &nonce, &ct))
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
        m.insert("nonce_hex".into(), JsonValue::String(self.nonce_hex.clone()));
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
                .ok_or_else(|| HeyHoError::InvalidFormat(format!("missing LAN envelope field '{k}'")))
        };
        Ok(Self {
            peer_id: get("peer_id")?,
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
pub fn receive_lan_envelope(stream: TcpStream) -> Result<LanSyncEnvelope> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut raw = Vec::new();
    stream.take(4 * 1024 * 1024).read_to_end(&mut raw)?;
    let s = std::str::from_utf8(&raw)
        .map_err(|_| HeyHoError::InvalidFormat("LAN sync payload is not valid UTF-8".into()))?;
    let val = parse_json(s)?;
    LanSyncEnvelope::from_json(&val)
}

fn derive_lan_subkey(secret: &str, domain: &[u8]) -> [u8; 32] {
    let mut data = Vec::with_capacity(domain.len() + 1 + secret.len());
    data.extend_from_slice(domain);
    data.push(b':');
    data.extend_from_slice(secret.as_bytes());
    sha256_bytes(&data)
}

// ---------------------------------------------------------------------------
// 2. 6-Locale JSON i18n & RTL Engine (en, es, fr, de, ar RTL, he RTL)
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

/// Supported built-in locale codes.
pub const SUPPORTED_LOCALES: [&str; 6] = ["en", "es", "fr", "de", "ar", "he"];

/// In-memory & JSON-serializable multi-locale UI catalog with RTL detection.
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
    /// Constructs the built-in 6-locale catalog (`en`, `es`, `fr`, `de`, `ar`, `he`).
    #[must_use]
    pub fn builtin() -> Self {
        let mut bundles = BTreeMap::new();
        bundles.insert(
            "en".into(),
            BTreeMap::from([
                ("app_title".into(), "Hey-Ho Studio".into()),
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
            ]),
        );
        bundles.insert(
            "es".into(),
            BTreeMap::from([
                ("app_title".into(), "Estudio Hey-Ho".into()),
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
            ]),
        );
        bundles.insert(
            "fr".into(),
            BTreeMap::from([
                ("app_title".into(), "Studio Hey-Ho".into()),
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
            ]),
        );
        bundles.insert(
            "de".into(),
            BTreeMap::from([
                ("app_title".into(), "Hey-Ho Studio".into()),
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
            ]),
        );
        bundles.insert(
            "ar".into(),
            BTreeMap::from([
                ("app_title".into(), "استوديو هاي-هو".into()),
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
            ]),
        );
        bundles.insert(
            "he".into(),
            BTreeMap::from([
                ("app_title".into(), "סטודיו היי-הו".into()),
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
            ]),
        );
        Self { bundles }
    }

    /// Returns whether `locale` uses right-to-left script (`ar`, `he`).
    #[must_use]
    pub fn direction(locale: &str) -> TextDirection {
        match normalize_locale(locale) {
            "ar" | "he" => TextDirection::Rtl,
            _ => TextDirection::Ltr,
        }
    }

    /// Returns `true` for RTL locales (`ar`, `he`).
    #[must_use]
    pub fn is_rtl(locale: &str) -> bool {
        Self::direction(locale) == TextDirection::Rtl
    }

    /// Translates `key` in `locale`, falling back to `en`, then returning `key`.
    #[must_use]
    pub fn translate<'a>(&'a self, locale: &str, key: &'a str) -> &'a str {
        let code = normalize_locale(locale);
        self.bundles
            .get(code)
            .and_then(|m| m.get(key))
            .or_else(|| self.bundles.get("en").and_then(|m| m.get(key)))
            .map(String::as_str)
            .unwrap_or(key)
    }

    /// Returns JSON payload for one locale including `dir` and all translated strings.
    #[must_use]
    pub fn locale_to_json(&self, locale: &str) -> JsonValue {
        let code = normalize_locale(locale);
        let mut root = BTreeMap::new();
        root.insert("locale".into(), JsonValue::String(code.into()));
        root.insert(
            "dir".into(),
            JsonValue::String(Self::direction(code).as_str().into()),
        );
        root.insert("rtl".into(), JsonValue::Bool(Self::is_rtl(code)));
        let strings: BTreeMap<String, JsonValue> = self
            .bundles
            .get(code)
            .or_else(|| self.bundles.get("en"))
            .map(|b| {
                b.iter()
                    .map(|(k, v)| (k.clone(), JsonValue::String(v.clone())))
                    .collect()
            })
            .unwrap_or_default();
        root.insert("strings".into(), JsonValue::Object(strings));
        JsonValue::Object(root)
    }

    /// Loads or merges custom JSON locale bundles (`{"en": {"k": "v"}}`).
    pub fn load_json_overlay(&mut self, raw_json: &str) -> Result<usize> {
        let val = parse_json(raw_json)?;
        let obj = val
            .as_object()
            .ok_or_else(|| HeyHoError::InvalidFormat("i18n JSON must be an object".into()))?;
        let mut count = 0usize;
        for (loc, entries) in obj {
            if let Some(map) = entries.as_object() {
                let target = self.bundles.entry(loc.to_ascii_lowercase()).or_default();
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

fn normalize_locale(locale: &str) -> &str {
    let lower = locale.trim();
    if lower.starts_with("es") || lower.starts_with("ES") {
        "es"
    } else if lower.starts_with("fr") || lower.starts_with("FR") {
        "fr"
    } else if lower.starts_with("de") || lower.starts_with("DE") {
        "de"
    } else if lower.starts_with("ar") || lower.starts_with("AR") {
        "ar"
    } else if lower.starts_with("he") || lower.starts_with("HE") || lower.starts_with("iw") {
        "he"
    } else {
        "en"
    }
}

// ---------------------------------------------------------------------------
// 3. SHA-256 Trust-Gated Local Plugin SDK Manifest Registry
// ---------------------------------------------------------------------------

/// Local plugin manifest gated by pinned SHA-256 digest and air-gap permissions.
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

const PROHIBITED_PLUGIN_PERMS: &[&str] = &["network", "cloud", "internet", "telemetry", "shell_unrestricted"];

/// Trust-gated local plugin registry.
#[derive(Clone, Debug, Default)]
pub struct PluginRegistry {
    pub plugins: Vec<PluginManifest>,
}

impl PluginRegistry {
    /// Verifies and registers a plugin inside `plugins_root`.
    /// Rejects path traversal, prohibited network/cloud permissions, and SHA-256 mismatch.
    pub fn register_verified(
        &mut self,
        plugins_root: &Path,
        manifest: PluginManifest,
    ) -> Result<String> {
        if manifest.id.trim().is_empty() {
            return Err(HeyHoError::InvalidFormat("plugin id must not be empty".into()));
        }
        for perm in &manifest.permissions {
            let p = perm.trim().to_ascii_lowercase();
            if PROHIBITED_PLUGIN_PERMS.contains(&p.as_str()) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "plugin '{}' requests prohibited air-gap permission '{perm}'",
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

/// Generates offline desktop file-association descriptors for Linux XDG, macOS `Info.plist`,
/// and Windows HKCU `.reg` covering `.heyho`, `.hhvault`, `.md`, `.tex`, `.docx`, `.scriv`.
#[must_use]
pub fn generate_file_associations(binary_path: &str) -> FileAssociationBundle {
    let bin = if binary_path.trim().is_empty() {
        "hey-ho"
    } else {
        binary_path.trim()
    };

    let linux_desktop = format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Hey-Ho Studio\n\
         Comment=100% Pure-Rust Offline Writing and Publishing Suite\n\
         Exec={bin} serve\n\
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

    let win_bin = bin.replace('/', "\\").replace('\\', "\\\\");
    let windows_hkcu_reg = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\.heyho]\r\n\
         @=\"HeyHo.Project\"\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\.hhvault]\r\n\
         @=\"HeyHo.Vault\"\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\HeyHo.Project\\shell\\open\\command]\r\n\
         @=\"\\\"{win_bin}\\\" serve\"\r\n\r\n\
         [HKEY_CURRENT_USER\\Software\\Classes\\HeyHo.Vault\\shell\\open\\command]\r\n\
         @=\"\\\"{win_bin}\\\" vault unseal \\\"%1\\\"\"\r\n"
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
    fn lan_sync_enforces_rfc1918_and_authenticates_envelopes() {
        assert!(validate_lan_peer_addr("127.0.0.1:9444").is_ok());
        assert!(validate_lan_peer_addr("10.0.0.15:9444").is_ok());
        assert!(validate_lan_peer_addr("172.16.4.2:9444").is_ok());
        assert!(validate_lan_peer_addr("192.168.1.42:9444").is_ok());
        assert!(matches!(
            validate_lan_peer_addr("8.8.8.8:443"),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_lan_peer_addr("sync.cloud.example:443"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let env = LanSyncEnvelope::seal("lan-secret-2026", "peer-alpha", 7, b"Chapter diff").unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let recv_thread = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            receive_lan_envelope(stream).unwrap()
        });
        send_lan_envelope(&addr.to_string(), &env).unwrap();
        let received = recv_thread.join().unwrap();
        assert_eq!(received.open("lan-secret-2026").unwrap(), b"Chapter diff");
        assert!(received.open("wrong-secret-99").is_err());

        let mut tampered = received;
        tampered.seq += 1;
        assert!(tampered.open("lan-secret-2026").is_err());
    }

    #[test]
    fn six_locale_i18n_and_rtl_detection() {
        let cat = I18nCatalog::builtin();
        for loc in SUPPORTED_LOCALES {
            assert!(!cat.translate(loc, "app_title").is_empty());
        }
        assert!(!I18nCatalog::is_rtl("en"));
        assert!(!I18nCatalog::is_rtl("es"));
        assert!(!I18nCatalog::is_rtl("fr"));
        assert!(!I18nCatalog::is_rtl("de"));
        assert!(I18nCatalog::is_rtl("ar"));
        assert!(I18nCatalog::is_rtl("he"));
        let he_json = cat.locale_to_json("he");
        assert_eq!(he_json.get("dir").and_then(JsonValue::as_str), Some("rtl"));
    }

    #[test]
    fn plugin_registry_trust_gate_and_file_associations() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "heyho_plugins_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&root).unwrap();
        let plugin_script = root.join("formatter.json");
        let content = br#"{"op":"trim"}"#;
        atomic_write(&plugin_script, std::str::from_utf8(content).unwrap()).unwrap();
        let good_hash = sha256_hex(content);

        let mut reg = PluginRegistry::default();
        assert!(reg
            .register_verified(
                &root,
                PluginManifest {
                    id: "bad-net".into(),
                    name: "Cloud Plugin".into(),
                    version: "1.0.0".into(),
                    entry_rel_path: "formatter.json".into(),
                    expected_sha256: good_hash.clone(),
                    permissions: vec!["network".into()],
                    license: "MIT".into(),
                }
            )
            .is_err());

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
