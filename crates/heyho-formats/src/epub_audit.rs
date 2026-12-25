//! **PressForge** — EPUB 3.0 / 3.3 standards validator and full-wrap print cover calculator.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strictly read-only in-memory OCF/OPF/XHTML validation via hardened `ZipReader`, root-bounded relative href normalization, finite-dimension geometry guards, and XML-validated SVG output
//! - **Key Public APIs:** `DEFAULT_BLEED_MM`, `DEFAULT_SAFETY_MARGIN_MM`, `HARDCOVER_WRAP_MM`, `HARDCOVER_BOARD_OVERHANG_MM`, `HARDCOVER_SPINE_ALLOWANCE_MM`, `EpubAuditSeverity`, `EpubAuditIssue`, `EpubAuditReport`, `audit_epub_bytes`, `BindingType`, `CoverPaperStock`, `PrintCoverSpec`, `BarcodeSafeZone`, `PrintCoverDimensions`, `calculate_print_cover`, `render_cover_template_svg`
//!
//! Audits `.epub` packages across entry-0 uncompressed `mimetype`, `META-INF/container.xml`, OPF 3.0 metadata/manifest/spine, `nav` TOC, well-formed XHTML, internal link/anchor resolution, and image `alt` accessibility, and computes paperback/hardcover spine, bleed, barcode safe zone, and 300-DPI vector SVG cover guides.

use heyho_core::error::{HeyHoError, Result};
use heyho_core::json::JsonValue;
use heyho_core::xml::{extract_attr, validate_well_formed_xml, xml_escape, xml_unescape};
use heyho_core::zip::ZipReader;
use std::collections::{BTreeMap, HashMap, HashSet};

const EPUB_MIMETYPE_BYTES: &[u8] = b"application/epub+zip";
/// Standard KDP / IngramSpark paperback bleed: 0.125 in = 3.175 mm.
pub const DEFAULT_BLEED_MM: f64 = 3.175;
/// Standard interior text safety margin: 0.25 in = 6.35 mm.
pub const DEFAULT_SAFETY_MARGIN_MM: f64 = 6.35;
/// Hardcover casewrap board turn-in wrap: 15.0 mm.
pub const HARDCOVER_WRAP_MM: f64 = 15.0;
/// Hardcover board overhang beyond interior trim: 3.175 mm (0.125 in).
pub const HARDCOVER_BOARD_OVERHANG_MM: f64 = 3.175;
/// Hardcover rigid binder board + hinge spine allowance: 4.5 mm.
pub const HARDCOVER_SPINE_ALLOWANCE_MM: f64 = 4.5;

// ============================================================================
// PressForge — EPUB 3 Validator
// ============================================================================

/// Severity level for an [`EpubAuditIssue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpubAuditSeverity {
    Error,
    Warning,
    Info,
}

impl EpubAuditSeverity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warning => "WARNING",
            Self::Info => "INFO",
        }
    }
}

/// Individual diagnostic produced by [`audit_epub_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpubAuditIssue {
    pub severity: EpubAuditSeverity,
    pub code: String,
    pub location: String,
    pub message: String,
}

/// Complete EPUB 3 compliance, link-integrity, and accessibility audit report (`PressForge`).
#[derive(Clone, Debug)]
pub struct EpubAuditReport {
    pub passed: bool,
    pub epub_version: String,
    pub opf_path: String,
    pub title: String,
    pub identifier: String,
    pub language: String,
    pub modified: String,
    pub mimetype_valid: bool,
    pub container_valid: bool,
    pub nav_present: bool,
    pub manifest_item_count: usize,
    pub spine_item_count: usize,
    pub xhtml_documents_checked: usize,
    pub internal_links_checked: usize,
    pub broken_internal_links: Vec<String>,
    pub total_images: usize,
    pub images_with_alt: usize,
    pub images_missing_alt: usize,
    /// Image alt-text accessibility score on a `0.0..=100.0` scale (`100.0` when 0 images).
    pub accessibility_score: f64,
    pub issues: Vec<EpubAuditIssue>,
}

impl EpubAuditReport {
    /// Serializes the EPUB audit report into a structured [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("PressForge".into()));
        m.insert("passed".into(), JsonValue::Bool(self.passed));
        m.insert(
            "epub_version".into(),
            JsonValue::String(self.epub_version.clone()),
        );
        m.insert("opf_path".into(), JsonValue::String(self.opf_path.clone()));
        m.insert("title".into(), JsonValue::String(self.title.clone()));
        m.insert(
            "identifier".into(),
            JsonValue::String(self.identifier.clone()),
        );
        m.insert("language".into(), JsonValue::String(self.language.clone()));
        m.insert("modified".into(), JsonValue::String(self.modified.clone()));
        m.insert(
            "mimetype_valid".into(),
            JsonValue::Bool(self.mimetype_valid),
        );
        m.insert(
            "container_valid".into(),
            JsonValue::Bool(self.container_valid),
        );
        m.insert("nav_present".into(), JsonValue::Bool(self.nav_present));
        m.insert(
            "manifest_item_count".into(),
            JsonValue::Number(self.manifest_item_count as f64),
        );
        m.insert(
            "spine_item_count".into(),
            JsonValue::Number(self.spine_item_count as f64),
        );
        m.insert(
            "xhtml_documents_checked".into(),
            JsonValue::Number(self.xhtml_documents_checked as f64),
        );
        m.insert(
            "internal_links_checked".into(),
            JsonValue::Number(self.internal_links_checked as f64),
        );
        m.insert(
            "broken_internal_links".into(),
            JsonValue::Array(
                self.broken_internal_links
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert(
            "total_images".into(),
            JsonValue::Number(self.total_images as f64),
        );
        m.insert(
            "images_with_alt".into(),
            JsonValue::Number(self.images_with_alt as f64),
        );
        m.insert(
            "images_missing_alt".into(),
            JsonValue::Number(self.images_missing_alt as f64),
        );
        m.insert(
            "accessibility_score".into(),
            JsonValue::Number(self.accessibility_score),
        );
        let issues_json = self
            .issues
            .iter()
            .map(|iss| {
                let mut im = BTreeMap::new();
                im.insert(
                    "severity".into(),
                    JsonValue::String(iss.severity.as_str().into()),
                );
                im.insert("code".into(), JsonValue::String(iss.code.clone()));
                im.insert("location".into(), JsonValue::String(iss.location.clone()));
                im.insert("message".into(), JsonValue::String(iss.message.clone()));
                JsonValue::Object(im)
            })
            .collect();
        m.insert("issues".into(), JsonValue::Array(issues_json));
        JsonValue::Object(m)
    }
}

#[derive(Clone, Debug)]
struct ManifestItem {
    id: String,
    href: String,
    resolved_path: String,
    media_type: String,
    properties: String,
}

/// Strictly audits raw EPUB 3 archive bytes across OCF container layout, `mimetype` entry 0,
/// `META-INF/container.xml`, OPF 3.0 metadata (`dc:identifier`, `dc:title`, `dc:language`,
/// `dcterms:modified`), manifest file existence & media-types, spine idrefs, `nav` document,
/// well-formed XHTML across all content documents, internal link resolution, and image alt-text
/// accessibility scoring.
#[must_use]
pub fn audit_epub_bytes(bytes: &[u8]) -> EpubAuditReport {
    let mut report = EpubAuditReport {
        passed: false,
        epub_version: String::new(),
        opf_path: String::new(),
        title: String::new(),
        identifier: String::new(),
        language: String::new(),
        modified: String::new(),
        mimetype_valid: false,
        container_valid: false,
        nav_present: false,
        manifest_item_count: 0,
        spine_item_count: 0,
        xhtml_documents_checked: 0,
        internal_links_checked: 0,
        broken_internal_links: Vec::new(),
        total_images: 0,
        images_with_alt: 0,
        images_missing_alt: 0,
        accessibility_score: 100.0,
        issues: Vec::new(),
    };

    let reader = match ZipReader::from_bytes(bytes) {
        Ok(r) => r,
        Err(e) => {
            push_err(
                &mut report.issues,
                "ZIP_INVALID",
                "archive",
                format!("Failed hardened ZIP validation: {e}"),
            );
            return report;
        }
    };

    // 1. Strict OCF `mimetype` verification (entry 0, stored uncompressed, exact 20 bytes, no extra field)
    let entries = reader.entries();
    if entries.is_empty() {
        push_err(
            &mut report.issues,
            "EPUB_EMPTY",
            "archive",
            "EPUB ZIP archive contains 0 entries",
        );
        return report;
    }

    let first = &entries[0];
    let mut mime_ok = true;
    if first.name != "mimetype" {
        mime_ok = false;
        push_err(
            &mut report.issues,
            "MIMETYPE_NOT_FIRST",
            &first.name,
            format!(
                "Entry 0 MUST be 'mimetype' per OCF 3.3 §4.3 (found '{}')",
                first.name
            ),
        );
    }
    if first.method != 0 {
        mime_ok = false;
        push_err(
            &mut report.issues,
            "MIMETYPE_COMPRESSED",
            "mimetype",
            format!(
                "'mimetype' MUST be stored uncompressed (method 0), found method {}",
                first.method
            ),
        );
    }
    if first.data.as_slice() != EPUB_MIMETYPE_BYTES {
        mime_ok = false;
        push_err(
            &mut report.issues,
            "MIMETYPE_INVALID_BYTES",
            "mimetype",
            format!(
                "'mimetype' must be exact ASCII 'application/epub+zip' (20 bytes, no newline/BOM; found {} bytes)",
                first.data.len()
            ),
        );
    }
    // Check raw ZIP local-file-header extra-field length == 0 at byte offset 28..30; OCF 3.3
    // forbids extra fields before `mimetype` so the 20-byte ASCII string sits at exact offset 38.
    if bytes.len() >= 38 && &bytes[0..4] == b"PK\x03\x04" {
        let extra_len = u16::from_le_bytes([bytes[28], bytes[29]]);
        if extra_len != 0 {
            mime_ok = false;
            push_err(
                &mut report.issues,
                "MIMETYPE_EXTRA_FIELD",
                "mimetype",
                format!("'mimetype' local header MUST have extra_len == 0 (found {extra_len})"),
            );
        }
    }
    report.mimetype_valid = mime_ok;

    // 2. `META-INF/container.xml` verification
    let container_xml = match reader.read_text("META-INF/container.xml") {
        Ok(xml) => xml,
        Err(_) => {
            push_err(
                &mut report.issues,
                "CONTAINER_MISSING",
                "META-INF/container.xml",
                "Required OCF file 'META-INF/container.xml' is missing or not valid UTF-8",
            );
            return finalize_epub_report(report);
        }
    };
    if let Err(e) = validate_well_formed_xml(&container_xml) {
        push_err(
            &mut report.issues,
            "CONTAINER_MALFORMED_XML",
            "META-INF/container.xml",
            format!("Malformed XML in META-INF/container.xml: {e}"),
        );
        return finalize_epub_report(report);
    }

    let opf_path = extract_rootfile_path(&container_xml);
    match opf_path {
        Some((path, media)) => {
            report.opf_path = path.clone();
            if media != "application/oebps-package+xml" {
                push_err(
                    &mut report.issues,
                    "CONTAINER_BAD_MEDIATYPE",
                    "META-INF/container.xml",
                    format!(
                        "<rootfile> media-type must be 'application/oebps-package+xml' (found '{media}')"
                    ),
                );
            } else {
                report.container_valid = true;
            }
        }
        None => {
            push_err(
                &mut report.issues,
                "CONTAINER_NO_ROOTFILE",
                "META-INF/container.xml",
                "META-INF/container.xml missing <rootfile full-path=\"...\"/> declaration",
            );
            return finalize_epub_report(report);
        }
    }

    // 3. OPF 3.0 package & `<metadata>` verification
    let opf_xml = match reader.read_text(&report.opf_path) {
        Ok(xml) => xml,
        Err(_) => {
            let loc = report.opf_path.clone();
            push_err(
                &mut report.issues,
                "OPF_MISSING",
                &loc,
                format!("OPF package file '{loc}' referenced by container.xml does not exist"),
            );
            return finalize_epub_report(report);
        }
    };
    if let Err(e) = validate_well_formed_xml(&opf_xml) {
        let loc = report.opf_path.clone();
        push_err(
            &mut report.issues,
            "OPF_MALFORMED_XML",
            &loc,
            format!("Malformed XML in OPF package '{loc}': {e}"),
        );
        return finalize_epub_report(report);
    }

    // Check `<package version="3.x" unique-identifier="...">`
    let mut unique_id_attr = None;
    if let Some(pkg_tag) = find_open_tag(&opf_xml, "package") {
        let ver = extract_attr(pkg_tag, "version").unwrap_or_default();
        report.epub_version = ver.clone();
        if !ver.starts_with("3.") {
            let loc = report.opf_path.clone();
            push_err(
                &mut report.issues,
                "OPF_VERSION_NOT_3",
                &loc,
                format!("EPUB 3 requires <package version=\"3.0\"> (found '{ver}')"),
            );
        }
        unique_id_attr = extract_attr(pkg_tag, "unique-identifier");
        if unique_id_attr.as_deref().unwrap_or("").trim().is_empty() {
            let loc = report.opf_path.clone();
            push_err(
                &mut report.issues,
                "OPF_MISSING_UNIQUE_ID",
                &loc,
                "<package> missing required 'unique-identifier' attribute",
            );
        }
    } else {
        let loc = report.opf_path.clone();
        push_err(
            &mut report.issues,
            "OPF_NO_PACKAGE",
            &loc,
            "OPF file missing root <package> element",
        );
    }

    let opf_loc = report.opf_path.clone();
    // Mandatory metadata: dc:identifier, dc:title, dc:language, dcterms:modified
    let identifiers = extract_all_elements(&opf_xml, "dc:identifier");
    if let Some((first_tag, first_val)) = identifiers.first() {
        report.identifier = first_val.trim().to_string();
        let _ = first_tag;
    }
    if report.identifier.is_empty() {
        push_err(
            &mut report.issues,
            "META_MISSING_IDENTIFIER",
            &opf_loc,
            "OPF <metadata> missing non-empty <dc:identifier>",
        );
    } else if let Some(ref uid) = unique_id_attr {
        let matched = identifiers.iter().any(|(tag, val)| {
            extract_attr(tag, "id").as_deref() == Some(uid.as_str()) && !val.trim().is_empty()
        });
        if !matched {
            push_err(
                &mut report.issues,
                "META_UNIQUE_ID_UNMATCHED",
                &opf_loc,
                format!(
                    "unique-identifier='{uid}' does not match any <dc:identifier id=\"{uid}\">"
                ),
            );
        }
    }

    if let Some((_, title)) = extract_all_elements(&opf_xml, "dc:title").first() {
        report.title = title.trim().to_string();
    }
    if report.title.is_empty() {
        push_err(
            &mut report.issues,
            "META_MISSING_TITLE",
            &opf_loc,
            "OPF <metadata> missing non-empty <dc:title>",
        );
    }

    if let Some((_, lang)) = extract_all_elements(&opf_xml, "dc:language").first() {
        report.language = lang.trim().to_string();
    }
    if report.language.is_empty() {
        push_err(
            &mut report.issues,
            "META_MISSING_LANGUAGE",
            &opf_loc,
            "OPF <metadata> missing non-empty <dc:language>",
        );
    }

    let modified = extract_dcterms_modified(&opf_xml);
    match modified {
        Some(m) if is_valid_epub_modified_timestamp(&m) => {
            report.modified = m;
        }
        Some(m) => {
            report.modified = m.clone();
            push_err(
                &mut report.issues,
                "META_INVALID_MODIFIED",
                &opf_loc,
                format!(
                    "OPF dcterms:modified must be UTC ISO-8601 CCYY-MM-DDThh:mm:ssZ (found '{m}')"
                ),
            );
        }
        None => {
            push_err(
                &mut report.issues,
                "META_MISSING_MODIFIED",
                &opf_loc,
                "OPF 3.0 <metadata> missing required <meta property=\"dcterms:modified\">",
            );
        }
    }

    // 4. Parse `<manifest>` items & check file existence + media-types
    let opf_dir = parent_zip_dir(&report.opf_path);
    let manifest_items = parse_manifest_items(&opf_xml, opf_dir);
    report.manifest_item_count = manifest_items.len();

    let mut manifest_by_id: HashMap<String, ManifestItem> = HashMap::new();
    let mut nav_items: Vec<ManifestItem> = Vec::new();

    for item in &manifest_items {
        if item.id.is_empty() {
            push_err(
                &mut report.issues,
                "MANIFEST_MISSING_ID",
                &opf_loc,
                format!("Manifest item href='{}' missing 'id'", item.href),
            );
            continue;
        }
        if manifest_by_id.contains_key(&item.id) {
            push_err(
                &mut report.issues,
                "MANIFEST_DUPLICATE_ID",
                &opf_loc,
                format!("Duplicate manifest item id '{}'", item.id),
            );
        }
        if item.href.is_empty() {
            push_err(
                &mut report.issues,
                "MANIFEST_MISSING_HREF",
                &opf_loc,
                format!("Manifest item id='{}' missing 'href'", item.id),
            );
        }
        if !item.media_type.contains('/') {
            push_err(
                &mut report.issues,
                "MANIFEST_BAD_MEDIATYPE",
                &item.resolved_path,
                format!(
                    "Manifest item '{}' has invalid media-type '{}'",
                    item.id, item.media_type
                ),
            );
        } else if let Some(expected_warning) =
            check_media_type_extension_mismatch(&item.resolved_path, &item.media_type)
        {
            push_warn(
                &mut report.issues,
                "MANIFEST_MEDIATYPE_MISMATCH",
                &item.resolved_path,
                expected_warning,
            );
        }

        if reader.get(&item.resolved_path).is_none() {
            push_err(
                &mut report.issues,
                "MANIFEST_FILE_MISSING",
                &item.resolved_path,
                format!(
                    "Manifest item '{}' references missing archive file '{}'",
                    item.id, item.resolved_path
                ),
            );
        }

        if item.properties.split_whitespace().any(|tok| tok == "nav") {
            nav_items.push(item.clone());
        }
        manifest_by_id.insert(item.id.clone(), item.clone());
    }

    // 5. Verify `<spine>` idrefs
    let spine_idrefs = parse_spine_idrefs(&opf_xml);
    report.spine_item_count = spine_idrefs.len();
    if spine_idrefs.is_empty() {
        push_err(
            &mut report.issues,
            "SPINE_EMPTY",
            &opf_loc,
            "OPF <spine> contains 0 <itemref> entries",
        );
    }
    for idref in &spine_idrefs {
        match manifest_by_id.get(idref) {
            None => push_err(
                &mut report.issues,
                "SPINE_UNKNOWN_IDREF",
                &opf_loc,
                format!("Spine <itemref idref=\"{idref}\"/> does not match any manifest item"),
            ),
            Some(item) => {
                let mt = item.media_type.to_ascii_lowercase();
                if mt != "application/xhtml+xml" && mt != "image/svg+xml" {
                    push_warn(
                        &mut report.issues,
                        "SPINE_NON_CONTENT_DOC",
                        &item.resolved_path,
                        format!(
                            "Spine item '{}' has non-XHTML/SVG media-type '{}'",
                            item.id, item.media_type
                        ),
                    );
                }
            }
        }
    }

    // 6. Verify EPUB 3 `nav` document presence & `<nav epub:type="toc">`
    if nav_items.is_empty() {
        push_err(
            &mut report.issues,
            "NAV_MISSING",
            &opf_loc,
            "EPUB 3 requires a manifest item with properties=\"nav\"",
        );
    } else {
        if nav_items.len() > 1 {
            push_err(
                &mut report.issues,
                "NAV_DUPLICATE",
                &opf_loc,
                format!(
                    "EPUB 3 allows only one properties=\"nav\" document (found {})",
                    nav_items.len()
                ),
            );
        }
        let nav = &nav_items[0];
        if let Ok(nav_xml) = reader.read_text(&nav.resolved_path) {
            if validate_well_formed_xml(&nav_xml).is_ok()
                && nav_xml.contains("<nav")
                && nav_xml.contains("toc")
            {
                report.nav_present = true;
            } else {
                push_err(
                    &mut report.issues,
                    "NAV_INVALID_TOC",
                    &nav.resolved_path,
                    "Navigation document must be well-formed XHTML containing <nav epub:type=\"toc\">",
                );
            }
        }
    }

    // 7. Well-formed XHTML across ALL content documents + collect IDs, internal links & <img> alt-text
    let mut file_ids: HashMap<String, HashSet<String>> = HashMap::new();
    let mut pending_links: Vec<(String, String)> = Vec::new(); // (source_path, raw_href)

    for item in &manifest_items {
        let mt = item.media_type.to_ascii_lowercase();
        let is_xhtml = mt == "application/xhtml+xml"
            || item.resolved_path.ends_with(".xhtml")
            || item.resolved_path.ends_with(".html")
            || item.resolved_path.ends_with(".htm");
        let is_svg = mt == "image/svg+xml" || item.resolved_path.ends_with(".svg");

        if !is_xhtml && !is_svg {
            continue;
        }
        let Ok(content) = reader.read_text(&item.resolved_path) else {
            continue;
        };
        if let Err(e) = validate_well_formed_xml(&content) {
            push_err(
                &mut report.issues,
                "XHTML_MALFORMED",
                &item.resolved_path,
                format!("Malformed XHTML/XML in '{}': {e}", item.resolved_path),
            );
            continue;
        }
        if is_xhtml {
            report.xhtml_documents_checked += 1;
            file_ids.insert(item.resolved_path.clone(), collect_xml_ids(&content));

            // Collect internal links (<a href>, <link href>, <img src>)
            for href in collect_element_attr_values(&content, "a", "href") {
                pending_links.push((item.resolved_path.clone(), href));
            }
            for href in collect_element_attr_values(&content, "link", "href") {
                pending_links.push((item.resolved_path.clone(), href));
            }
            for src in collect_element_attr_values(&content, "img", "src") {
                pending_links.push((item.resolved_path.clone(), src));
            }

            // Accessibility scan: every <img> MUST carry meaningful alt text (or explicit decorative role)
            for img_tag in collect_open_tags(&content, "img") {
                report.total_images += 1;
                let alt_opt = extract_attr(img_tag, "alt");
                let role = extract_attr(img_tag, "role").unwrap_or_default();
                let aria_hidden = extract_attr(img_tag, "aria-hidden").unwrap_or_default();
                let is_decorative = role.eq_ignore_ascii_case("presentation")
                    || role.eq_ignore_ascii_case("none")
                    || aria_hidden.eq_ignore_ascii_case("true");
                let alt_ok = match alt_opt {
                    Some(ref a) if !a.trim().is_empty() => true,
                    Some(_) if is_decorative => true,
                    _ => false,
                };
                if alt_ok {
                    report.images_with_alt += 1;
                } else {
                    report.images_missing_alt += 1;
                    let src = extract_attr(img_tag, "src").unwrap_or_else(|| "<img?>".into());
                    push_warn(
                        &mut report.issues,
                        "A11Y_IMG_MISSING_ALT",
                        &item.resolved_path,
                        format!("Image '{src}' is missing descriptive alt text"),
                    );
                }
            }
        }
    }

    // 8. Verify internal link & anchor fragment resolution
    for (src_doc, raw_ref) in pending_links {
        let trimmed = raw_ref.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.is_empty()
            || lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("mailto:")
            || lower.starts_with("tel:")
            || lower.starts_with("data:")
            || lower.starts_with("javascript:")
        {
            continue;
        }
        report.internal_links_checked += 1;
        let (path_part, frag_opt) = match trimmed.split_once('#') {
            Some((p, f)) => (p, Some(f)),
            None => (trimmed, None),
        };
        let target_path = if path_part.is_empty() {
            src_doc.clone()
        } else {
            resolve_zip_relative_path(parent_zip_dir(&src_doc), &percent_decode_href(path_part))
        };

        if reader.get(&target_path).is_none() {
            let desc = format!("{src_doc} -> {trimmed} (missing target '{target_path}')");
            report.broken_internal_links.push(desc.clone());
            push_err(&mut report.issues, "BROKEN_INTERNAL_LINK", &src_doc, desc);
        } else if let Some(frag) = frag_opt {
            let clean_frag = percent_decode_href(frag);
            if !clean_frag.is_empty() {
                if let Some(ids) = file_ids.get(&target_path) {
                    if !ids.contains(&clean_frag) {
                        let desc = format!(
                            "{src_doc} -> {trimmed} (missing anchor '#{clean_frag}' in '{target_path}')"
                        );
                        report.broken_internal_links.push(desc.clone());
                        push_err(&mut report.issues, "BROKEN_INTERNAL_ANCHOR", &src_doc, desc);
                    }
                }
            }
        }
    }

    // 9. Image alt-text accessibility score (0.0..=100.0)
    report.accessibility_score = if report.total_images == 0 {
        100.0
    } else {
        ((report.images_with_alt as f64 / report.total_images as f64) * 10_000.0).round() / 100.0
    };

    finalize_epub_report(report)
}

fn finalize_epub_report(mut report: EpubAuditReport) -> EpubAuditReport {
    report.passed = !report
        .issues
        .iter()
        .any(|i| i.severity == EpubAuditSeverity::Error);
    report
}

fn push_err(issues: &mut Vec<EpubAuditIssue>, code: &str, loc: &str, msg: impl Into<String>) {
    issues.push(EpubAuditIssue {
        severity: EpubAuditSeverity::Error,
        code: code.to_string(),
        location: loc.to_string(),
        message: msg.into(),
    });
}

fn push_warn(issues: &mut Vec<EpubAuditIssue>, code: &str, loc: &str, msg: impl Into<String>) {
    issues.push(EpubAuditIssue {
        severity: EpubAuditSeverity::Warning,
        code: code.to_string(),
        location: loc.to_string(),
        message: msg.into(),
    });
}

fn extract_rootfile_path(container_xml: &str) -> Option<(String, String)> {
    let tag = find_open_tag(container_xml, "rootfile")?;
    let path = extract_attr(tag, "full-path")?;
    let media = extract_attr(tag, "media-type").unwrap_or_default();
    Some((path, media))
}

fn find_open_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let needle = format!("<{tag}");
    let mut pos = 0usize;
    let bytes = xml.as_bytes();
    while let Some(rel) = xml[pos..].find(&needle) {
        let start = pos + rel;
        let after = start + needle.len();
        if matches!(
            bytes.get(after),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        ) {
            let gt = xml[start..].find('>')?;
            return Some(&xml[start..=start + gt]);
        }
        pos = after;
    }
    None
}

fn collect_open_tags<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let needle = format!("<{tag}");
    let mut out = Vec::new();
    let mut pos = 0usize;
    let bytes = xml.as_bytes();
    while let Some(rel) = xml[pos..].find(&needle) {
        let start = pos + rel;
        let after = start + needle.len();
        if matches!(
            bytes.get(after),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        ) {
            if let Some(gt) = xml[start..].find('>') {
                out.push(&xml[start..=start + gt]);
                pos = start + gt + 1;
                continue;
            }
        }
        pos = after;
    }
    out
}

fn extract_all_elements<'a>(xml: &'a str, tag: &str) -> Vec<(&'a str, String)> {
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let needle = format!("<{tag}");
    let mut pos = 0usize;
    let bytes = xml.as_bytes();
    while let Some(rel) = xml[pos..].find(&needle) {
        let start = pos + rel;
        let after = start + needle.len();
        if !matches!(
            bytes.get(after),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n' | b'\r')
        ) {
            pos = after;
            continue;
        }
        let Some(gt) = xml[start..].find('>') else {
            break;
        };
        let open_tag = &xml[start..=start + gt];
        if open_tag.ends_with("/>") {
            out.push((open_tag, String::new()));
            pos = start + gt + 1;
            continue;
        }
        let body_start = start + gt + 1;
        let Some(close_rel) = xml[body_start..].find(&close) else {
            break;
        };
        let body = xml_unescape(&xml[body_start..body_start + close_rel]);
        out.push((open_tag, body));
        pos = body_start + close_rel + close.len();
    }
    out
}

fn extract_dcterms_modified(opf_xml: &str) -> Option<String> {
    for (tag, val) in extract_all_elements(opf_xml, "meta") {
        if extract_attr(tag, "property").as_deref() == Some("dcterms:modified") {
            return Some(val.trim().to_string());
        }
    }
    None
}

fn is_valid_epub_modified_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 {
        return false;
    }
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18];
    digits.iter().all(|&i| b[i].is_ascii_digit())
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
}

fn parent_zip_dir(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[..idx],
        None => "",
    }
}

fn resolve_zip_relative_path(base_dir: &str, rel: &str) -> String {
    // Normalize relative archive hrefs via an in-memory segment stack so `..` components collapse
    // cleanly within the ZIP root and never escape the archive namespace.
    let raw = if let Some(abs) = rel.strip_prefix('/') {
        abs.to_string()
    } else if base_dir.is_empty() {
        rel.to_string()
    } else {
        format!("{base_dir}/{rel}")
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    stack.join("/")
}

fn percent_decode_href(href: &str) -> String {
    let bytes = href.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_manifest_items(opf_xml: &str, opf_dir: &str) -> Vec<ManifestItem> {
    let mut items = Vec::new();
    for tag in collect_open_tags(opf_xml, "item") {
        let id = extract_attr(tag, "id").unwrap_or_default();
        let href = extract_attr(tag, "href").unwrap_or_default();
        let media_type = extract_attr(tag, "media-type").unwrap_or_default();
        let properties = extract_attr(tag, "properties").unwrap_or_default();
        let decoded = percent_decode_href(&href);
        let resolved_path = resolve_zip_relative_path(opf_dir, &decoded);
        items.push(ManifestItem {
            id,
            href,
            resolved_path,
            media_type,
            properties,
        });
    }
    items
}

fn parse_spine_idrefs(opf_xml: &str) -> Vec<String> {
    collect_open_tags(opf_xml, "itemref")
        .into_iter()
        .filter_map(|tag| extract_attr(tag, "idref"))
        .collect()
}

fn check_media_type_extension_mismatch(path: &str, media_type: &str) -> Option<String> {
    let lower_p = path.to_ascii_lowercase();
    let lower_m = media_type.to_ascii_lowercase();
    let mismatch = (lower_p.ends_with(".xhtml") && lower_m != "application/xhtml+xml")
        || (lower_p.ends_with(".css") && lower_m != "text/css")
        || (lower_p.ends_with(".svg") && lower_m != "image/svg+xml")
        || (lower_p.ends_with(".png") && lower_m != "image/png")
        || ((lower_p.ends_with(".jpg") || lower_p.ends_with(".jpeg")) && lower_m != "image/jpeg");
    if mismatch {
        Some(format!(
            "File '{path}' extension disagrees with declared media-type '{media_type}'"
        ))
    } else {
        None
    }
}

fn collect_xml_ids(xml: &str) -> HashSet<String> {
    let mut ids = HashSet::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find('<') {
        let start = pos + rel;
        let Some(gt) = xml[start..].find('>') else {
            break;
        };
        let tag = &xml[start..=start + gt];
        if !tag.starts_with("</") && !tag.starts_with("<?") && !tag.starts_with("<!") {
            if let Some(id) = extract_attr(tag, "id") {
                if !id.is_empty() {
                    ids.insert(id);
                }
            }
            if let Some(xml_id) = extract_attr(tag, "xml:id") {
                if !xml_id.is_empty() {
                    ids.insert(xml_id);
                }
            }
        }
        pos = start + gt + 1;
    }
    ids
}

fn collect_element_attr_values(xml: &str, tag: &str, attr: &str) -> Vec<String> {
    collect_open_tags(xml, tag)
        .into_iter()
        .filter_map(|t| extract_attr(t, attr))
        .collect()
}

// ============================================================================
// PressForge — Print Cover Calculator & SVG Print Guide
// ============================================================================

/// Book binding style for full-wrap print cover geometry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindingType {
    Paperback,
    HardcoverCasewrap,
    HardcoverDustJacket,
}

impl BindingType {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Paperback => "Paperback",
            Self::HardcoverCasewrap => "Hardcover (Casewrap)",
            Self::HardcoverDustJacket => "Hardcover (Dust Jacket)",
        }
    }
}

/// Commercial POD paper caliper stock in mm per page (`PressForge`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverPaperStock {
    /// White 55 lb / 80 gsm uncoated (0.0572 mm/page = 0.002252 in/page).
    White,
    /// Cream 55 lb / 80 gsm uncoated (0.0635 mm/page = 0.002500 in/page).
    Cream,
    /// Standard color 55 lb / 80 gsm (0.0572 mm/page = 0.002252 in/page).
    StandardColor,
    /// Premium color 70 lb / 105 gsm (0.0596 mm/page = 0.002347 in/page).
    PremiumColor,
}

impl CoverPaperStock {
    /// Exact caliper thickness per page in millimetres.
    #[must_use]
    pub const fn caliper_mm(self) -> f64 {
        match self {
            Self::White => 0.0572,
            Self::Cream => 0.0635,
            Self::StandardColor => 0.0572,
            Self::PremiumColor => 0.0596,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::White => "White (0.0572 mm/pg)",
            Self::Cream => "Cream (0.0635 mm/pg)",
            Self::StandardColor => "Standard Color (0.0572 mm/pg)",
            Self::PremiumColor => "Premium Color (0.0596 mm/pg)",
        }
    }
}

/// Input specification for [`calculate_print_cover`] and [`render_cover_template_svg`].
#[derive(Clone, Debug)]
pub struct PrintCoverSpec {
    pub title: String,
    pub author: String,
    pub page_count: u32,
    /// Interior trim width in millimetres (e.g., 152.4 mm for 6×9 in, 148.0 mm for A5).
    pub trim_width_mm: f64,
    /// Interior trim height in millimetres (e.g., 228.6 mm for 6×9 in, 210.0 mm for A5).
    pub trim_height_mm: f64,
    pub paper_stock: CoverPaperStock,
    pub binding: BindingType,
    /// Paperback bleed in mm (defaults to `3.175` mm = 0.125 in).
    pub bleed_mm: f64,
    /// Safety margin inset from trim/spine edges in mm (defaults to `6.35` mm = 0.25 in).
    pub safety_margin_mm: f64,
    /// Dust-jacket flap width in mm (used only for `BindingType::HardcoverDustJacket`; default 88.9 mm = 3.5 in).
    pub flap_width_mm: f64,
}

impl PrintCoverSpec {
    /// Creates a standard 6×9 in (152.4 × 228.6 mm) paperback cover specification.
    #[must_use]
    pub fn standard_6x9_paperback(
        title: impl Into<String>,
        author: impl Into<String>,
        page_count: u32,
        paper_stock: CoverPaperStock,
    ) -> Self {
        Self {
            title: title.into(),
            author: author.into(),
            page_count,
            trim_width_mm: 152.4,
            trim_height_mm: 228.6,
            paper_stock,
            binding: BindingType::Paperback,
            bleed_mm: DEFAULT_BLEED_MM,
            safety_margin_mm: DEFAULT_SAFETY_MARGIN_MM,
            flap_width_mm: 0.0,
        }
    }

    /// Creates a print cover spec from inch trim dimensions.
    #[must_use]
    pub fn from_inches(
        title: impl Into<String>,
        author: impl Into<String>,
        page_count: u32,
        trim_width_in: f64,
        trim_height_in: f64,
        paper_stock: CoverPaperStock,
        binding: BindingType,
    ) -> Self {
        Self {
            title: title.into(),
            author: author.into(),
            page_count,
            trim_width_mm: trim_width_in * 25.4,
            trim_height_mm: trim_height_in * 25.4,
            paper_stock,
            binding,
            bleed_mm: DEFAULT_BLEED_MM,
            safety_margin_mm: DEFAULT_SAFETY_MARGIN_MM,
            flap_width_mm: if binding == BindingType::HardcoverDustJacket {
                88.9
            } else {
                0.0
            },
        }
    }
}

/// Exact ISBN barcode safe zone coordinates (mm from full-wrap top-left origin).
#[derive(Clone, Debug, PartialEq)]
pub struct BarcodeSafeZone {
    pub x_mm: f64,
    pub y_mm: f64,
    pub width_mm: f64,
    pub height_mm: f64,
}

/// Full print-ready cover wrap dimensions in mm, inches, and 300-DPI pixels (`PressForge`).
#[derive(Clone, Debug, PartialEq)]
pub struct PrintCoverDimensions {
    pub binding: BindingType,
    pub paper_stock: CoverPaperStock,
    pub page_count: u32,
    pub caliper_mm: f64,
    pub spine_width_mm: f64,
    pub spine_width_in: f64,
    pub spine_width_px_300dpi: u32,
    pub spine_text_allowed: bool,
    pub bleed_mm: f64,
    pub wrap_or_bleed_mm: f64,
    pub board_overhang_mm: f64,
    pub flap_width_mm: f64,
    pub trim_width_mm: f64,
    pub trim_height_mm: f64,
    pub safety_margin_mm: f64,
    pub full_width_mm: f64,
    pub full_height_mm: f64,
    pub full_width_in: f64,
    pub full_height_in: f64,
    pub full_width_px_300dpi: u32,
    pub full_height_px_300dpi: u32,
    pub barcode_zone: BarcodeSafeZone,
}

impl PrintCoverDimensions {
    /// Serializes full cover geometry to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("module".into(), JsonValue::String("PressForge".into()));
        m.insert(
            "binding".into(),
            JsonValue::String(self.binding.label().into()),
        );
        m.insert(
            "paper_stock".into(),
            JsonValue::String(self.paper_stock.label().into()),
        );
        m.insert(
            "page_count".into(),
            JsonValue::Number(f64::from(self.page_count)),
        );
        m.insert("caliper_mm".into(), JsonValue::Number(self.caliper_mm));
        m.insert(
            "spine_width_mm".into(),
            JsonValue::Number(self.spine_width_mm),
        );
        m.insert(
            "spine_width_in".into(),
            JsonValue::Number(self.spine_width_in),
        );
        m.insert(
            "spine_width_px_300dpi".into(),
            JsonValue::Number(f64::from(self.spine_width_px_300dpi)),
        );
        m.insert(
            "spine_text_allowed".into(),
            JsonValue::Bool(self.spine_text_allowed),
        );
        m.insert("bleed_mm".into(), JsonValue::Number(self.bleed_mm));
        m.insert(
            "wrap_or_bleed_mm".into(),
            JsonValue::Number(self.wrap_or_bleed_mm),
        );
        m.insert(
            "trim_width_mm".into(),
            JsonValue::Number(self.trim_width_mm),
        );
        m.insert(
            "trim_height_mm".into(),
            JsonValue::Number(self.trim_height_mm),
        );
        m.insert(
            "safety_margin_mm".into(),
            JsonValue::Number(self.safety_margin_mm),
        );
        m.insert(
            "full_width_mm".into(),
            JsonValue::Number(self.full_width_mm),
        );
        m.insert(
            "full_height_mm".into(),
            JsonValue::Number(self.full_height_mm),
        );
        m.insert(
            "full_width_in".into(),
            JsonValue::Number(self.full_width_in),
        );
        m.insert(
            "full_height_in".into(),
            JsonValue::Number(self.full_height_in),
        );
        m.insert(
            "full_width_px_300dpi".into(),
            JsonValue::Number(f64::from(self.full_width_px_300dpi)),
        );
        m.insert(
            "full_height_px_300dpi".into(),
            JsonValue::Number(f64::from(self.full_height_px_300dpi)),
        );
        JsonValue::Object(m)
    }
}

/// Computes exact paperback/hardcover spine width, bleed (3.175 mm), trim box, safety margin,
/// barcode safe zone, and full-wrap cover dimensions in mm, inches, and 300-DPI pixels.
pub fn calculate_print_cover(spec: &PrintCoverSpec) -> Result<PrintCoverDimensions> {
    let max_pages = match spec.binding {
        BindingType::Paperback => 828,
        BindingType::HardcoverCasewrap | BindingType::HardcoverDustJacket => 1_200,
    };
    if !(24..=max_pages).contains(&spec.page_count) {
        return Err(HeyHoError::InvalidFormat(format!(
            "page_count must be in 24..={max_pages} for {} (got {})",
            spec.binding.label(),
            spec.page_count
        )));
    }
    if !spec.trim_width_mm.is_finite() || spec.trim_width_mm < 70.0 || spec.trim_width_mm > 600.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "trim_width_mm must be finite in [70, 600] (got {})",
            spec.trim_width_mm
        )));
    }
    if !spec.trim_height_mm.is_finite()
        || spec.trim_height_mm < 100.0
        || spec.trim_height_mm > 600.0
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "trim_height_mm must be finite in [100, 600] (got {})",
            spec.trim_height_mm
        )));
    }
    if !spec.bleed_mm.is_finite() || spec.bleed_mm < 0.0 || spec.bleed_mm > 30.0 {
        return Err(HeyHoError::InvalidFormat(format!(
            "bleed_mm must be finite in [0, 30] (got {})",
            spec.bleed_mm
        )));
    }
    if !spec.safety_margin_mm.is_finite()
        || spec.safety_margin_mm < 0.0
        || spec.safety_margin_mm >= spec.trim_width_mm / 3.0
    {
        return Err(HeyHoError::InvalidFormat(format!(
            "safety_margin_mm out of range (got {})",
            spec.safety_margin_mm
        )));
    }

    let caliper_mm = spec.paper_stock.caliper_mm();
    let (spine_allowance_mm, wrap_or_bleed_mm, board_overhang_mm, flap_width_mm) =
        match spec.binding {
            BindingType::Paperback => (0.0, spec.bleed_mm, 0.0, 0.0),
            BindingType::HardcoverCasewrap => (
                HARDCOVER_SPINE_ALLOWANCE_MM,
                HARDCOVER_WRAP_MM,
                HARDCOVER_BOARD_OVERHANG_MM,
                0.0,
            ),
            BindingType::HardcoverDustJacket => (
                HARDCOVER_SPINE_ALLOWANCE_MM,
                spec.bleed_mm,
                HARDCOVER_BOARD_OVERHANG_MM,
                spec.flap_width_mm.max(70.0),
            ),
        };

    // Hardcover casewrap/dust-jacket bindings add rigid binder-board overhang beyond interior trim
    // and a fixed hinge/board spine allowance on top of `page_count * caliper_mm`.
    let spine_width_mm = f64::from(spec.page_count) * caliper_mm + spine_allowance_mm;
    let panel_w_mm = spec.trim_width_mm + board_overhang_mm;
    let panel_h_mm = spec.trim_height_mm + 2.0 * board_overhang_mm;

    let full_width_mm =
        2.0 * wrap_or_bleed_mm + 2.0 * flap_width_mm + 2.0 * panel_w_mm + spine_width_mm;
    let full_height_mm = 2.0 * wrap_or_bleed_mm + panel_h_mm;

    let spine_width_in = spine_width_mm / 25.4;
    let full_width_in = full_width_mm / 25.4;
    let full_height_in = full_height_mm / 25.4;

    let spine_width_px_300dpi = (spine_width_in * 300.0).round().max(1.0) as u32;
    let full_width_px_300dpi = (full_width_in * 300.0).round().max(1.0) as u32;
    let full_height_px_300dpi = (full_height_in * 300.0).round().max(1.0) as u32;

    // Standard ISBN barcode safe zone: 50.8 mm x 30.48 mm (2.0 x 1.2 in) on bottom-right of back cover
    let barcode_w = 50.8_f64.min((panel_w_mm - 2.0 * spec.safety_margin_mm).max(25.0));
    let barcode_h = 30.48_f64.min((panel_h_mm - 2.0 * spec.safety_margin_mm).max(18.0));
    let back_cover_right_x = wrap_or_bleed_mm + flap_width_mm + panel_w_mm;
    let back_cover_bottom_y = wrap_or_bleed_mm + panel_h_mm;
    let barcode_zone = BarcodeSafeZone {
        x_mm: round3(back_cover_right_x - spec.safety_margin_mm - barcode_w),
        y_mm: round3(back_cover_bottom_y - spec.safety_margin_mm - barcode_h),
        width_mm: round3(barcode_w),
        height_mm: round3(barcode_h),
    };

    Ok(PrintCoverDimensions {
        binding: spec.binding,
        paper_stock: spec.paper_stock,
        page_count: spec.page_count,
        caliper_mm,
        spine_width_mm: round3(spine_width_mm),
        spine_width_in: round4(spine_width_in),
        spine_width_px_300dpi,
        spine_text_allowed: spec.page_count >= 79 && spine_width_mm >= 4.5,
        bleed_mm: round3(spec.bleed_mm),
        wrap_or_bleed_mm: round3(wrap_or_bleed_mm),
        board_overhang_mm: round3(board_overhang_mm),
        flap_width_mm: round3(flap_width_mm),
        trim_width_mm: round3(spec.trim_width_mm),
        trim_height_mm: round3(spec.trim_height_mm),
        safety_margin_mm: round3(spec.safety_margin_mm),
        full_width_mm: round3(full_width_mm),
        full_height_mm: round3(full_height_mm),
        full_width_in: round4(full_width_in),
        full_height_in: round4(full_height_in),
        full_width_px_300dpi,
        full_height_px_300dpi,
        barcode_zone,
    })
}

/// Renders a publication-grade vector SVG full-wrap print cover guide (`PressForge`) in exact
/// millimetre coordinates showing bleed/wrap zone, trim box, back/spine/front panels, safety
/// margins, ISBN barcode safe zone, and 300-DPI pixel specifications.
pub fn render_cover_template_svg(spec: &PrintCoverSpec) -> Result<String> {
    let d = calculate_print_cover(spec)?;
    let w = d.full_width_mm;
    let h = d.full_height_mm;
    let margin = d.wrap_or_bleed_mm;
    let panel_w = d.trim_width_mm + d.board_overhang_mm;
    let panel_h = d.trim_height_mm + 2.0 * d.board_overhang_mm;

    let back_x = margin + d.flap_width_mm;
    let spine_x = back_x + panel_w;
    let front_x = spine_x + d.spine_width_mm;
    let safe = d.safety_margin_mm;

    let title_esc = xml_escape(if spec.title.trim().is_empty() {
        "BOOK TITLE"
    } else {
        spec.title.trim()
    });
    let author_esc = xml_escape(if spec.author.trim().is_empty() {
        "Author Name"
    } else {
        spec.author.trim()
    });

    let spine_label_svg = if d.spine_text_allowed {
        let sx = spine_x + d.spine_width_mm / 2.0;
        let sy = h / 2.0;
        let font_sz = (d.spine_width_mm * 0.45).clamp(2.4, 5.5);
        format!(
            r##"  <text x="{sx:.2}" y="{sy:.2}" text-anchor="middle" dominant-baseline="middle" transform="rotate(90 {sx:.2} {sy:.2})" font-family="sans-serif" font-size="{font_sz:.2}" font-weight="700" fill="#0f172a">{title_esc}</text>"##
        )
    } else {
        String::new()
    };

    let svg = format!(
        r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="{w:.3}mm" height="{h:.3}mm" viewBox="0 0 {w:.3} {h:.3}">
  <title>PressForge Print Cover Guide — {title_esc}</title>
  <!-- Full Bleed / Wrap Canvas -->
  <rect x="0" y="0" width="{w:.3}" height="{h:.3}" fill="#ffe4e6" stroke="#be123c" stroke-width="0.4"/>
  <!-- Trim Box -->
  <rect x="{margin:.3}" y="{margin:.3}" width="{trim_total_w:.3}" height="{panel_h:.3}" fill="#ffffff" stroke="#0f172a" stroke-width="0.45" stroke-dasharray="2.5,1.5"/>
  <!-- Back Cover Panel -->
  <rect x="{back_x:.3}" y="{margin:.3}" width="{panel_w:.3}" height="{panel_h:.3}" fill="#f8fafc" stroke="#1e293b" stroke-width="0.35"/>
  <!-- Spine Panel -->
  <rect x="{spine_x:.3}" y="{margin:.3}" width="{spine_w:.3}" height="{panel_h:.3}" fill="#e0f2fe" stroke="#0072b2" stroke-width="0.4"/>
  <line x1="{spine_mid:.3}" y1="0" x2="{spine_mid:.3}" y2="{h:.3}" stroke="#0072b2" stroke-width="0.25" stroke-dasharray="1.5,1.5"/>
  <!-- Front Cover Panel -->
  <rect x="{front_x:.3}" y="{margin:.3}" width="{panel_w:.3}" height="{panel_h:.3}" fill="#f8fafc" stroke="#1e293b" stroke-width="0.35"/>
  <!-- Inner Safety Margins -->
  <rect x="{back_safe_x:.3}" y="{safe_y:.3}" width="{safe_panel_w:.3}" height="{safe_panel_h:.3}" fill="none" stroke="#009e73" stroke-width="0.3" stroke-dasharray="2,2"/>
  <rect x="{front_safe_x:.3}" y="{safe_y:.3}" width="{safe_panel_w:.3}" height="{safe_panel_h:.3}" fill="none" stroke="#009e73" stroke-width="0.3" stroke-dasharray="2,2"/>
  <!-- ISBN Barcode Safe Zone -->
  <rect x="{bx:.3}" y="{by:.3}" width="{bw:.3}" height="{bh:.3}" fill="#fef3c7" stroke="#d97706" stroke-width="0.4"/>
  <text x="{b_cx:.3}" y="{b_cy:.3}" text-anchor="middle" dominant-baseline="middle" font-family="sans-serif" font-size="3.6" font-weight="700" fill="#92400e">ISBN BARCODE ZONE</text>
  <!-- Panel Titles & Exact Print Specs -->
  <text x="{back_cx:.3}" y="{hdr_y:.3}" text-anchor="middle" font-family="sans-serif" font-size="5.5" font-weight="700" fill="#334155">BACK COVER</text>
  <text x="{back_cx:.3}" y="{spec_y1:.3}" text-anchor="middle" font-family="monospace" font-size="3.4" fill="#475569">PressForge · {binding_lbl} · {stock_lbl}</text>
  <text x="{back_cx:.3}" y="{spec_y2:.3}" text-anchor="middle" font-family="monospace" font-size="3.4" fill="#475569">Full: {w:.2} x {h:.2} mm ({win:.3} x {hin:.3} in)</text>
  <text x="{back_cx:.3}" y="{spec_y3:.3}" text-anchor="middle" font-family="monospace" font-size="3.4" fill="#475569">300 DPI: {wpx} x {hpx} px · Spine: {spine_w:.2} mm ({spx} px)</text>
  <text x="{back_cx:.3}" y="{spec_y4:.3}" text-anchor="middle" font-family="monospace" font-size="3.4" fill="#475569">Pages: {pages} · Bleed/Wrap: {margin:.3} mm · Safe: {safe:.2} mm</text>
  <text x="{front_cx:.3}" y="{front_title_y:.3}" text-anchor="middle" font-family="sans-serif" font-size="7.5" font-weight="700" fill="#0f172a">{title_esc}</text>
  <text x="{front_cx:.3}" y="{front_author_y:.3}" text-anchor="middle" font-family="sans-serif" font-size="4.8" fill="#475569">{author_esc}</text>
  <text x="{front_cx:.3}" y="{front_sub_y:.3}" text-anchor="middle" font-family="sans-serif" font-size="3.6" fill="#0072b2">FRONT COVER ({tw:.1} x {th:.1} mm trim)</text>
{spine_label_svg}
</svg>
"##,
        w = w,
        h = h,
        margin = margin,
        trim_total_w = w - 2.0 * margin,
        panel_w = panel_w,
        panel_h = panel_h,
        back_x = back_x,
        spine_x = spine_x,
        spine_w = d.spine_width_mm,
        spine_mid = spine_x + d.spine_width_mm / 2.0,
        front_x = front_x,
        back_safe_x = back_x + safe,
        front_safe_x = front_x + safe,
        safe_y = margin + safe,
        safe_panel_w = (panel_w - 2.0 * safe).max(1.0),
        safe_panel_h = (panel_h - 2.0 * safe).max(1.0),
        bx = d.barcode_zone.x_mm,
        by = d.barcode_zone.y_mm,
        bw = d.barcode_zone.width_mm,
        bh = d.barcode_zone.height_mm,
        b_cx = d.barcode_zone.x_mm + d.barcode_zone.width_mm / 2.0,
        b_cy = d.barcode_zone.y_mm + d.barcode_zone.height_mm / 2.0,
        back_cx = back_x + panel_w / 2.0,
        hdr_y = margin + safe + 14.0,
        spec_y1 = margin + safe + 28.0,
        spec_y2 = margin + safe + 35.0,
        spec_y3 = margin + safe + 42.0,
        spec_y4 = margin + safe + 49.0,
        binding_lbl = xml_escape(d.binding.label()),
        stock_lbl = xml_escape(d.paper_stock.label()),
        win = d.full_width_in,
        hin = d.full_height_in,
        wpx = d.full_width_px_300dpi,
        hpx = d.full_height_px_300dpi,
        spx = d.spine_width_px_300dpi,
        pages = d.page_count,
        safe = safe,
        front_cx = front_x + panel_w / 2.0,
        front_title_y = margin + panel_h * 0.36,
        front_author_y = margin + panel_h * 0.48,
        front_sub_y = margin + panel_h * 0.85,
        tw = d.trim_width_mm,
        th = d.trim_height_mm,
        title_esc = title_esc,
        author_esc = author_esc,
        spine_label_svg = spine_label_svg,
    );

    validate_well_formed_xml(&svg)?;
    Ok(svg)
}

fn round3(v: f64) -> f64 {
    (v * 1_000.0).round() / 1_000.0
}

fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epub::markdown_to_epub_bytes;
    use heyho_core::zip::ZipWriter;

    #[test]
    fn pressforge_audits_valid_epub3_with_100_percent_pass() {
        let md = "# Chapter One {#ch1}\n\nWelcome to PressForge. Jump to [Chapter Two](#ch2).\n\n# Chapter Two {#ch2}\n\nSecond chapter text.\n";
        let epub_bytes = markdown_to_epub_bytes(md).unwrap();
        let report = audit_epub_bytes(&epub_bytes);
        assert!(
            report.passed,
            "expected valid EPUB 3 to pass: {:?}",
            report.issues
        );
        assert!(report.mimetype_valid);
        assert!(report.container_valid);
        assert!(report.nav_present);
        assert_eq!(report.epub_version, "3.0");
        assert_eq!(report.spine_item_count, 2);
        assert_eq!(report.xhtml_documents_checked, 3); // nav + ch1 + ch2
        assert!(report.broken_internal_links.is_empty());
        assert_eq!(report.accessibility_score, 100.0);
    }

    #[test]
    fn pressforge_catches_bad_mimetype_missing_meta_broken_links_malformed_xhtml_and_missing_alt() {
        let mut zip = ZipWriter::new();
        // Defect 1: mimetype is NOT entry 0, and compressed!
        zip.add_deflated(
            "META-INF/container.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles><rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/></rootfiles>
</container>"#,
        )
        .unwrap();
        zip.add_deflated("mimetype", b"application/epub+zip\n")
            .unwrap();
        // Defect 2: missing dcterms:modified, missing nav, missing manifest file, unknown spine idref
        zip.add_deflated(
            "OEBPS/content.opf",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="pub-id">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="pub-id">urn:uuid:1234</dc:identifier>
    <dc:title>Broken Book</dc:title>
    <dc:language>en</dc:language>
  </metadata>
  <manifest>
    <item id="ch1" href="ch1.xhtml" media-type="application/xhtml+xml"/>
    <item id="ch2" href="bad.xhtml" media-type="application/xhtml+xml"/>
    <item id="ghost" href="missing.xhtml" media-type="application/xhtml+xml"/>
    <item id="img1" href="fig1.png" media-type="image/png"/>
  </manifest>
  <spine>
    <itemref idref="ch1"/>
    <itemref idref="ch2"/>
    <itemref idref="nonexistent_spine_id"/>
  </spine>
</package>"#,
        )
        .unwrap();
        // Defect 3: broken internal file link, broken #anchor, and 1 of 2 images missing alt text (50% a11y)
        zip.add_deflated(
            "OEBPS/ch1.xhtml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Ch 1</title></head><body>
  <h1 id="sec1">One</h1>
  <a href="ch1.xhtml#does_not_exist">Bad Anchor</a>
  <a href="ghost_page.xhtml">Missing Page</a>
  <img src="fig1.png" alt="Labeled Figure"/>
  <img src="fig1.png"/>
</body></html>"#,
        )
        .unwrap();
        // Defect 4: malformed XHTML
        zip.add_deflated("OEBPS/bad.xhtml", b"<html><body><p>Unclosed</body></html>")
            .unwrap();
        zip.add_stored("OEBPS/fig1.png", b"\x89PNG\r\n\x1a\n")
            .unwrap();

        let bytes = zip.finish().unwrap();
        let rep = audit_epub_bytes(&bytes);
        assert!(!rep.passed);
        assert!(!rep.mimetype_valid);
        assert!(!rep.nav_present);
        assert_eq!(rep.total_images, 2);
        assert_eq!(rep.images_with_alt, 1);
        assert_eq!(rep.images_missing_alt, 1);
        assert_eq!(rep.accessibility_score, 50.0);
        assert_eq!(rep.broken_internal_links.len(), 2);

        let codes: HashSet<&str> = rep.issues.iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains("MIMETYPE_NOT_FIRST"));
        assert!(codes.contains("META_MISSING_MODIFIED"));
        assert!(codes.contains("MANIFEST_FILE_MISSING"));
        assert!(codes.contains("SPINE_UNKNOWN_IDREF"));
        assert!(codes.contains("NAV_MISSING"));
        assert!(codes.contains("XHTML_MALFORMED"));
        assert!(codes.contains("BROKEN_INTERNAL_ANCHOR"));
        assert!(codes.contains("BROKEN_INTERNAL_LINK"));
        assert!(codes.contains("A11Y_IMG_MISSING_ALT"));
    }

    #[test]
    fn pressforge_calculates_paperback_and_hardcover_covers_and_renders_valid_svg() {
        let pb_spec = PrintCoverSpec::standard_6x9_paperback(
            "Pure-Rust Publishing",
            "Ada Researcher",
            300,
            CoverPaperStock::Cream,
        );
        let pb = calculate_print_cover(&pb_spec).unwrap();
        assert_eq!(pb.bleed_mm, 3.175);
        assert!((pb.spine_width_mm - 19.05).abs() < 0.01); // 300 * 0.0635 = 19.05 mm
        assert!(pb.spine_text_allowed);
        // Full width = 2*3.175 + 2*152.4 + 19.05 = 330.20 mm = 13.000 in = 3900 px @ 300 DPI
        assert!((pb.full_width_mm - 330.2).abs() < 0.02);
        assert!((pb.full_width_in - 13.0).abs() < 0.01);
        assert_eq!(pb.full_width_px_300dpi, 3900);
        assert_eq!(pb.barcode_zone.width_mm, 50.8);
        assert_eq!(pb.barcode_zone.height_mm, 30.48);

        let svg = render_cover_template_svg(&pb_spec).unwrap();
        validate_well_formed_xml(&svg).unwrap();
        assert!(svg.contains("PressForge"));
        assert!(svg.contains("ISBN BARCODE ZONE"));
        assert!(svg.contains("3900 x"));

        // Hardcover casewrap adds rigid board spine allowance + 15 mm wrap + 3.175 mm board overhang
        let hc_spec = PrintCoverSpec::from_inches(
            "Doctoral Monograph",
            "Editorial Board",
            400,
            6.0,
            9.0,
            CoverPaperStock::White,
            BindingType::HardcoverCasewrap,
        );
        let hc = calculate_print_cover(&hc_spec).unwrap();
        assert!(hc.spine_width_mm > 400.0 * CoverPaperStock::White.caliper_mm());
        assert_eq!(hc.wrap_or_bleed_mm, HARDCOVER_WRAP_MM);
        assert!(hc.full_width_mm > pb.full_width_mm);
        let hc_svg = render_cover_template_svg(&hc_spec).unwrap();
        validate_well_formed_xml(&hc_svg).unwrap();
    }
}
