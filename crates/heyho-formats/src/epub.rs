//! **PressForge** — Native EPUB 3.0 exporter and EPUB 2/3 importer.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; uncompressed entry-0 `mimetype` (`ZIP_STORED`), deterministic SHA-256 UUIDv5 identifier, verify-before-overwrite atomic archive writes, and XSS-sanitized XHTML import via hardened `ZipReader`
//! - **Key Public APIs:** `markdown_to_epub_bytes`, `export_epub_bytes`, `write_epub_file`, `import_epub_to_markdown`
//!
//! Builds standards-compliant `.epub` 3.0 packages (`mimetype`, `META-INF/container.xml`, `OEBPS/content.opf`, `OEBPS/nav.xhtml`, XHTML5 chapters with cross-chapter `#anchor` rewriting and RTL language progression) and imports `.epub` spines back to Markdown.

use crate::html::{
    extract_heading_anchor_html, html_to_markdown, render_blocks_html_with_rewriter,
};
use crate::ir::{Block, Document, Inline};
use crate::markdown::parse_markdown;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::sha256::sha256_bytes;
use heyho_core::xml::{extract_attr, xml_escape};
use heyho_core::zip::{reject_xml_dtd_and_entities, ZipReader, ZipWriter};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const EPUB_MIMETYPE: &[u8] = b"application/epub+zip";

/// Converts Markdown directly into EPUB 3.0 bytes.
pub fn markdown_to_epub_bytes(md: &str) -> Result<Vec<u8>> {
    let doc = parse_markdown(md);
    export_epub_bytes(&doc)
}

/// Exports a [`Document`] into a standards-compliant EPUB 3.0 archive with deterministic
/// unique UUIDv5 identifier, current UTC ISO-8601 `dcterms:modified`, cross-chapter `#anchor`
/// rewriting, and optional language/RTL progression support.
pub fn export_epub_bytes(doc: &Document) -> Result<Vec<u8>> {
    let book_title = if doc.title.trim().is_empty() {
        "Untitled Book".to_string()
    } else {
        doc.title.clone()
    };
    let lang = doc
        .metadata
        .get("lang")
        .or_else(|| doc.metadata.get("language"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "en".to_string());
    let primary_lang = lang
        .split(['-', '_'])
        .next()
        .unwrap_or("en")
        .to_ascii_lowercase();
    let is_rtl = matches!(primary_lang.as_str(), "ar" | "he" | "fa" | "ur");

    let mut chapters: Vec<(String, Vec<Block>)> = Vec::new();
    let mut cur_title = book_title.clone();
    let mut cur_blocks: Vec<Block> = Vec::new();

    for block in &doc.blocks {
        if let Block::Heading { level: 1, inlines } = block {
            if !cur_blocks.is_empty() {
                chapters.push((cur_title, std::mem::take(&mut cur_blocks)));
            }
            let t: String = inlines.iter().map(Inline::plain_text).collect();
            cur_title = if t.trim().is_empty() {
                format!("Chapter {}", chapters.len() + 1)
            } else {
                t
            };
        }
        cur_blocks.push(block.clone());
    }
    if !cur_blocks.is_empty() || chapters.is_empty() {
        chapters.push((cur_title, cur_blocks));
    }

    // Index heading slugs to chapter filenames so intra-book `#anchor` links targeting another
    // chapter rewrite cleanly to `chapterN.xhtml#anchor` and pass OCF link-integrity validation.
    let mut slug_to_file: HashMap<String, String> = HashMap::new();
    for (idx, (_, blocks)) in chapters.iter().enumerate() {
        let file = format!("chapter{}.xhtml", idx + 1);
        for b in blocks {
            if let Block::Heading { inlines, .. } = b {
                let plain: String = inlines.iter().map(Inline::plain_text).collect();
                let (_, slug) = extract_heading_anchor_html(inlines, &plain);
                if !slug.is_empty() {
                    slug_to_file.entry(slug).or_insert_with(|| file.clone());
                }
            }
        }
    }

    let mut zip = ZipWriter::new();
    // EPUB 3 OCF 3.3 Mandate (§4.3): Entry 0 MUST be `mimetype` stored uncompressed (`ZIP_STORED`)
    // with zero extra header fields and exact ASCII payload `application/epub+zip` (20 bytes).
    zip.add_stored("mimetype", EPUB_MIMETYPE)?;
    zip.add_deflated("META-INF/container.xml", CONTAINER_XML.as_bytes())?;
    zip.add_deflated("OEBPS/style.css", EPUB_CSS.as_bytes())?;

    let mut manifest_items = String::new();
    let mut spine_items = String::new();
    let mut nav_links = String::new();
    let mut content_fingerprint = String::new();
    content_fingerprint.push_str(&book_title);
    content_fingerprint.push('|');
    content_fingerprint.push_str(&doc.author);
    content_fingerprint.push('|');
    let dir_attr = if is_rtl { r#" dir="rtl""# } else { "" };

    for (idx, (title, blocks)) in chapters.iter().enumerate() {
        let n = idx + 1;
        let file = format!("chapter{n}.xhtml");
        let body_html = render_blocks_html_with_rewriter(blocks, |href| {
            if let Some(anc) = href.strip_prefix('#') {
                if let Some(target_file) = slug_to_file.get(anc) {
                    if target_file != &file {
                        return format!("{target_file}#{anc}");
                    }
                }
            }
            href.to_string()
        });
        content_fingerprint.push_str(&body_html);
        let xhtml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="{lang_esc}" lang="{lang_esc}"{dir_attr}>
<head>
  <meta charset="utf-8"/>
  <title>{}</title>
  <link rel="stylesheet" type="text/css" href="style.css"/>
</head>
<body>
{body_html}
</body>
</html>
"#,
            xml_escape(title),
            lang_esc = xml_escape(&lang),
            dir_attr = dir_attr,
        );
        zip.add_deflated(&format!("OEBPS/{file}"), xhtml.as_bytes())?;
        manifest_items.push_str(&format!(
            r#"    <item id="ch{n}" href="{file}" media-type="application/xhtml+xml"/>"#
        ));
        manifest_items.push('\n');
        spine_items.push_str(&format!(r#"    <itemref idref="ch{n}"/>"#));
        spine_items.push('\n');
        nav_links.push_str(&format!(
            r#"      <li><a href="{file}">{}</a></li>"#,
            xml_escape(title)
        ));
        nav_links.push('\n');
    }

    let nav_xhtml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" xml:lang="{lang_esc}" lang="{lang_esc}"{dir_attr}>
<head>
  <meta charset="utf-8"/>
  <title>Table of Contents</title>
</head>
<body>
  <nav epub:type="toc" id="toc">
    <h1>Contents</h1>
    <ol>
{nav_links}    </ol>
  </nav>
</body>
</html>
"#,
        lang_esc = xml_escape(&lang),
        dir_attr = dir_attr,
    );
    zip.add_deflated("OEBPS/nav.xhtml", nav_xhtml.as_bytes())?;

    let pub_uuid = deterministic_uuid_v5(content_fingerprint.as_bytes());
    let modified_iso = current_utc_iso8601();
    let spine_dir = if is_rtl {
        r#" page-progression-direction="rtl""#
    } else {
        ""
    };

    let opf = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="pub-id">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="pub-id">urn:uuid:{pub_uuid}</dc:identifier>
    <dc:title>{}</dc:title>
    <dc:creator>{}</dc:creator>
    <dc:language>{}</dc:language>
    <meta property="dcterms:modified">{modified_iso}</meta>
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="css" href="style.css" media-type="text/css"/>
{manifest_items}  </manifest>
  <spine{spine_dir}>
{spine_items}  </spine>
</package>
"#,
        xml_escape(&book_title),
        xml_escape(if doc.author.is_empty() {
            "Hey-Ho Author"
        } else {
            &doc.author
        }),
        xml_escape(&lang),
    );
    zip.add_deflated("OEBPS/content.opf", opf.as_bytes())?;
    zip.finish()
}

/// Atomically writes a verified EPUB 3 archive to `out_path` (verify-before-overwrite).
pub fn write_epub_file(doc: &Document, out_path: &Path) -> Result<()> {
    let bytes = export_epub_bytes(doc)?;
    crate::write_verified_archive_file(out_path, &bytes)?;
    Ok(())
}

/// Imports an EPUB 2/3 archive by reading `META-INF/container.xml`, locating the OPF
/// `<manifest>` + `<spine>`, and converting each spine XHTML chapter to Markdown.
pub fn import_epub_to_markdown(bytes: &[u8]) -> Result<String> {
    let zr = ZipReader::from_bytes(bytes)?;
    for entry in zr.entries() {
        let lower = entry.name.to_ascii_lowercase();
        if lower.ends_with(".xml")
            || lower.ends_with(".rels")
            || lower.ends_with(".xhtml")
            || lower.ends_with(".opf")
            || lower.ends_with(".ncx")
            || lower.ends_with(".scrivx")
        {
            reject_xml_dtd_and_entities(&entry.data, &entry.name)?;
        }
    }
    let opf_path = zr
        .read_text("META-INF/container.xml")
        .ok()
        .and_then(|c| {
            let pos = c.find("<rootfile")?;
            let gt = pos + c[pos..].find('>')?;
            extract_attr(&c[pos..=gt], "full-path")
        })
        .or_else(|| {
            zr.entries()
                .iter()
                .find(|e| e.name.ends_with(".opf"))
                .map(|e| e.name.clone())
        })
        .ok_or_else(|| HeyHoError::InvalidFormat("EPUB archive missing OPF package file".into()))?;

    let opf_xml = zr.read_text(&opf_path)?;
    let opf_dir = match opf_path.rfind('/') {
        Some(idx) => &opf_path[..=idx],
        None => "",
    };

    // Parse <manifest> items (id -> href)
    let mut id_to_href: BTreeMap<String, String> = BTreeMap::new();
    let mut mpos = 0usize;
    while let Some(rel) = opf_xml[mpos..].find("<item ") {
        let start = mpos + rel;
        let Some(gt) = opf_xml[start..].find('>') else {
            break;
        };
        let tag = &opf_xml[start..=start + gt];
        if let (Some(id), Some(href)) = (extract_attr(tag, "id"), extract_attr(tag, "href")) {
            let media = extract_attr(tag, "media-type").unwrap_or_default();
            if media.contains("html")
                || href.ends_with(".xhtml")
                || href.ends_with(".html")
                || href.ends_with(".htm")
            {
                id_to_href.insert(id, format!("{opf_dir}{}", href.trim_start_matches('/')));
            }
        }
        mpos = start + gt + 1;
    }

    // Parse <spine> order
    let mut spine_files: Vec<String> = Vec::new();
    let mut spos = 0usize;
    while let Some(rel) = opf_xml[spos..].find("<itemref ") {
        let start = spos + rel;
        let Some(gt) = opf_xml[start..].find('>') else {
            break;
        };
        let tag = &opf_xml[start..=start + gt];
        if let Some(idref) = extract_attr(tag, "idref") {
            if let Some(href) = id_to_href.get(&idref) {
                spine_files.push(href.clone());
            }
        }
        spos = start + gt + 1;
    }

    if spine_files.is_empty() {
        spine_files = id_to_href.into_values().collect();
    }

    let mut chapters_md = Vec::new();
    for path in spine_files {
        if let Ok(xhtml) = zr.read_text(&path) {
            let md = html_to_markdown(&xhtml);
            if !md.trim().is_empty() {
                chapters_md.push(md.trim().to_string());
            }
        }
    }

    if chapters_md.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "EPUB archive yielded no readable XHTML spine chapters".into(),
        ));
    }
    Ok(chapters_md.join("\n\n") + "\n")
}

fn deterministic_uuid_v5(seed: &[u8]) -> String {
    // Derive a deterministic content-based UUID from SHA-256 so distinct books never collide
    // on a static identifier, masking RFC 4122 version 5 (`0101`) and variant 1 (`10xx`) bits.
    let mut hash = sha256_bytes(seed);
    hash[6] = (hash[6] & 0x0f) | 0x50;
    hash[8] = (hash[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        hash[0], hash[1], hash[2], hash[3],
        hash[4], hash[5],
        hash[6], hash[7],
        hash[8], hash[9],
        hash[10], hash[11], hash[12], hash[13], hash[14], hash[15]
    )
}

fn current_utc_iso8601() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_767_225_600); // 2026-01-01T00:00:00Z fallback
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Civil-from-days (Howard Hinnant algorithm)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

const CONTAINER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container">
  <rootfiles>
    <rootfile full-path="OEBPS/content.opf" media-type="application/oebps-package+xml"/>
  </rootfiles>
</container>
"#;

const EPUB_CSS: &str = r#"body { font-family: Georgia, serif; line-height: 1.6; margin: 1.2em; }
h1, h2, h3 { font-family: sans-serif; }
table { border-collapse: collapse; width: 100%; margin: 1em 0; }
th, td { border-bottom: 1px solid #bbb; padding: 4px 8px; text-align: left; }
th { border-top: 2px solid #000; border-bottom: 1.5px solid #000; }
pre { font-family: ui-monospace, 'JetBrains Mono', 'Courier New', monospace; font-size: 10pt; line-height: 1.15; white-space: pre; overflow-x: auto; background: #f4f4f4; padding: 10px; border-radius: 4px; }
code { font-family: ui-monospace, 'JetBrains Mono', 'Courier New', monospace; font-size: 10pt; background: #f4f4f4; }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn epub3_valid_structure_stored_mimetype_unique_uuid_and_import() {
        let md = "# Chapter One {#ch1}\n\nHello EPUB 3. See [Chapter Two](#ch2).\n\n# Chapter Two {#ch2}\n\nSecond chapter.\n";
        let bytes = markdown_to_epub_bytes(md).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        assert_eq!(zr.entries()[0].name, "mimetype");
        assert_eq!(zr.entries()[0].method, 0);
        assert_eq!(zr.read_text("mimetype").unwrap(), "application/epub+zip");
        let opf = zr.read_text("OEBPS/content.opf").unwrap();
        validate_well_formed_xml(&opf).unwrap();
        assert!(!opf.contains("urn:uuid:heyho-epub-2026"));
        assert!(opf.contains("urn:uuid:"));
        validate_well_formed_xml(&zr.read_text("OEBPS/nav.xhtml").unwrap()).unwrap();
        let ch1 = zr.read_text("OEBPS/chapter1.xhtml").unwrap();
        let ch2 = zr.read_text("OEBPS/chapter2.xhtml").unwrap();
        validate_well_formed_xml(&ch1).unwrap();
        validate_well_formed_xml(&ch2).unwrap();
        // Cross-chapter link rewritten to chapter2.xhtml#ch2
        assert!(ch1.contains(r#"href="chapter2.xhtml#ch2""#));

        // Distinct books produce distinct UUIDs
        let b2 = markdown_to_epub_bytes("# Different Book\n\nBody.\n").unwrap();
        let opf2 = ZipReader::from_bytes(&b2)
            .unwrap()
            .read_text("OEBPS/content.opf")
            .unwrap();
        assert_ne!(opf, opf2);

        // Roundtrip EPUB -> Markdown import
        let imported = import_epub_to_markdown(&bytes).unwrap();
        assert!(imported.contains("# Chapter One"));
        assert!(imported.contains("Second chapter."));
    }

    #[test]
    fn rt2_epub_rejects_dtd_and_entities_across_xml_opf_xhtml_and_ncx() {
        let clean = markdown_to_epub_bytes("# Ch 1\n\nBody.\n").unwrap();
        let clean_r = ZipReader::from_bytes(&clean).unwrap();

        let cases = [
            (
                "META-INF/container.xml",
                r#"<?xml version="1.0"?><!DOCTYPE container [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><container/>"#,
            ),
            (
                "OEBPS/content.opf",
                r#"<?xml version="1.0"?><!DOCTYPE package><package/>"#,
            ),
            (
                "OEBPS/chapter1.xhtml",
                r#"<?xml version="1.0"?><!ENTITY evil "boom"><html xmlns="http://www.w3.org/1999/xhtml"><body/></html>"#,
            ),
            (
                "OEBPS/toc.ncx",
                r#"<?xml version="1.0"?><!DOCTYPE ncx SYSTEM "http://evil.example/ncx.dtd"><ncx/>"#,
            ),
        ];

        for (target, evil) in cases {
            let mut zw = ZipWriter::new();
            let mut replaced = false;
            for entry in clean_r.entries() {
                if entry.name == "mimetype" {
                    zw.add_stored(&entry.name, &entry.data).unwrap();
                } else if entry.name == target {
                    zw.add_deflated(&entry.name, evil.as_bytes()).unwrap();
                    replaced = true;
                } else {
                    zw.add_deflated(&entry.name, &entry.data).unwrap();
                }
            }
            if !replaced {
                zw.add_deflated(target, evil.as_bytes()).unwrap();
            }
            let evil_bytes = zw.finish().unwrap();
            assert!(
                matches!(
                    import_epub_to_markdown(&evil_bytes),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected SecurityViolation for XXE/DTD in EPUB member '{target}'"
            );
        }
    }
}
