//! Pure-Rust EPUB 3.0 Exporter (uncompressed entry 0 `mimetype`, `META-INF/container.xml`,
//! `OEBPS/content.opf`, `OEBPS/nav.xhtml`, and XHTML5 chapter documents).

use crate::html::render_blocks_html;
use crate::ir::{Block, Document, Inline};
use crate::markdown::parse_markdown;
use heyho_core::error::Result;
use heyho_core::fs_safe::atomic_write_bytes;
use heyho_core::xml::xml_escape;
use heyho_core::zip::ZipWriter;
use std::path::Path;

const EPUB_MIMETYPE: &[u8] = b"application/epub+zip";

/// Converts Markdown directly into EPUB 3.0 bytes.
pub fn markdown_to_epub_bytes(md: &str) -> Result<Vec<u8>> {
    let doc = parse_markdown(md);
    export_epub_bytes(&doc)
}

/// Exports a [`Document`] into a standards-compliant EPUB 3.0 archive.
pub fn export_epub_bytes(doc: &Document) -> Result<Vec<u8>> {
    let mut chapters: Vec<(String, Vec<Block>)> = Vec::new();
    let mut cur_title = if doc.title.is_empty() {
        "Chapter 1".to_string()
    } else {
        doc.title.clone()
    };
    let mut cur_blocks: Vec<Block> = Vec::new();

    for block in &doc.blocks {
        if let Block::Heading { level: 1, inlines } = block {
            if !cur_blocks.is_empty() {
                chapters.push((cur_title, std::mem::take(&mut cur_blocks)));
            }
            cur_title = inlines.iter().map(Inline::plain_text).collect();
        }
        cur_blocks.push(block.clone());
    }
    if !cur_blocks.is_empty() || chapters.is_empty() {
        chapters.push((cur_title, cur_blocks));
    }

    let mut zip = ZipWriter::new();
    // EPUB 3 Mandate: Entry 0 MUST be `mimetype` stored uncompressed (`ZIP_STORED`).
    zip.add_stored("mimetype", EPUB_MIMETYPE)?;
    zip.add_deflated("META-INF/container.xml", CONTAINER_XML.as_bytes())?;
    zip.add_deflated("OEBPS/style.css", EPUB_CSS.as_bytes())?;

    let mut manifest_items = String::new();
    let mut spine_items = String::new();
    let mut nav_links = String::new();

    for (idx, (title, blocks)) in chapters.iter().enumerate() {
        let n = idx + 1;
        let file = format!("chapter{n}.xhtml");
        let body_html = render_blocks_html(blocks);
        let xhtml = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en">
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
            xml_escape(title)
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
<!DOCTYPE html>
<html xmlns="http://www.w3.org/1999/xhtml" xmlns:epub="http://www.idpf.org/2007/ops" xml:lang="en" lang="en">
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
"#
    );
    zip.add_deflated("OEBPS/nav.xhtml", nav_xhtml.as_bytes())?;

    let opf = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<package xmlns="http://www.idpf.org/2007/opf" version="3.0" unique-identifier="pub-id">
  <metadata xmlns:dc="http://purl.org/dc/elements/1.1/">
    <dc:identifier id="pub-id">urn:uuid:heyho-epub-2026</dc:identifier>
    <dc:title>{}</dc:title>
    <dc:creator>{}</dc:creator>
    <dc:language>en</dc:language>
    <meta property="dcterms:modified">2026-01-01T00:00:00Z</meta>
  </metadata>
  <manifest>
    <item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/>
    <item id="css" href="style.css" media-type="text/css"/>
{manifest_items}  </manifest>
  <spine>
{spine_items}  </spine>
</package>
"#,
        xml_escape(&doc.title),
        xml_escape(if doc.author.is_empty() {
            "Hey-Ho Author"
        } else {
            &doc.author
        })
    );
    zip.add_deflated("OEBPS/content.opf", opf.as_bytes())?;
    zip.finish()
}

/// Atomically writes an EPUB 3 archive to `out_path`.
pub fn write_epub_file(doc: &Document, out_path: &Path) -> Result<()> {
    let bytes = export_epub_bytes(doc)?;
    atomic_write_bytes(out_path, &bytes)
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
    use heyho_core::zip::ZipReader;

    #[test]
    fn epub3_valid_structure_and_stored_mimetype() {
        let md = "# Chapter One\n\nHello EPUB 3.\n\n# Chapter Two\n\nSecond chapter.\n";
        let bytes = markdown_to_epub_bytes(md).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        assert_eq!(zr.entries()[0].name, "mimetype");
        assert_eq!(zr.entries()[0].method, 0);
        assert_eq!(zr.read_text("mimetype").unwrap(), "application/epub+zip");
        validate_well_formed_xml(&zr.read_text("OEBPS/content.opf").unwrap()).unwrap();
        validate_well_formed_xml(&zr.read_text("OEBPS/nav.xhtml").unwrap()).unwrap();
        validate_well_formed_xml(&zr.read_text("OEBPS/chapter1.xhtml").unwrap()).unwrap();
        validate_well_formed_xml(&zr.read_text("OEBPS/chapter2.xhtml").unwrap()).unwrap();
    }
}
