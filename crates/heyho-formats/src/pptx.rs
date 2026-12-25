//! **SlideCraft** — Native OOXML `.pptx` / `.potx` slide deck exporter and importer.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; verify-before-overwrite atomic archive writes; guaranteed non-empty valid OOXML slide fallback; depth-aware `<p:sp>`/`<a:tbl>`/`<a:p>` XML import via hardened `ZipReader`
//! - **Key Public APIs:** `markdown_to_slides`, `markdown_to_pptx_bytes`, `export_pptx_bytes`, `write_pptx_file`, `import_pptx_to_markdown`
//!
//! Compiles `---`-delimited Markdown slides (titles, bullets, DrawingML `<a:tbl>` tables, and `Note:` speaker notes in `notesSlide*.xml`) into valid PresentationML `.pptx` archives and imports `.pptx`/`.potx` decks back to Markdown.

use crate::find_matching_xml_close;
use crate::ir::{Block, Inline, Slide};
use crate::markdown::parse_markdown;
use heyho_core::error::{HeyHoError, Result};
use heyho_core::xml::{xml_escape, xml_unescape};
use heyho_core::zip::{reject_xml_dtd_and_entities, ZipReader, ZipWriter};
use std::path::Path;

/// Splits Markdown into [`Slide`] items on `---` rules and extracts `Note:` speaker notes.
#[must_use]
pub fn markdown_to_slides(md: &str) -> Vec<Slide> {
    let doc = parse_markdown(md);
    let mut slides: Vec<Slide> = Vec::new();
    let mut current = Slide::default();
    let mut has_content = false;

    for block in &doc.blocks {
        match block {
            Block::HorizontalRule => {
                if has_content {
                    slides.push(std::mem::take(&mut current));
                    has_content = false;
                }
            }
            Block::Heading { inlines, .. } => {
                let text: String = inlines.iter().map(Inline::plain_text).collect();
                if current.title.is_empty() {
                    current.title = text;
                } else {
                    current.bullets.push(text);
                }
                has_content = true;
            }
            Block::Paragraph(inlines) | Block::BlockQuote(inlines) => {
                let text: String = inlines.iter().map(Inline::plain_text).collect();
                if let Some(note) = text
                    .strip_prefix("Note:")
                    .or_else(|| text.strip_prefix("Notes:"))
                {
                    if !current.notes.is_empty() {
                        current.notes.push('\n');
                    }
                    current.notes.push_str(note.trim());
                    has_content = true;
                } else if !text.trim().is_empty() {
                    current.bullets.push(text);
                    has_content = true;
                }
            }
            Block::List { items, .. } => {
                for item in items {
                    let text: String = item.iter().map(Inline::plain_text).collect();
                    if !text.trim().is_empty() {
                        current.bullets.push(text);
                        has_content = true;
                    }
                }
            }
            Block::Table(tbl) => {
                current.tables.push(tbl.clone());
                has_content = true;
            }
            Block::CodeBlock { code, .. } | Block::MathBlock(code) => {
                current.bullets.push(code.clone());
                has_content = true;
            }
            Block::Image { alt, .. } => {
                current.bullets.push(format!("[Figure: {alt}]"));
                has_content = true;
            }
            Block::SectionBreak(_) | Block::TocField(_) => {}
        }
    }

    if has_content || slides.is_empty() {
        if current.title.is_empty() {
            current.title = doc.title;
        }
        slides.push(current);
    }
    slides
}

/// Converts Markdown directly to valid PresentationML `.pptx` bytes.
pub fn markdown_to_pptx_bytes(md: &str) -> Result<Vec<u8>> {
    let slides = markdown_to_slides(md);
    export_pptx_bytes(&slides)
}

/// Exports a slice of [`Slide`]s to valid native PresentationML `.pptx` bytes with UK English (`en-GB`) XML language metadata.
/// Guarantees valid XML parts even when `slides` is empty (emits a clean fallback title slide).
pub fn export_pptx_bytes(slides: &[Slide]) -> Result<Vec<u8>> {
    export_pptx_bytes_with_locale(slides, "en-GB")
}

/// Exports a slice of [`Slide`]s to valid native PresentationML `.pptx` bytes using the requested
/// regional English BCP-47 language tag (`en-GB`, `en-US`, `en-IN`, `en-AU`, `en-ZA`; defaults to `en-GB`).
pub fn export_pptx_bytes_with_locale(slides: &[Slide], lang: &str) -> Result<Vec<u8>> {
    let resolved_lang = normalize_pptx_lang(lang);
    // Always emit at least one title slide so `[Content_Types].xml` and `presentation.xml` remain valid OOXML.
    let fallback = [Slide {
        title: "Untitled Presentation".to_string(),
        ..Slide::default()
    }];
    let effective = if slides.is_empty() {
        &fallback[..]
    } else {
        slides
    };
    let count = effective.len();

    let mut zip = ZipWriter::new();
    zip.add_deflated("[Content_Types].xml", build_content_types(count).as_bytes())?;
    zip.add_deflated("_rels/.rels", ROOT_RELS.as_bytes())?;
    zip.add_deflated(
        "ppt/presentation.xml",
        build_presentation_xml(count).as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/_rels/presentation.xml.rels",
        build_presentation_rels(count).as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideMasters/slideMaster1.xml",
        SLIDE_MASTER_XML.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        SLIDE_MASTER_RELS.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideLayouts/slideLayout1.xml",
        SLIDE_LAYOUT_XML.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        SLIDE_LAYOUT_RELS.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/notesMasters/notesMaster1.xml",
        NOTES_MASTER_XML.as_bytes(),
    )?;
    zip.add_deflated(
        "ppt/notesMasters/_rels/notesMaster1.xml.rels",
        NOTES_MASTER_RELS.as_bytes(),
    )?;
    zip.add_deflated("ppt/theme/theme1.xml", THEME_XML.as_bytes())?;

    for (idx, slide) in effective.iter().enumerate() {
        let n = idx + 1;
        zip.add_deflated(
            &format!("ppt/slides/slide{n}.xml"),
            build_slide_xml(slide, resolved_lang).as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/slides/_rels/slide{n}.xml.rels"),
            build_slide_rels(n).as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/notesSlides/notesSlide{n}.xml"),
            build_notes_slide_xml(&slide.notes, resolved_lang).as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/notesSlides/_rels/notesSlide{n}.xml.rels"),
            build_notes_slide_rels(n).as_bytes(),
        )?;
    }

    zip.finish()
}

fn normalize_pptx_lang(lang: &str) -> &'static str {
    match lang.trim().to_ascii_lowercase().replace('_', "-").as_str() {
        "us" | "en-us" | "american" => "en-US",
        "in" | "en-in" | "indian" => "en-IN",
        "au" | "en-au" | "australian" => "en-AU",
        "za" | "en-za" | "south-african" => "en-ZA",
        _ => "en-GB",
    }
}

/// Atomically writes a verified `.pptx` file to `out_path` (verify-before-overwrite).
pub fn write_pptx_file(slides: &[Slide], out_path: &Path) -> Result<()> {
    let bytes = export_pptx_bytes(slides)?;
    crate::write_verified_archive_file(out_path, &bytes)?;
    Ok(())
}

/// Imports a `.pptx` / `.potx` archive into Markdown, extracting slide titles, bullets,
/// DrawingML `<a:tbl>` tables, and `ppt/notesSlides/notesSlide*.xml` speaker notes.
pub fn import_pptx_to_markdown(bytes: &[u8]) -> Result<String> {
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
    let mut slide_paths: Vec<(usize, String)> = zr
        .entries()
        .iter()
        .filter(|e| e.name.starts_with("ppt/slides/slide") && e.name.ends_with(".xml"))
        .map(|e| (extract_slide_num(&e.name), e.name.clone()))
        .collect();
    // Sort numerically by slide index so `slide10.xml` follows `slide9.xml` (not `slide1.xml`).
    slide_paths.sort_by_key(|(n, _)| *n);

    if slide_paths.is_empty() {
        return Err(HeyHoError::InvalidFormat(
            "PPTX archive contains no ppt/slides/slide*.xml entries".into(),
        ));
    }

    let mut md_slides = Vec::new();
    for (num, path) in slide_paths {
        let slide_xml = zr.read_text(&path)?;
        let mut parts: Vec<String> = Vec::new();

        // Extract shapes (<p:sp>) for title & bullets
        let mut title_found = false;
        let mut pos = 0usize;
        while let Some(rel) = slide_xml[pos..].find("<p:sp") {
            let start = pos + rel;
            if !matches!(slide_xml.as_bytes().get(start + 5), Some(b'>' | b' ')) {
                pos = start + 5;
                continue;
            }
            let Some(gt) = slide_xml[start..].find('>') else {
                break;
            };
            let open_end = start + gt + 1;
            let Some((inner_end, full_end)) = find_matching_xml_close(&slide_xml, "p:sp", open_end)
            else {
                break;
            };
            let sp = &slide_xml[open_end..inner_end];
            let is_title = sp.contains(r#"type="title""#)
                || sp.contains(r#"type="ctrTitle""#)
                || sp.contains(r#"name="Title""#);
            let paras = extract_drawingml_paragraphs(sp);
            for p in paras {
                if p.trim().is_empty() {
                    continue;
                }
                if is_title && !title_found {
                    parts.push(format!("# {}", p.trim()));
                    title_found = true;
                } else {
                    parts.push(format!("- {}", p.trim()));
                }
            }
            pos = full_end;
        }

        // Extract DrawingML tables (<a:tbl>)
        let mut tpos = 0usize;
        while let Some(rel) = slide_xml[tpos..].find("<a:tbl") {
            let start = tpos + rel;
            if !matches!(slide_xml.as_bytes().get(start + 6), Some(b'>' | b' ')) {
                tpos = start + 6;
                continue;
            }
            let Some(gt) = slide_xml[start..].find('>') else {
                break;
            };
            let open_end = start + gt + 1;
            let Some((inner_end, full_end)) =
                find_matching_xml_close(&slide_xml, "a:tbl", open_end)
            else {
                break;
            };
            if let Some(tbl_md) = parse_drawingml_table(&slide_xml[open_end..inner_end]) {
                parts.push(tbl_md);
            }
            tpos = full_end;
        }

        // Extract speaker notes from corresponding notesSlideN.xml
        let notes_path = format!("ppt/notesSlides/notesSlide{num}.xml");
        if let Ok(notes_xml) = zr.read_text(&notes_path) {
            let notes_lines: Vec<String> = extract_drawingml_paragraphs(&notes_xml)
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !notes_lines.is_empty() {
                parts.push(format!("Note: {}", notes_lines.join(" ")));
            }
        }

        if parts.is_empty() {
            parts.push(format!("# Slide {num}"));
        }
        md_slides.push(parts.join("\n\n"));
    }

    Ok(md_slides.join("\n\n---\n\n") + "\n")
}

fn extract_slide_num(path: &str) -> usize {
    let digits: String = path
        .chars()
        .rev()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits
        .chars()
        .rev()
        .collect::<String>()
        .parse::<usize>()
        .unwrap_or(0)
}

fn extract_drawingml_paragraphs(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<a:p") {
        let start = pos + rel;
        if !matches!(xml.as_bytes().get(start + 4), Some(b'>' | b' ' | b'/')) {
            pos = start + 4;
            continue;
        }
        let Some(gt) = xml[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        if xml.as_bytes().get(open_end.saturating_sub(2)) == Some(&b'/') {
            pos = open_end;
            continue;
        }
        let Some((inner_end, full_end)) = find_matching_xml_close(xml, "a:p", open_end) else {
            break;
        };
        let p_xml = &xml[open_end..inner_end];
        let mut line = String::new();
        let mut tpos = 0usize;
        while let Some(trel) = p_xml[tpos..].find("<a:t") {
            let tstart = tpos + trel;
            if !matches!(p_xml.as_bytes().get(tstart + 4), Some(b'>' | b' ' | b'/')) {
                tpos = tstart + 4;
                continue;
            }
            let Some(tgt) = p_xml[tstart..].find('>') else {
                break;
            };
            let topen = tstart + tgt + 1;
            if p_xml.as_bytes().get(topen.saturating_sub(2)) == Some(&b'/') {
                tpos = topen;
                continue;
            }
            let Some(tend) = p_xml[topen..].find("</a:t>") else {
                break;
            };
            line.push_str(&xml_unescape(&p_xml[topen..topen + tend]));
            tpos = topen + tend + "</a:t>".len();
        }
        out.push(line);
        pos = full_end;
    }
    out
}

fn parse_drawingml_table(tbl_inner: &str) -> Option<String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = tbl_inner[pos..].find("<a:tr") {
        let start = pos + rel;
        if !matches!(tbl_inner.as_bytes().get(start + 5), Some(b'>' | b' ')) {
            pos = start + 5;
            continue;
        }
        let Some(gt) = tbl_inner[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        let Some((inner_end, full_end)) = find_matching_xml_close(tbl_inner, "a:tr", open_end)
        else {
            break;
        };
        let row_xml = &tbl_inner[open_end..inner_end];
        let mut cells = Vec::new();
        let mut cpos = 0usize;
        while let Some(crel) = row_xml[cpos..].find("<a:tc") {
            let cstart = cpos + crel;
            if !matches!(row_xml.as_bytes().get(cstart + 5), Some(b'>' | b' ')) {
                cpos = cstart + 5;
                continue;
            }
            let Some(cgt) = row_xml[cstart..].find('>') else {
                break;
            };
            let copen = cstart + cgt + 1;
            let Some((cend, cfull)) = find_matching_xml_close(row_xml, "a:tc", copen) else {
                break;
            };
            let cell_text = extract_drawingml_paragraphs(&row_xml[copen..cend])
                .join(" ")
                .trim()
                .replace('|', "\\|");
            cells.push(cell_text);
            cpos = cfull;
        }
        if !cells.is_empty() {
            rows.push(cells);
        }
        pos = full_end;
    }
    if rows.is_empty() {
        return None;
    }
    let cols = rows.iter().map(Vec::len).max().unwrap_or(1).max(1);
    let mut lines = Vec::new();
    let mut hdr = rows[0].clone();
    hdr.resize(cols, String::new());
    lines.push(format!("| {} |", hdr.join(" | ")));
    let sep: Vec<&str> = (0..cols).map(|_| "---").collect();
    lines.push(format!("| {} |", sep.join(" | ")));
    for r in rows.iter().skip(1) {
        let mut row = r.clone();
        row.resize(cols, String::new());
        lines.push(format!("| {} |", row.join(" | ")));
    }
    Some(lines.join("\n"))
}

fn build_slide_xml(slide: &Slide, lang: &str) -> String {
    let mut body_paras = String::new();
    for b in &slide.bullets {
        body_paras.push_str(&format!(
            r#"<a:p><a:pPr lvl="0"/><a:r><a:rPr lang="{lang}" sz="2000"/><a:t>{}</a:t></a:r></a:p>"#,
            xml_escape(b)
        ));
    }
    if body_paras.is_empty() {
        body_paras.push_str("<a:p/>");
    }

    // Dynamically size the bullet text frame and clamp table Y-offsets within 16:9 slide height
    // (`6_858_000` EMU) so native `<a:tbl>` frames never collide with bullets or clip off-canvas.
    let bullet_box_h: usize = if slide.tables.is_empty() {
        4_500_000
    } else {
        (slide.bullets.len() * 420_000).clamp(400_000, 2_200_000)
    };
    let mut next_y = if slide.bullets.is_empty() {
        1_800_000usize
    } else {
        1_750_000 + bullet_box_h + 150_000
    };

    let mut tables_xml = String::new();
    for (ti, tbl) in slide.tables.iter().enumerate() {
        let cols = tbl
            .headers
            .len()
            .max(tbl.rows.iter().map(Vec::len).max().unwrap_or(0))
            .max(1);
        let col_w = 10_363_200 / cols;
        let est_h = (370_840 + tbl.rows.len() * 340_000).min(2_600_000);
        let y_off = next_y.min(6_858_000usize.saturating_sub(est_h + 200_000));
        next_y = y_off + est_h + 150_000;

        tables_xml.push_str(&format!(
            concat!(
                r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="{id}" name="Table {tnum}"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>"#,
                r#"<p:xfrm><a:off x="914400" y="{y}"/><a:ext cx="10363200" cy="{cy}"/></p:xfrm>"#,
                r#"<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr firstRow="1" bandRow="1"/><a:tblGrid>"#
            ),
            id = 10 + ti,
            tnum = ti + 1,
            y = y_off,
            cy = est_h
        ));
        for _ in 0..cols {
            tables_xml.push_str(&format!(r#"<a:gridCol w="{col_w}"/>"#));
        }
        tables_xml.push_str("</a:tblGrid>");
        tables_xml.push_str(r#"<a:tr h="370840">"#);
        for c_idx in 0..cols {
            let h = tbl.headers.get(c_idx).map(String::as_str).unwrap_or("");
            tables_xml.push_str(&format!(
                r#"<a:tc><a:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="{lang}" sz="1400" b="1"/><a:t>{}</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>"#,
                xml_escape(h)
            ));
        }
        tables_xml.push_str("</a:tr>");
        for row in &tbl.rows {
            tables_xml.push_str(r#"<a:tr h="340000">"#);
            for c_idx in 0..cols {
                let cell = row.get(c_idx).map(String::as_str).unwrap_or("");
                tables_xml.push_str(&format!(
                    r#"<a:tc><a:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="{lang}" sz="1300"/><a:t>{}</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>"#,
                    xml_escape(cell)
                ));
            }
            tables_xml.push_str("</a:tr>");
        }
        tables_xml.push_str("</a:tbl></a:graphicData></a:graphic></p:graphicFrame>");
    }

    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            "\n",
            r#"<p:sld xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">"#,
            r#"<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#,
            r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Title"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr>"#,
            r#"<p:spPr><a:xfrm><a:off x="685800" y="457200"/><a:ext cx="10820400" cy="1143000"/></a:xfrm></p:spPr>"#,
            r#"<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="{lang}" sz="3200" b="1"/><a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp>"#,
            r#"<p:sp><p:nvSpPr><p:cNvPr id="3" name="Content"/><p:cNvSpPr/><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr>"#,
            r#"<p:spPr><a:xfrm><a:off x="685800" y="1750000"/><a:ext cx="10820400" cy="{body_h}"/></a:xfrm></p:spPr>"#,
            r#"<p:txBody><a:bodyPr/><a:lstStyle/>{body}</p:txBody></p:sp>"#,
            "{tables}</p:spTree></p:cSld></p:sld>\n"
        ),
        lang = lang,
        title = xml_escape(&slide.title),
        body_h = bullet_box_h,
        body = body_paras,
        tables = tables_xml
    )
}

fn build_notes_slide_xml(notes: &str, lang: &str) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            "\n",
            r#"<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">"#,
            r#"<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#,
            r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr>"#,
            r#"<p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="{lang}"/><a:t>{notes}</a:t></a:r></a:p></p:txBody></p:sp>"#,
            r#"</p:spTree></p:cSld></p:notes>"#,
            "\n"
        ),
        lang = lang,
        notes = xml_escape(notes)
    )
}

fn build_content_types(slide_count: usize) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/ppt/presentation.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"/>
  <Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/>
  <Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>
  <Override PartName="/ppt/notesMasters/notesMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesMaster+xml"/>
  <Override PartName="/ppt/theme/theme1.xml" ContentType="application/vnd.openxmlformats-officedocument.theme+xml"/>
"#,
    );
    for n in 1..=slide_count {
        xml.push_str(&format!(
            r#"  <Override PartName="/ppt/slides/slide{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/>"#
        ));
        xml.push('\n');
        xml.push_str(&format!(
            r#"  <Override PartName="/ppt/notesSlides/notesSlide{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.notesSlide+xml"/>"#
        ));
        xml.push('\n');
    }
    xml.push_str("</Types>\n");
    xml
}

fn build_presentation_xml(slide_count: usize) -> String {
    let mut ids = String::new();
    for n in 1..=slide_count {
        ids.push_str(&format!(
            r#"    <p:sldId id="{}" r:id="rIdSlide{n}"/>"#,
            255 + n
        ));
        ids.push('\n');
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rIdMaster"/></p:sldMasterIdLst>
  <p:notesMasterIdLst><p:notesMasterId r:id="rIdNotesMaster"/></p:notesMasterIdLst>
  <p:sldIdLst>
{ids}  </p:sldIdLst>
  <p:sldSz cx="12192000" cy="6858000"/>
  <p:notesSz cx="6858000" cy="9144000"/>
</p:presentation>
"#
    )
}

fn build_presentation_rels(slide_count: usize) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdMaster" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>
  <Relationship Id="rIdNotesMaster" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="notesMasters/notesMaster1.xml"/>
  <Relationship Id="rIdTheme" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="theme/theme1.xml"/>
"#,
    );
    for n in 1..=slide_count {
        xml.push_str(&format!(
            r#"  <Relationship Id="rIdSlide{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide{n}.xml"/>"#
        ));
        xml.push('\n');
    }
    xml.push_str("</Relationships>\n");
    xml
}

fn build_slide_rels(n: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdLayout" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rIdNotes" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesSlide" Target="../notesSlides/notesSlide{n}.xml"/>
</Relationships>
"#
    )
}

fn build_notes_slide_rels(n: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdSlide" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="../slides/slide{n}.xml"/>
  <Relationship Id="rIdNotesMaster" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/notesMaster" Target="../notesMasters/notesMaster1.xml"/>
</Relationships>
"#
    )
}

const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="ppt/presentation.xml"/>
</Relationships>
"#;

const SLIDE_MASTER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
  <p:clrMap bg1="lt1" tx1="dk1" bg2="lt2" tx2="dk2" accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" hlink="hlink" folHlink="folHlink"/>
  <p:sldLayoutIdLst><p:sldLayoutId id="2147483649" r:id="rIdLayout1"/></p:sldLayoutIdLst>
</p:sldMaster>
"#;

const SLIDE_MASTER_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdLayout1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>
  <Relationship Id="rIdTheme" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>
"#;

const SLIDE_LAYOUT_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:sldLayout xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="obj">
  <p:cSld name="Title and Content"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
</p:sldLayout>
"#;

const SLIDE_LAYOUT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdMaster" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>
</Relationships>
"#;

const NOTES_MASTER_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<p:notesMaster xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">
  <p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>
</p:notesMaster>
"#;

const NOTES_MASTER_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdTheme" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme" Target="../theme/theme1.xml"/>
</Relationships>
"#;

const THEME_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<a:theme xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" name="HeyHo">
  <a:themeElements>
    <a:clrScheme name="OkabeIto">
      <a:dk1><a:srgbClr val="1C2430"/></a:dk1><a:lt1><a:srgbClr val="FFFFFF"/></a:lt1>
      <a:dk2><a:srgbClr val="323D4D"/></a:dk2><a:lt2><a:srgbClr val="F6F7F9"/></a:lt2>
      <a:accent1><a:srgbClr val="0072B2"/></a:accent1><a:accent2><a:srgbClr val="E69F00"/></a:accent2>
      <a:accent3><a:srgbClr val="009E73"/></a:accent3><a:accent4><a:srgbClr val="D55E00"/></a:accent4>
      <a:accent5><a:srgbClr val="56B4E9"/></a:accent5><a:accent6><a:srgbClr val="CC79A7"/></a:accent6>
      <a:hlink><a:srgbClr val="0072B2"/></a:hlink><a:folHlink><a:srgbClr val="CC79A7"/></a:folHlink>
    </a:clrScheme>
    <a:fontScheme name="Clean">
      <a:majorFont><a:latin typeface="Calibri"/></a:majorFont>
      <a:minorFont><a:latin typeface="Calibri"/></a:minorFont>
    </a:fontScheme>
    <a:fmtScheme name="Default"><a:fillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:fillStyleLst><a:lnStyleLst><a:ln w="9525"><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:ln></a:lnStyleLst><a:effectStyleLst><a:effectStyle><a:effectLst/></a:effectStyle></a:effectStyleLst><a:bgFillStyleLst><a:solidFill><a:schemeClr val="phClr"/></a:solidFill></a:bgFillStyleLst></a:fmtScheme>
  </a:themeElements>
</a:theme>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn pptx_splits_slides_with_notes_tables_empty_slice_and_imports() {
        let md = "# Deck Title\n\nIntro line\n\nNote: Welcome note.\n\n---\n\n## Data Slide\n\n| Metric | Value |\n|---|---|\n| Recall | 0.95 |\n\nNote: Mention recall.\n";
        let bytes = markdown_to_pptx_bytes(md).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let s1 = zr.read_text("ppt/slides/slide1.xml").unwrap();
        let s2 = zr.read_text("ppt/slides/slide2.xml").unwrap();
        let n1 = zr.read_text("ppt/notesSlides/notesSlide1.xml").unwrap();
        let n2 = zr.read_text("ppt/notesSlides/notesSlide2.xml").unwrap();

        for xml in [&s1, &s2, &n1, &n2] {
            validate_well_formed_xml(xml).unwrap();
        }
        assert!(s1.contains("Deck Title"));
        assert!(s1.contains(r#"lang="en-GB""#));
        assert!(!s1.contains(r#"lang="en-US""#));
        assert!(s2.contains("<a:tbl>"));
        assert!(s2.contains(r#"lang="en-GB""#));
        assert!(!s2.contains(r#"lang="en-US""#));
        assert!(n1.contains("Welcome note."));
        assert!(n1.contains(r#"lang="en-GB""#));
        assert!(n2.contains("Mention recall."));

        // Regional English locale override works across all 5 variants
        let slides = markdown_to_slides(md);
        for variant in ["en-GB", "en-US", "en-IN", "en-AU", "en-ZA"] {
            let b = export_pptx_bytes_with_locale(&slides, variant).unwrap();
            let z = ZipReader::from_bytes(&b).unwrap();
            let xml = z.read_text("ppt/slides/slide1.xml").unwrap();
            assert!(xml.contains(&format!(r#"lang="{variant}""#)));
        }

        // Empty slice MUST still write slide1.xml & notesSlide1.xml cleanly (HIGH fix)
        let empty_bytes = export_pptx_bytes(&[]).unwrap();
        let zr_e = ZipReader::from_bytes(&empty_bytes).unwrap();
        assert!(zr_e.get("ppt/slides/slide1.xml").is_some());
        assert!(zr_e.get("ppt/notesSlides/notesSlide1.xml").is_some());
        crate::validate_xml_archive_bytes(&empty_bytes).unwrap();

        // Round-trip PPTX -> Markdown import
        let imported = import_pptx_to_markdown(&bytes).unwrap();
        assert!(imported.contains("# Deck Title"));
        assert!(imported.contains("Note: Welcome note."));
        assert!(imported.contains("| Metric | Value |"));
        assert!(imported.contains("Note: Mention recall."));
    }

    #[test]
    fn rt2_pptx_rejects_xml_dtd_and_entities_before_parsing() {
        let mut zw = ZipWriter::new();
        zw.add_deflated(
            "ppt/slides/slide1.xml",
            br#"<?xml version="1.0"?><!DOCTYPE sld [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><p:sld/>"#,
        )
        .unwrap();
        let evil_pptx = zw.finish().unwrap();
        assert!(matches!(
            import_pptx_to_markdown(&evil_pptx),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Also reject XXE inside `.rels`
        let mut zw_rels = ZipWriter::new();
        zw_rels
            .add_deflated("ppt/slides/slide1.xml", b"<p:sld/>")
            .unwrap();
        zw_rels
            .add_deflated(
                "ppt/_rels/presentation.xml.rels",
                br#"<?xml version="1.0"?><!ENTITY x "y"><Relationships/>"#,
            )
            .unwrap();
        let evil_rels = zw_rels.finish().unwrap();
        assert!(matches!(
            import_pptx_to_markdown(&evil_rels),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }
}
