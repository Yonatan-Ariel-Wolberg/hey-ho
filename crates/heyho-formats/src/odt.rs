//! **Folio Canvas** — Native OASIS ODF 1.2 `.odt` / `.ott` exporter and importer.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; uncompressed entry-0 `mimetype` (`ZIP_STORED`), strict URL scheme allowlist blocking `javascript:`/`file:`/`data:` and backslashes on `<text:a xlink:href>`, verify-before-overwrite writes, and depth-aware XML import
//! - **Key Public APIs:** `markdown_to_odt_bytes`, `export_odt_bytes`, `write_odt_file`, `import_odt_to_markdown`
//!
//! Generates and imports standards-compliant OASIS ODF 1.2 `.odt`/`.ott` packages with Portrait/Landscape `<style:master-page>` layouts, per-section Roman/Arabic/alphabetic page renumbering, and Booktabs-styled tables.

use crate::find_matching_xml_close;
use crate::ir::{Block, Document, Inline, PageNumberFormat, SectionOrientation, TocFieldKind};
use crate::markdown::parse_markdown;
use heyho_core::error::Result;
use heyho_core::xml::{extract_attr, xml_escape, xml_unescape};
use heyho_core::zip::{reject_xml_dtd_and_entities, ZipReader, ZipWriter};
use std::path::Path;

const ODT_MIMETYPE: &[u8] = b"application/vnd.oasis.opendocument.text";

#[derive(Clone, Debug)]
struct OdtSectionBreakStyle {
    style_name: String,
    parent_style_name: String,
    master_page_name: String,
    page_number_start: Option<u32>,
    break_before_page: bool,
}

/// Converts Markdown directly to native OASIS ODF 1.2 `.odt` bytes.
pub fn markdown_to_odt_bytes(md: &str) -> Result<Vec<u8>> {
    let doc = parse_markdown(md);
    export_odt_bytes(&doc)
}

/// Exports a [`Document`] to valid OASIS ODF 1.2 `.odt` bytes.
pub fn export_odt_bytes(doc: &Document) -> Result<Vec<u8>> {
    let mut orientation = SectionOrientation::Portrait;
    let mut page_fmt = PageNumberFormat::Decimal;
    let mut pending_break: Option<(String, Option<u32>, bool)> = None;
    let mut break_styles: Vec<OdtSectionBreakStyle> = Vec::new();
    let mut body_xml = String::new();
    let mut tbl_counter = 0usize;
    let mut emitted_any_block = false;

    for block in &doc.blocks {
        match block {
            Block::SectionBreak(dir) => {
                if let Some(o) = dir.orientation {
                    orientation = o;
                }
                if let Some(p) = dir.page_number {
                    page_fmt = p;
                }
                let mp = master_page_for(orientation, page_fmt).to_string();
                pending_break = Some((mp, dir.page_start, emitted_any_block));
            }
            Block::Heading { level, inlines } => {
                emitted_any_block = true;
                let parent = format!("Heading_{}", (*level).clamp(1, 6));
                let style = take_break_style(&mut pending_break, &mut break_styles, &parent);
                body_xml.push_str(&format!(
                    r#"<text:h text:style-name="{style}" text:outline-level="{}">"#,
                    (*level).clamp(1, 6)
                ));
                write_odt_inlines(inlines, &mut body_xml);
                body_xml.push_str("</text:h>\n");
            }
            Block::Paragraph(inlines) => {
                emitted_any_block = true;
                let style = take_break_style(&mut pending_break, &mut break_styles, "Standard");
                body_xml.push_str(&format!(r#"<text:p text:style-name="{style}">"#));
                write_odt_inlines(inlines, &mut body_xml);
                body_xml.push_str("</text:p>\n");
            }
            Block::BlockQuote(inlines) => {
                emitted_any_block = true;
                let style = take_break_style(&mut pending_break, &mut break_styles, "Quotations");
                body_xml.push_str(&format!(r#"<text:p text:style-name="{style}">"#));
                write_odt_inlines(inlines, &mut body_xml);
                body_xml.push_str("</text:p>\n");
            }
            Block::CodeBlock { code, .. } | Block::MathBlock(code) => {
                emitted_any_block = true;
                let first_style =
                    take_break_style(&mut pending_break, &mut break_styles, "Preformatted");
                let mut lines = code.lines();
                if let Some(first_line) = lines.next() {
                    body_xml.push_str(&format!(
                        r#"<text:p text:style-name="{first_style}">{}</text:p>"#,
                        xml_escape(first_line)
                    ));
                    body_xml.push('\n');
                    for line in lines {
                        body_xml.push_str(&format!(
                            r#"<text:p text:style-name="Preformatted">{}</text:p>"#,
                            xml_escape(line)
                        ));
                        body_xml.push('\n');
                    }
                } else {
                    body_xml.push_str(&format!(r#"<text:p text:style-name="{first_style}"/>"#));
                    body_xml.push('\n');
                }
            }
            Block::List { ordered, items } => {
                emitted_any_block = true;
                let list_style = if *ordered { "L2" } else { "L1" };
                if let Some((mp, start, brk)) = pending_break.take() {
                    let sname = register_break_style(&mut break_styles, "Standard", mp, start, brk);
                    body_xml.push_str(&format!(r#"<text:p text:style-name="{sname}"/>"#));
                    body_xml.push('\n');
                }
                body_xml.push_str(&format!(r#"<text:list text:style-name="{list_style}">"#));
                for item in items {
                    body_xml.push_str(r#"<text:list-item><text:p text:style-name="Standard">"#);
                    write_odt_inlines(item, &mut body_xml);
                    body_xml.push_str("</text:p></text:list-item>");
                }
                body_xml.push_str("</text:list>\n");
            }
            Block::Table(table) => {
                emitted_any_block = true;
                if let Some((mp, start, brk)) = pending_break.take() {
                    let sname = register_break_style(&mut break_styles, "Standard", mp, start, brk);
                    body_xml.push_str(&format!(r#"<text:p text:style-name="{sname}"/>"#));
                    body_xml.push('\n');
                }
                if let Some(cap) = &table.caption {
                    body_xml.push_str(&format!(
                        r#"<text:p text:style-name="TableHeading">{}</text:p>"#,
                        xml_escape(cap)
                    ));
                    body_xml.push('\n');
                }
                tbl_counter += 1;
                let col_count = table
                    .headers
                    .len()
                    .max(table.rows.iter().map(Vec::len).max().unwrap_or(0))
                    .max(1);
                body_xml.push_str(&format!(
                    r#"<table:table table:name="Table{tbl_counter}" table:style-name="TableBooktabs">"#
                ));
                for _ in 0..col_count {
                    body_xml.push_str("<table:table-column/>");
                }
                body_xml.push_str("<table:table-header-rows><table:table-row>");
                for c_idx in 0..col_count {
                    let h = table.headers.get(c_idx).map(String::as_str).unwrap_or("");
                    body_xml.push_str(&format!(
                        r#"<table:table-cell table:style-name="CellHeaderBooktabs" office:value-type="string"><text:p text:style-name="TableHeading">{}</text:p></table:table-cell>"#,
                        xml_escape(h)
                    ));
                }
                body_xml.push_str("</table:table-row></table:table-header-rows>");
                let last_row_idx = table.rows.len().saturating_sub(1);
                for (r_idx, row) in table.rows.iter().enumerate() {
                    let cell_style = if r_idx == last_row_idx {
                        "CellFooterBooktabs"
                    } else {
                        "CellBodyBooktabs"
                    };
                    body_xml.push_str("<table:table-row>");
                    for c_idx in 0..col_count {
                        let c = row.get(c_idx).map(String::as_str).unwrap_or("");
                        body_xml.push_str(&format!(
                            r#"<table:table-cell table:style-name="{cell_style}" office:value-type="string"><text:p text:style-name="TableContents">{}</text:p></table:table-cell>"#,
                            xml_escape(c)
                        ));
                    }
                    body_xml.push_str("</table:table-row>");
                }
                body_xml.push_str("</table:table>\n");
            }
            Block::HorizontalRule => {
                emitted_any_block = true;
                let style = take_break_style(&mut pending_break, &mut break_styles, "Standard");
                body_xml.push_str(&format!(
                    r#"<text:p text:style-name="{style}">---</text:p>"#
                ));
                body_xml.push('\n');
            }
            Block::Image { alt, .. } => {
                emitted_any_block = true;
                let style = take_break_style(&mut pending_break, &mut break_styles, "Standard");
                body_xml.push_str(&format!(
                    r#"<text:p text:style-name="{style}">[Figure: {}]</text:p>"#,
                    xml_escape(alt)
                ));
                body_xml.push('\n');
            }
            Block::TocField(kind) => {
                emitted_any_block = true;
                let title = match kind {
                    TocFieldKind::TableOfContents => "Table of Contents",
                    TocFieldKind::ListOfFigures => "List of Figures",
                    TocFieldKind::ListOfTables => "List of Tables",
                };
                let style = take_break_style(&mut pending_break, &mut break_styles, "Heading_1");
                body_xml.push_str(&format!(
                    r#"<text:h text:style-name="{style}" text:outline-level="1">{}</text:h>"#,
                    xml_escape(title)
                ));
                body_xml.push('\n');
            }
        }
    }

    let content_xml = build_content_xml(&break_styles, &body_xml);
    let styles_xml = build_styles_xml();
    let meta_xml = build_meta_xml(&doc.title, &doc.author);

    let mut zip = ZipWriter::new();
    // ODF 1.2 Package Mandate (§3.3): Entry 0 MUST be `mimetype` stored uncompressed (`ZIP_STORED`)
    // with no extra header bytes so magic-offset sniffers recognize the MIME type at byte offset 38.
    zip.add_stored("mimetype", ODT_MIMETYPE)?;
    zip.add_deflated("META-INF/manifest.xml", MANIFEST_XML.as_bytes())?;
    zip.add_deflated("meta.xml", meta_xml.as_bytes())?;
    zip.add_deflated("styles.xml", styles_xml.as_bytes())?;
    zip.add_deflated("content.xml", content_xml.as_bytes())?;
    zip.finish()
}

/// Atomically writes a verified `.odt` file to `out_path` (verify-before-overwrite).
pub fn write_odt_file(doc: &Document, out_path: &Path) -> Result<()> {
    let bytes = export_odt_bytes(doc)?;
    crate::write_verified_archive_file(out_path, &bytes)?;
    Ok(())
}

/// Imports an OASIS ODF `.odt` or `.ott` archive to Markdown (headings, paragraphs, lists,
/// tables, and hyperlinks).
pub fn import_odt_to_markdown(bytes: &[u8]) -> Result<String> {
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
    let content_xml = zr.read_text("content.xml")?;

    // Extract body inside <office:text>...</office:text>
    let body = if let Some(s) = content_xml.find("<office:text") {
        if let Some(gt) = content_xml[s..].find('>') {
            let start = s + gt + 1;
            let end = content_xml[start..]
                .rfind("</office:text>")
                .map(|e| start + e)
                .unwrap_or(content_xml.len());
            &content_xml[start..end]
        } else {
            &content_xml
        }
    } else {
        &content_xml
    };

    let mut blocks: Vec<String> = Vec::new();
    let mut pos = 0usize;

    while pos < body.len() {
        let rest = &body[pos..];
        let next_h = rest.find("<text:h");
        let next_p = rest.find("<text:p");
        let next_list = rest.find("<text:list");
        let next_tbl = rest.find("<table:table");

        let min_rel = [next_h, next_p, next_list, next_tbl]
            .into_iter()
            .flatten()
            .min();
        let Some(rel) = min_rel else {
            break;
        };
        let abs = pos + rel;

        if Some(rel) == next_h && is_odt_tag(&body[abs..], "<text:h") {
            if let Some(gt) = body[abs..].find('>') {
                let open_tag = &body[abs..=abs + gt];
                let open_end = abs + gt + 1;
                if let Some((inner_end, full_end)) =
                    find_matching_xml_close(body, "text:h", open_end)
                {
                    let lvl = extract_attr(open_tag, "text:outline-level")
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(1)
                        .clamp(1, 6);
                    let txt = extract_odt_inline_markdown(&body[open_end..inner_end]);
                    if !txt.trim().is_empty() {
                        blocks.push(format!("{} {}", "#".repeat(lvl), txt.trim()));
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_list && is_odt_tag(&body[abs..], "<text:list") {
            if let Some(gt) = body[abs..].find('>') {
                let open_tag = &body[abs..=abs + gt];
                let open_end = abs + gt + 1;
                if let Some((inner_end, full_end)) =
                    find_matching_xml_close(body, "text:list", open_end)
                {
                    let list_inner = &body[open_end..inner_end];
                    let ordered = extract_attr(open_tag, "text:style-name")
                        .map(|s| s == "L2" || s.to_ascii_lowercase().contains("num"))
                        .unwrap_or(false);
                    let mut items = Vec::new();
                    let mut lpos = 0usize;
                    let mut idx = 1usize;
                    while let Some(irel) = list_inner[lpos..].find("<text:list-item") {
                        let istart = lpos + irel;
                        if let Some(igt) = list_inner[istart..].find('>') {
                            let iopen = istart + igt + 1;
                            if let Some((iend, ifull)) =
                                find_matching_xml_close(list_inner, "text:list-item", iopen)
                            {
                                let txt = extract_odt_inline_markdown(&list_inner[iopen..iend]);
                                if !txt.trim().is_empty() {
                                    if ordered {
                                        items.push(format!("{idx}. {}", txt.trim()));
                                        idx += 1;
                                    } else {
                                        items.push(format!("- {}", txt.trim()));
                                    }
                                }
                                lpos = ifull;
                                continue;
                            }
                        }
                        lpos = istart + 15;
                    }
                    if !items.is_empty() {
                        blocks.push(items.join("\n"));
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_tbl && is_odt_tag(&body[abs..], "<table:table") {
            if let Some(gt) = body[abs..].find('>') {
                let open_end = abs + gt + 1;
                if let Some((inner_end, full_end)) =
                    find_matching_xml_close(body, "table:table", open_end)
                {
                    if let Some(md_tbl) = parse_odt_table(&body[open_end..inner_end]) {
                        blocks.push(md_tbl);
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        if Some(rel) == next_p && is_odt_tag(&body[abs..], "<text:p") {
            if let Some(gt) = body[abs..].find('>') {
                let open_end = abs + gt + 1;
                let self_closing = body.as_bytes().get(open_end.saturating_sub(2)) == Some(&b'/');
                if self_closing {
                    pos = open_end;
                    continue;
                }
                if let Some((inner_end, full_end)) =
                    find_matching_xml_close(body, "text:p", open_end)
                {
                    let txt = extract_odt_inline_markdown(&body[open_end..inner_end]);
                    if !txt.trim().is_empty() {
                        blocks.push(txt.trim().to_string());
                    }
                    pos = full_end;
                    continue;
                }
            }
        }

        pos = abs + 1;
    }

    Ok(blocks.join("\n\n") + "\n")
}

fn is_odt_tag(s: &str, prefix: &str) -> bool {
    s.starts_with(prefix)
        && matches!(
            s.as_bytes().get(prefix.len()),
            Some(b'>' | b' ' | b'/' | b'\t' | b'\n')
        )
}

fn parse_odt_table(tbl_inner: &str) -> Option<String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = tbl_inner[pos..].find("<table:table-row") {
        let start = pos + rel;
        if !is_odt_tag(&tbl_inner[start..], "<table:table-row") {
            pos = start + 16;
            continue;
        }
        let Some(gt) = tbl_inner[start..].find('>') else {
            break;
        };
        let open_end = start + gt + 1;
        let Some((inner_end, full_end)) =
            find_matching_xml_close(tbl_inner, "table:table-row", open_end)
        else {
            break;
        };
        let row_xml = &tbl_inner[open_end..inner_end];
        let mut cells = Vec::new();
        let mut cpos = 0usize;
        while let Some(crel) = row_xml[cpos..].find("<table:table-cell") {
            let cstart = cpos + crel;
            if !is_odt_tag(&row_xml[cstart..], "<table:table-cell") {
                cpos = cstart + 17;
                continue;
            }
            let Some(cgt) = row_xml[cstart..].find('>') else {
                break;
            };
            let copen = cstart + cgt + 1;
            if row_xml.as_bytes().get(copen.saturating_sub(2)) == Some(&b'/') {
                cells.push(String::new());
                cpos = copen;
                continue;
            }
            let Some((cend, cfull)) = find_matching_xml_close(row_xml, "table:table-cell", copen)
            else {
                break;
            };
            let txt = extract_odt_inline_markdown(&row_xml[copen..cend])
                .trim()
                .replace('|', "\\|")
                .replace('\n', " ");
            cells.push(txt);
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

fn extract_odt_inline_markdown(xml: &str) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    while pos < xml.len() {
        let Some(lt_rel) = xml[pos..].find('<') else {
            out.push_str(&xml_unescape(&xml[pos..]));
            break;
        };
        let lt = pos + lt_rel;
        if lt > pos {
            out.push_str(&xml_unescape(&xml[pos..lt]));
        }
        let Some(gt_rel) = xml[lt..].find('>') else {
            break;
        };
        let gt = lt + gt_rel;
        let tag = &xml[lt..=gt];

        if tag.starts_with("<text:a ") {
            if let Some((end_inner, full_end)) = find_matching_xml_close(xml, "text:a", gt + 1) {
                let text = extract_odt_inline_markdown(&xml[gt + 1..end_inner]);
                if let Some(href) = extract_attr(tag, "xlink:href") {
                    if is_safe_odt_url(&href) {
                        out.push_str(&format!("[{}]({})", text.trim(), href.trim()));
                    } else {
                        out.push_str(&text);
                    }
                } else {
                    out.push_str(&text);
                }
                pos = full_end;
                continue;
            }
        } else if tag.starts_with("<text:span ") {
            if let Some((end_inner, full_end)) = find_matching_xml_close(xml, "text:span", gt + 1) {
                let text = extract_odt_inline_markdown(&xml[gt + 1..end_inner]);
                let style = extract_attr(tag, "text:style-name").unwrap_or_default();
                if style == "T_Bold" {
                    out.push_str(&format!("**{text}**"));
                } else if style == "T_Italic" {
                    out.push_str(&format!("*{text}*"));
                } else if style == "T_Code" {
                    out.push_str(&format!("`{text}`"));
                } else {
                    out.push_str(&text);
                }
                pos = full_end;
                continue;
            }
        } else if tag.starts_with("<text:s") {
            // Cap `<text:s text:c="N"/>` expansion at 32 spaces to neutralize whitespace-inflation DoS.
            let count = extract_attr(tag, "text:c")
                .and_then(|c| c.parse::<usize>().ok())
                .unwrap_or(1)
                .min(32);
            for _ in 0..count {
                out.push(' ');
            }
            pos = gt + 1;
            continue;
        } else if tag.starts_with("<text:tab") {
            out.push('\t');
            pos = gt + 1;
            continue;
        } else if tag.starts_with("<text:line-break") {
            out.push('\n');
            pos = gt + 1;
            continue;
        }
        pos = gt + 1;
    }
    out
}

fn is_safe_odt_url(url: &str) -> bool {
    // Allowlist safe external schemes and `#fragment` anchors only; reject control chars,
    // backslashes, `javascript:`, `file:`, and `data:` on both `.odt` export and import.
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.contains('\\') {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("https://")
        || lower.starts_with("http://")
        || lower.starts_with("mailto:")
        || lower.starts_with("ftp://")
        || (trimmed.starts_with('#') && !trimmed.contains(':'))
}

fn master_page_for(orient: SectionOrientation, fmt: PageNumberFormat) -> &'static str {
    match (orient, fmt) {
        (SectionOrientation::Portrait, PageNumberFormat::Decimal) => "Standard",
        (SectionOrientation::Portrait, PageNumberFormat::LowerRoman) => "MP_Portrait_Roman",
        (SectionOrientation::Portrait, PageNumberFormat::UpperRoman) => "MP_Portrait_UpperRoman",
        (SectionOrientation::Portrait, PageNumberFormat::LowerLetter) => "MP_Portrait_LowerAlph",
        (SectionOrientation::Portrait, PageNumberFormat::UpperLetter) => "MP_Portrait_UpperAlph",
        (SectionOrientation::Portrait, PageNumberFormat::None) => "MP_Portrait_None",
        (SectionOrientation::Landscape, PageNumberFormat::Decimal) => "Landscape",
        (SectionOrientation::Landscape, PageNumberFormat::LowerRoman) => "MP_Landscape_Roman",
        (SectionOrientation::Landscape, PageNumberFormat::UpperRoman) => "MP_Landscape_UpperRoman",
        (SectionOrientation::Landscape, PageNumberFormat::LowerLetter) => "MP_Landscape_LowerAlph",
        (SectionOrientation::Landscape, PageNumberFormat::UpperLetter) => "MP_Landscape_UpperAlph",
        (SectionOrientation::Landscape, PageNumberFormat::None) => "MP_Landscape_None",
    }
}

fn take_break_style(
    pending: &mut Option<(String, Option<u32>, bool)>,
    break_styles: &mut Vec<OdtSectionBreakStyle>,
    default_style: &str,
) -> String {
    if let Some((mp, start, brk)) = pending.take() {
        register_break_style(break_styles, default_style, mp, start, brk)
    } else {
        default_style.to_string()
    }
}

fn register_break_style(
    break_styles: &mut Vec<OdtSectionBreakStyle>,
    parent_style_name: &str,
    master_page_name: String,
    page_number_start: Option<u32>,
    break_before_page: bool,
) -> String {
    // Automatic section-break styles inherit the target block's parent typography (`Heading_N`,
    // `Standard`, etc.) while attaching master-page orientation, page break, and start number.
    let style_name = format!("P_SecBreak_{}", break_styles.len() + 1);
    break_styles.push(OdtSectionBreakStyle {
        style_name: style_name.clone(),
        parent_style_name: parent_style_name.to_string(),
        master_page_name,
        page_number_start,
        break_before_page,
    });
    style_name
}

fn write_odt_inlines(inlines: &[Inline], out: &mut String) {
    for inl in inlines {
        match inl {
            Inline::Text(s) => out.push_str(&xml_escape(s)),
            Inline::Bold(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Bold">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::Italic(s) | Inline::Math(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Italic">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::Code(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Code">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::Strike(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Strike">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::Subscript(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Sub">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::Superscript(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Sup">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::Link { text, url } => {
                if is_safe_odt_url(url) {
                    out.push_str(&format!(
                        r#"<text:a xlink:type="simple" xlink:href="{}">{}</text:a>"#,
                        xml_escape(url.trim()),
                        xml_escape(text)
                    ));
                } else {
                    out.push_str(&xml_escape(text));
                }
            }
            Inline::Citation(keys) => {
                out.push_str(&xml_escape(&format!("[{}]", keys.join("; "))));
            }
            Inline::CriticInsert(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Ins">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::CriticDelete(s) => out.push_str(&format!(
                r#"<text:span text:style-name="T_Strike">{}</text:span>"#,
                xml_escape(s)
            )),
            Inline::CriticSub { old, new } => out.push_str(&format!(
                r#"<text:span text:style-name="T_Strike">{}</text:span><text:span text:style-name="T_Ins">{}</text:span>"#,
                xml_escape(old),
                xml_escape(new)
            )),
            Inline::CriticComment(note) => out.push_str(&format!(
                r#"<office:annotation><text:p>{}</text:p></office:annotation>"#,
                xml_escape(note)
            )),
            Inline::CriticHighlight(s) => out.push_str(&xml_escape(s)),
        }
    }
}

fn build_content_xml(break_styles: &[OdtSectionBreakStyle], body_xml: &str) -> String {
    let mut auto = String::from(
        r##"  <office:automatic-styles>
    <style:style style:name="T_Bold" style:family="text"><style:text-properties fo:font-weight="bold"/></style:style>
    <style:style style:name="T_Italic" style:family="text"><style:text-properties fo:font-style="italic"/></style:style>
    <style:style style:name="T_Code" style:family="text"><style:text-properties style:font-name="Courier New"/></style:style>
    <style:style style:name="T_Strike" style:family="text"><style:text-properties style:text-line-through-style="solid"/></style:style>
    <style:style style:name="T_Sub" style:family="text"><style:text-properties style:text-position="sub 58%"/></style:style>
    <style:style style:name="T_Sup" style:family="text"><style:text-properties style:text-position="super 58%"/></style:style>
    <style:style style:name="T_Ins" style:family="text"><style:text-properties style:text-underline-style="solid" fo:color="#0072b2"/></style:style>
    <style:style style:name="TableBooktabs" style:family="table"><style:table-properties table:align="margins" table:border-model="collapsing"/></style:style>
    <style:style style:name="CellHeaderBooktabs" style:family="table-cell"><style:table-cell-properties fo:border-top="1.5pt solid #000000" fo:border-bottom="0.75pt solid #000000" fo:border-left="none" fo:border-right="none" fo:padding="0.1cm"/></style:style>
    <style:style style:name="CellBodyBooktabs" style:family="table-cell"><style:table-cell-properties fo:border="none" fo:padding="0.1cm"/></style:style>
    <style:style style:name="CellFooterBooktabs" style:family="table-cell"><style:table-cell-properties fo:border-top="none" fo:border-bottom="1.5pt solid #000000" fo:border-left="none" fo:border-right="none" fo:padding="0.1cm"/></style:style>
"##,
    );
    for bs in break_styles {
        let pn_attr = bs
            .page_number_start
            .map(|n| format!(r#" style:page-number="{n}""#))
            .unwrap_or_default();
        let brk_attr = if bs.break_before_page {
            r#" fo:break-before="page""#
        } else {
            ""
        };
        auto.push_str(&format!(
            r#"    <style:style style:name="{}" style:family="paragraph" style:parent-style-name="{}" style:master-page-name="{}"><style:paragraph-properties{brk_attr}{pn_attr}/></style:style>"#,
            bs.style_name, bs.parent_style_name, bs.master_page_name
        ));
        auto.push('\n');
    }
    auto.push_str("  </office:automatic-styles>\n");

    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            "\n",
            r#"<office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" "#,
            r#"xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" "#,
            r#"xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" "#,
            r#"xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" "#,
            r#"xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" "#,
            r#"xmlns:xlink="http://www.w3.org/1999/xlink" office:version="1.2">"#,
            "\n{auto}  <office:body><office:text>\n{body}  </office:text></office:body>\n</office:document-content>\n"
        ),
        auto = auto,
        body = body_xml
    )
}

fn build_styles_xml() -> String {
    let specs = [
        (
            "Standard",
            "PM_P_Decimal",
            SectionOrientation::Portrait,
            PageNumberFormat::Decimal,
        ),
        (
            "MP_Portrait_Roman",
            "PM_P_Roman",
            SectionOrientation::Portrait,
            PageNumberFormat::LowerRoman,
        ),
        (
            "MP_Portrait_UpperRoman",
            "PM_P_URoman",
            SectionOrientation::Portrait,
            PageNumberFormat::UpperRoman,
        ),
        (
            "MP_Portrait_LowerAlph",
            "PM_P_LAlph",
            SectionOrientation::Portrait,
            PageNumberFormat::LowerLetter,
        ),
        (
            "MP_Portrait_UpperAlph",
            "PM_P_UAlph",
            SectionOrientation::Portrait,
            PageNumberFormat::UpperLetter,
        ),
        (
            "MP_Portrait_None",
            "PM_P_None",
            SectionOrientation::Portrait,
            PageNumberFormat::None,
        ),
        (
            "Landscape",
            "PM_L_Decimal",
            SectionOrientation::Landscape,
            PageNumberFormat::Decimal,
        ),
        (
            "MP_Landscape_Roman",
            "PM_L_Roman",
            SectionOrientation::Landscape,
            PageNumberFormat::LowerRoman,
        ),
        (
            "MP_Landscape_UpperRoman",
            "PM_L_URoman",
            SectionOrientation::Landscape,
            PageNumberFormat::UpperRoman,
        ),
        (
            "MP_Landscape_LowerAlph",
            "PM_L_LAlph",
            SectionOrientation::Landscape,
            PageNumberFormat::LowerLetter,
        ),
        (
            "MP_Landscape_UpperAlph",
            "PM_L_UAlph",
            SectionOrientation::Landscape,
            PageNumberFormat::UpperLetter,
        ),
        (
            "MP_Landscape_None",
            "PM_L_None",
            SectionOrientation::Landscape,
            PageNumberFormat::None,
        ),
    ];

    let mut layouts = String::new();
    let mut masters = String::new();
    for (mp_name, pm_name, orient, fmt) in specs {
        let (w, h, po) = match orient {
            SectionOrientation::Portrait => ("21.0cm", "29.7cm", "portrait"),
            SectionOrientation::Landscape => ("29.7cm", "21.0cm", "landscape"),
        };
        let num_attr = if fmt == PageNumberFormat::None {
            String::new()
        } else {
            format!(r#" style:num-format="{}""#, fmt.to_odf_num_format())
        };
        layouts.push_str(&format!(
            r#"    <style:page-layout style:name="{pm_name}"><style:page-layout-properties fo:page-width="{w}" fo:page-height="{h}" style:print-orientation="{po}" fo:margin="2.0cm"{num_attr}/></style:page-layout>"#
        ));
        layouts.push('\n');

        if fmt == PageNumberFormat::None {
            masters.push_str(&format!(
                r#"    <style:master-page style:name="{mp_name}" style:page-layout-name="{pm_name}"/>"#
            ));
        } else {
            let nf = fmt.to_odf_num_format();
            masters.push_str(&format!(
                r#"    <style:master-page style:name="{mp_name}" style:page-layout-name="{pm_name}"><style:footer><text:p text:style-name="Footer"><text:page-number style:num-format="{nf}"/></text:p></style:footer></style:master-page>"#
            ));
        }
        masters.push('\n');
    }

    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8"?>"#,
            "\n",
            r#"<office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" "#,
            r#"xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" "#,
            r#"xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" "#,
            r#"xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0" office:version="1.2">"#,
            "\n  <office:styles>\n",
            r#"    <style:style style:name="Standard" style:family="paragraph"/>"#, "\n",
            r#"    <style:style style:name="Footer" style:family="paragraph"><style:paragraph-properties fo:text-align="center"/></style:style>"#, "\n",
            r#"    <style:style style:name="Heading_1" style:family="paragraph"><style:text-properties fo:font-size="18pt" fo:font-weight="bold"/></style:style>"#, "\n",
            r#"    <style:style style:name="Heading_2" style:family="paragraph"><style:text-properties fo:font-size="14pt" fo:font-weight="bold"/></style:style>"#, "\n",
            r#"    <style:style style:name="Heading_3" style:family="paragraph"><style:text-properties fo:font-size="12pt" fo:font-weight="bold"/></style:style>"#, "\n",
            r#"    <style:style style:name="Heading_4" style:family="paragraph"><style:text-properties fo:font-size="11pt" fo:font-weight="bold"/></style:style>"#, "\n",
            r#"    <style:style style:name="Heading_5" style:family="paragraph"><style:text-properties fo:font-size="10.5pt" fo:font-weight="bold"/></style:style>"#, "\n",
            r#"    <style:style style:name="Heading_6" style:family="paragraph"><style:text-properties fo:font-size="10pt" fo:font-style="italic"/></style:style>"#, "\n",
            r#"    <style:style style:name="Quotations" style:family="paragraph"><style:paragraph-properties fo:margin-left="1.2cm"/></style:style>"#, "\n",
            r#"    <style:style style:name="Preformatted" style:family="paragraph"><style:text-properties style:font-name="Courier New"/></style:style>"#, "\n",
            r#"    <style:style style:name="TableHeading" style:family="paragraph"><style:text-properties fo:font-weight="bold"/></style:style>"#, "\n",
            r#"    <style:style style:name="TableContents" style:family="paragraph"/>"#, "\n",
            r#"    <text:list-style style:name="L1"><text:list-level-style-bullet text:level="1" text:bullet-char="•"/></text:list-style>"#, "\n",
            r#"    <text:list-style style:name="L2"><text:list-level-style-number text:level="1" style:num-suffix="." style:num-format="1"/></text:list-style>"#, "\n",
            "  </office:styles>\n  <office:automatic-styles>\n{layouts}  </office:automatic-styles>\n  <office:master-styles>\n{masters}  </office:master-styles>\n</office:document-styles>\n"
        ),
        layouts = layouts,
        masters = masters
    )
}

fn build_meta_xml(title: &str, author: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/" office:version="1.2">
  <office:meta>
    <dc:title>{}</dc:title>
    <dc:creator>{}</dc:creator>
  </office:meta>
</office:document-meta>
"#,
        xml_escape(title),
        xml_escape(author)
    )
}

const MANIFEST_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0" manifest:version="1.2">
  <manifest:file-entry manifest:full-path="/" manifest:version="1.2" manifest:media-type="application/vnd.oasis.opendocument.text"/>
  <manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="styles.xml" manifest:media-type="text/xml"/>
  <manifest:file-entry manifest:full-path="meta.xml" manifest:media-type="text/xml"/>
</manifest:manifest>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;

    #[test]
    fn odt_has_stored_mimetype_and_section_page_numbering() {
        let md = "<!-- section:page-number roman start=1 -->\n\n# Preface\n\nFrontmatter with [Safe](https://example.org) and [Evil](javascript:alert(1)).\n\n<!-- section:landscape page-number=arabic start=1 -->\n\n| A | B |\n|---|---|\n| 1 | 2 |\n";
        let bytes = markdown_to_odt_bytes(md).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        assert_eq!(zr.entries()[0].name, "mimetype");
        assert_eq!(zr.entries()[0].method, 0);
        assert_eq!(
            zr.read_text("mimetype").unwrap(),
            "application/vnd.oasis.opendocument.text"
        );

        let content = zr.read_text("content.xml").unwrap();
        let styles = zr.read_text("styles.xml").unwrap();
        validate_well_formed_xml(&content).unwrap();
        validate_well_formed_xml(&styles).unwrap();
        assert!(styles.contains(r#"style:print-orientation="landscape""#));
        assert!(styles.contains(r#"style:num-format="i""#));
        assert!(styles.contains(r#"style:name="Heading_4""#));
        assert!(content.contains(r#"style:page-number="1""#));
        assert!(content.contains(r#"style:parent-style-name="Heading_1""#));
        assert!(content.contains(r#"style:master-page-name="MP_Portrait_Roman""#));
        assert!(content.contains(r#"style:master-page-name="Landscape""#));
        assert!(content.contains(r#"xlink:href="https://example.org""#));
        assert!(!content.contains("javascript:"));

        // Roundtrip ODT -> Markdown import
        let imported = import_odt_to_markdown(&bytes).unwrap();
        assert!(imported.contains("# Preface"));
        assert!(imported.contains("[Safe](https://example.org)"));
        assert!(imported.contains("| A | B |"));
    }

    #[test]
    fn rt2_odt_rejects_xml_dtd_and_entities_before_parsing() {
        let mut zw = ZipWriter::new();
        zw.add_stored("mimetype", ODT_MIMETYPE).unwrap();
        zw.add_deflated(
            "content.xml",
            br#"<?xml version="1.0"?><!DOCTYPE office [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><office:document-content><office:body><office:text><text:p>&xxe;</text:p></office:text></office:body></office:document-content>"#,
        )
        .unwrap();
        let evil_odt = zw.finish().unwrap();
        assert!(matches!(
            import_odt_to_markdown(&evil_odt),
            Err(heyho_core::error::HeyHoError::SecurityViolation(_))
        ));

        // Also reject UTF-16LE XXE hidden inside secondary `styles.xml`
        let mut zw16 = ZipWriter::new();
        zw16.add_stored("mimetype", ODT_MIMETYPE).unwrap();
        zw16.add_deflated("content.xml", b"<office:document-content><office:body><office:text><text:p>Ok</text:p></office:text></office:body></office:document-content>").unwrap();
        let mut utf16le = vec![0xFF, 0xFE];
        for u in r#"<?xml version="1.0"?><!ENTITY x "y"><s/>"#.encode_utf16() {
            utf16le.extend_from_slice(&u.to_le_bytes());
        }
        zw16.add_deflated("styles.xml", &utf16le).unwrap();
        let evil_odt16 = zw16.finish().unwrap();
        assert!(matches!(
            import_odt_to_markdown(&evil_odt16),
            Err(heyho_core::error::HeyHoError::SecurityViolation(_))
        ));
    }
}
