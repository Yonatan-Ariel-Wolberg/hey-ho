//! Pure-Rust Native OASIS ODF 1.2 `.odt` Exporter.
//!
//! Guarantees:
//! - Entry 0 is `mimetype` stored uncompressed (`ZIP_STORED`) with exact content
//!   `application/vnd.oasis.opendocument.text`.
//! - Valid `META-INF/manifest.xml`, `meta.xml`, `styles.xml`, and `content.xml`.
//! - Portrait & Landscape `<style:master-page>` + `<style:page-layout>` definitions.
//! - Per-section page numbering & renumbering via `style:num-format` (`i`, `I`, `1`, `a`, `A`)
//!   and `style:page-number="N"` on section-break paragraph styles!

use crate::ir::{Block, Document, Inline, PageNumberFormat, SectionOrientation};
use crate::markdown::parse_markdown;
use heyho_core::error::Result;
use heyho_core::fs_safe::atomic_write_bytes;
use heyho_core::xml::xml_escape;
use heyho_core::zip::ZipWriter;
use std::path::Path;

const ODT_MIMETYPE: &[u8] = b"application/vnd.oasis.opendocument.text";

#[derive(Clone, Debug)]
struct OdtSectionBreakStyle {
    style_name: String,
    master_page_name: String,
    page_number_start: Option<u32>,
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
    let mut pending_break: Option<(String, Option<u32>)> = None;
    let mut break_styles: Vec<OdtSectionBreakStyle> = Vec::new();
    let mut body_xml = String::new();
    let mut tbl_counter = 0usize;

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
                pending_break = Some((mp, dir.page_start));
            }
            Block::Heading { level, inlines } => {
                let style = take_break_style(
                    &mut pending_break,
                    &mut break_styles,
                    &format!("Heading_{}", (*level).clamp(1, 6)),
                );
                body_xml.push_str(&format!(
                    r#"<text:h text:style-name="{style}" text:outline-level="{}">"#,
                    (*level).clamp(1, 6)
                ));
                write_odt_inlines(inlines, &mut body_xml);
                body_xml.push_str("</text:h>\n");
            }
            Block::Paragraph(inlines) => {
                let style = take_break_style(&mut pending_break, &mut break_styles, "Standard");
                body_xml.push_str(&format!(r#"<text:p text:style-name="{style}">"#));
                write_odt_inlines(inlines, &mut body_xml);
                body_xml.push_str("</text:p>\n");
            }
            Block::BlockQuote(inlines) => {
                let style = take_break_style(&mut pending_break, &mut break_styles, "Quotations");
                body_xml.push_str(&format!(r#"<text:p text:style-name="{style}">"#));
                write_odt_inlines(inlines, &mut body_xml);
                body_xml.push_str("</text:p>\n");
            }
            Block::CodeBlock { code, .. } | Block::MathBlock(code) => {
                let style = take_break_style(&mut pending_break, &mut break_styles, "Preformatted");
                for line in code.lines() {
                    body_xml.push_str(&format!(
                        r#"<text:p text:style-name="{style}">{}</text:p>"#,
                        xml_escape(line)
                    ));
                    body_xml.push('\n');
                }
            }
            Block::List { ordered, items } => {
                let list_style = if *ordered { "L2" } else { "L1" };
                if let Some((mp, start)) = pending_break.take() {
                    let sname = register_break_style(&mut break_styles, mp, start);
                    body_xml.push_str(&format!(r#"<text:p text:style-name="{sname}"/>"#));
                    body_xml.push('\n');
                }
                body_xml.push_str(&format!(r#"<text:list text:style-name="{list_style}">"#));
                for item in items {
                    body_xml.push_str("<text:list-item><text:p text:style-name=\"Standard\">");
                    write_odt_inlines(item, &mut body_xml);
                    body_xml.push_str("</text:p></text:list-item>");
                }
                body_xml.push_str("</text:list>\n");
            }
            Block::Table(table) => {
                if let Some((mp, start)) = pending_break.take() {
                    let sname = register_break_style(&mut break_styles, mp, start);
                    body_xml.push_str(&format!(r#"<text:p text:style-name="{sname}"/>"#));
                    body_xml.push('\n');
                }
                tbl_counter += 1;
                body_xml.push_str(&format!(
                    r#"<table:table table:name="Table{tbl_counter}" table:style-name="TableBooktabs">"#
                ));
                for _ in 0..table.headers.len().max(1) {
                    body_xml.push_str("<table:table-column/>");
                }
                body_xml.push_str("<table:table-header-rows><table:table-row>");
                for h in &table.headers {
                    body_xml.push_str(&format!(
                        r#"<table:table-cell office:value-type="string"><text:p text:style-name="TableHeading">{}</text:p></table:table-cell>"#,
                        xml_escape(h)
                    ));
                }
                body_xml.push_str("</table:table-row></table:table-header-rows>");
                for row in &table.rows {
                    body_xml.push_str("<table:table-row>");
                    for c in row {
                        body_xml.push_str(&format!(
                            r#"<table:table-cell office:value-type="string"><text:p text:style-name="TableContents">{}</text:p></table:table-cell>"#,
                            xml_escape(c)
                        ));
                    }
                    body_xml.push_str("</table:table-row>");
                }
                body_xml.push_str("</table:table>\n");
            }
            Block::HorizontalRule => {
                body_xml.push_str("<text:p text:style-name=\"Standard\">---</text:p>\n");
            }
            Block::Image { alt, .. } => {
                body_xml.push_str(&format!(
                    "<text:p text:style-name=\"Standard\">[Figure: {}]</text:p>\n",
                    xml_escape(alt)
                ));
            }
        }
    }

    let content_xml = build_content_xml(&break_styles, &body_xml);
    let styles_xml = build_styles_xml();
    let meta_xml = build_meta_xml(&doc.title, &doc.author);

    let mut zip = ZipWriter::new();
    // ODF 1.2 Mandate: Entry 0 MUST be `mimetype` stored uncompressed (`ZIP_STORED`).
    zip.add_stored("mimetype", ODT_MIMETYPE)?;
    zip.add_deflated("META-INF/manifest.xml", MANIFEST_XML.as_bytes())?;
    zip.add_deflated("meta.xml", meta_xml.as_bytes())?;
    zip.add_deflated("styles.xml", styles_xml.as_bytes())?;
    zip.add_deflated("content.xml", content_xml.as_bytes())?;
    zip.finish()
}

/// Atomically writes a `.odt` file to `out_path`.
pub fn write_odt_file(doc: &Document, out_path: &Path) -> Result<()> {
    let bytes = export_odt_bytes(doc)?;
    atomic_write_bytes(out_path, &bytes)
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
    pending: &mut Option<(String, Option<u32>)>,
    break_styles: &mut Vec<OdtSectionBreakStyle>,
    default_style: &str,
) -> String {
    if let Some((mp, start)) = pending.take() {
        register_break_style(break_styles, mp, start)
    } else {
        default_style.to_string()
    }
}

fn register_break_style(
    break_styles: &mut Vec<OdtSectionBreakStyle>,
    master_page_name: String,
    page_number_start: Option<u32>,
) -> String {
    let style_name = format!("P_SecBreak_{}", break_styles.len() + 1);
    break_styles.push(OdtSectionBreakStyle {
        style_name: style_name.clone(),
        master_page_name,
        page_number_start,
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
            Inline::Link { text, url } => out.push_str(&format!(
                r#"<text:a xlink:type="simple" xlink:href="{}">{}</text:a>"#,
                xml_escape(url),
                xml_escape(text)
            )),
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
    <style:style style:name="T_Ins" style:family="text"><style:text-properties style:text-underline-style="solid" fo:color="#0072b2"/></style:style>
    <style:style style:name="TableBooktabs" style:family="table"><style:table-properties table:align="margins"/></style:style>
"##,
    );
    for bs in break_styles {
        let pn_attr = bs
            .page_number_start
            .map(|n| format!(r#" style:page-number="{n}""#))
            .unwrap_or_default();
        auto.push_str(&format!(
            r#"    <style:style style:name="{}" style:family="paragraph" style:master-page-name="{}"><style:paragraph-properties fo:break-before="page"{pn_attr}/></style:style>"#,
            bs.style_name, bs.master_page_name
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
        ("Standard", "PM_P_Decimal", SectionOrientation::Portrait, PageNumberFormat::Decimal),
        ("MP_Portrait_Roman", "PM_P_Roman", SectionOrientation::Portrait, PageNumberFormat::LowerRoman),
        ("MP_Portrait_UpperRoman", "PM_P_URoman", SectionOrientation::Portrait, PageNumberFormat::UpperRoman),
        ("MP_Portrait_LowerAlph", "PM_P_LAlph", SectionOrientation::Portrait, PageNumberFormat::LowerLetter),
        ("MP_Portrait_UpperAlph", "PM_P_UAlph", SectionOrientation::Portrait, PageNumberFormat::UpperLetter),
        ("MP_Portrait_None", "PM_P_None", SectionOrientation::Portrait, PageNumberFormat::None),
        ("Landscape", "PM_L_Decimal", SectionOrientation::Landscape, PageNumberFormat::Decimal),
        ("MP_Landscape_Roman", "PM_L_Roman", SectionOrientation::Landscape, PageNumberFormat::LowerRoman),
        ("MP_Landscape_UpperRoman", "PM_L_URoman", SectionOrientation::Landscape, PageNumberFormat::UpperRoman),
        ("MP_Landscape_LowerAlph", "PM_L_LAlph", SectionOrientation::Landscape, PageNumberFormat::LowerLetter),
        ("MP_Landscape_UpperAlph", "PM_L_UAlph", SectionOrientation::Landscape, PageNumberFormat::UpperLetter),
        ("MP_Landscape_None", "PM_L_None", SectionOrientation::Landscape, PageNumberFormat::None),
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
    use heyho_core::zip::ZipReader;

    #[test]
    fn odt_has_stored_mimetype_and_section_page_numbering() {
        let md = "<!-- section:page-number roman start=1 -->\n\n# Preface\n\nFrontmatter.\n\n<!-- section:landscape page-number=arabic start=1 -->\n\n| A | B |\n|---|---|\n| 1 | 2 |\n";
        let bytes = markdown_to_odt_bytes(md).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        assert_eq!(zr.entries()[0].name, "mimetype");
        assert_eq!(zr.entries()[0].method, 0); // ZIP_STORED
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
        assert!(content.contains(r#"style:page-number="1""#));
        assert!(content.contains(r#"style:master-page-name="MP_Portrait_Roman""#));
        assert!(content.contains(r#"style:master-page-name="Landscape""#));

        let md2 = "<!-- section:page-number Roman start=14 -->\n\n# Part XIV\n\nText.\n";
        let b2 = markdown_to_odt_bytes(md2).unwrap();
        let zr2 = ZipReader::from_bytes(&b2).unwrap();
        let c2 = zr2.read_text("content.xml").unwrap();
        assert!(c2.contains(r#"style:page-number="14""#));
        assert!(c2.contains(r#"style:master-page-name="MP_Portrait_UpperRoman""#));
    }
}
