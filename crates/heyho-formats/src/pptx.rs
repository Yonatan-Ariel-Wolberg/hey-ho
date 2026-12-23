//! Pure-Rust Native OOXML `.pptx` Slide Deck Exporter (`---` slide splits +
//! speaker notes `notesSlide*.xml` + native `<a:tbl>` tables).

use crate::ir::{Block, Inline, Slide};
use crate::markdown::parse_markdown;
use heyho_core::error::Result;
use heyho_core::fs_safe::atomic_write_bytes;
use heyho_core::xml::xml_escape;
use heyho_core::zip::ZipWriter;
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
            Block::SectionBreak(_) => {}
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

/// Exports a slice of [`Slide`]s to valid native PresentationML `.pptx` bytes.
pub fn export_pptx_bytes(slides: &[Slide]) -> Result<Vec<u8>> {
    let mut zip = ZipWriter::new();
    let count = slides.len().max(1);

    zip.add_deflated(
        "[Content_Types].xml",
        build_content_types(count).as_bytes(),
    )?;
    zip.add_deflated("_rels/.rels", ROOT_RELS.as_bytes())?;
    zip.add_deflated("ppt/presentation.xml", build_presentation_xml(count).as_bytes())?;
    zip.add_deflated(
        "ppt/_rels/presentation.xml.rels",
        build_presentation_rels(count).as_bytes(),
    )?;
    zip.add_deflated("ppt/slideMasters/slideMaster1.xml", SLIDE_MASTER_XML.as_bytes())?;
    zip.add_deflated(
        "ppt/slideMasters/_rels/slideMaster1.xml.rels",
        SLIDE_MASTER_RELS.as_bytes(),
    )?;
    zip.add_deflated("ppt/slideLayouts/slideLayout1.xml", SLIDE_LAYOUT_XML.as_bytes())?;
    zip.add_deflated(
        "ppt/slideLayouts/_rels/slideLayout1.xml.rels",
        SLIDE_LAYOUT_RELS.as_bytes(),
    )?;
    zip.add_deflated("ppt/notesMasters/notesMaster1.xml", NOTES_MASTER_XML.as_bytes())?;
    zip.add_deflated(
        "ppt/notesMasters/_rels/notesMaster1.xml.rels",
        NOTES_MASTER_RELS.as_bytes(),
    )?;
    zip.add_deflated("ppt/theme/theme1.xml", THEME_XML.as_bytes())?;

    for (idx, slide) in slides.iter().enumerate() {
        let n = idx + 1;
        zip.add_deflated(
            &format!("ppt/slides/slide{n}.xml"),
            build_slide_xml(slide).as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/slides/_rels/slide{n}.xml.rels"),
            build_slide_rels(n).as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/notesSlides/notesSlide{n}.xml"),
            build_notes_slide_xml(&slide.notes).as_bytes(),
        )?;
        zip.add_deflated(
            &format!("ppt/notesSlides/_rels/notesSlide{n}.xml.rels"),
            build_notes_slide_rels(n).as_bytes(),
        )?;
    }

    zip.finish()
}

/// Atomically writes a `.pptx` file to `out_path`.
pub fn write_pptx_file(slides: &[Slide], out_path: &Path) -> Result<()> {
    let bytes = export_pptx_bytes(slides)?;
    atomic_write_bytes(out_path, &bytes)
}

fn build_slide_xml(slide: &Slide) -> String {
    let mut body_paras = String::new();
    for b in &slide.bullets {
        body_paras.push_str(&format!(
            r#"<a:p><a:pPr lvl="0"/><a:r><a:rPr lang="en-US" sz="2000"/><a:t>{}</a:t></a:r></a:p>"#,
            xml_escape(b)
        ));
    }
    if body_paras.is_empty() {
        body_paras.push_str("<a:p/>");
    }

    let mut tables_xml = String::new();
    for (ti, tbl) in slide.tables.iter().enumerate() {
        let cols = tbl.headers.len().max(1);
        let col_w = 10_000_000 / cols;
        let y_off = 2_400_000 + ti * 2_000_000;
        tables_xml.push_str(&format!(
            concat!(
                r#"<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="{id}" name="Table {tnum}"/><p:cNvGraphicFramePr/><p:nvPr/></p:nvGraphicFramePr>"#,
                r#"<p:xfrm><a:off x="914400" y="{y}"/><a:ext cx="10363200" cy="2200000"/></p:xfrm>"#,
                r#"<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/table"><a:tbl><a:tblPr firstRow="1" bandRow="1"/><a:tblGrid>"#
            ),
            id = 10 + ti,
            tnum = ti + 1,
            y = y_off
        ));
        for _ in 0..cols {
            tables_xml.push_str(&format!(r#"<a:gridCol w="{col_w}"/>"#));
        }
        tables_xml.push_str("</a:tblGrid>");
        tables_xml.push_str(r#"<a:tr h="370840">"#);
        for h in &tbl.headers {
            tables_xml.push_str(&format!(
                r#"<a:tc><a:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US" sz="1400" b="1"/><a:t>{}</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>"#,
                xml_escape(h)
            ));
        }
        tables_xml.push_str("</a:tr>");
        for row in &tbl.rows {
            tables_xml.push_str(r#"<a:tr h="340000">"#);
            for cell in row {
                tables_xml.push_str(&format!(
                    r#"<a:tc><a:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US" sz="1300"/><a:t>{}</a:t></a:r></a:p></a:txBody><a:tcPr/></a:tc>"#,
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
            r#"<p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:rPr lang="en-US" sz="3200" b="1"/><a:t>{title}</a:t></a:r></a:p></p:txBody></p:sp>"#,
            r#"<p:sp><p:nvSpPr><p:cNvPr id="3" name="Content"/><p:cNvSpPr/><p:nvPr><p:ph idx="1"/></p:nvPr></p:nvSpPr>"#,
            r#"<p:spPr><a:xfrm><a:off x="685800" y="1750000"/><a:ext cx="10820400" cy="4500000"/></a:xfrm></p:spPr>"#,
            r#"<p:txBody><a:bodyPr/><a:lstStyle/>{body}</p:txBody></p:sp>"#,
            "{tables}</p:spTree></p:cSld></p:sld>\n"
        ),
        title = xml_escape(&slide.title),
        body = body_paras,
        tables = tables_xml
    )
}

fn build_notes_slide_xml(notes: &str) -> String {
    format!(
        concat!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#,
            "\n",
            r#"<p:notes xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">"#,
            r#"<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/>"#,
            r#"<p:sp><p:nvSpPr><p:cNvPr id="2" name="Notes"/><p:cNvSpPr/><p:nvPr><p:ph type="body" idx="1"/></p:nvPr></p:nvSpPr>"#,
            r#"<p:spPr/><p:txBody><a:bodyPr/><a:lstStyle/><a:p><a:r><a:t>{}</a:t></a:r></a:p></p:txBody></p:sp>"#,
            r#"</p:spTree></p:cSld></p:notes>"#,
            "\n"
        ),
        xml_escape(notes)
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
    use heyho_core::zip::ZipReader;

    #[test]
    fn pptx_splits_slides_with_notes_and_tables() {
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
        assert!(s2.contains("<a:tbl>"));
        assert!(n1.contains("Welcome note."));
        assert!(n2.contains("Mention recall."));
    }
}
