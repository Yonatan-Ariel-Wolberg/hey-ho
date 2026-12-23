//! Pure-Rust Native OOXML `.xlsx` Spreadsheet Exporter preserving live `<f>`
//! formulas, cached `<v>` values, and top-row freeze panes.

use crate::ir::{Block, CellValue, Sheet, Spreadsheet};
use crate::markdown::parse_markdown;
use heyho_core::error::Result;
use heyho_core::fs_safe::atomic_write_bytes;
use heyho_core::xml::xml_escape;
use heyho_core::zip::ZipWriter;
use std::collections::HashMap;
use std::path::Path;

/// Builds a [`Spreadsheet`] from Markdown tables (or raw CSV if no Markdown tables exist).
#[must_use]
pub fn spreadsheet_from_markdown_or_csv(input: &str) -> Spreadsheet {
    let doc = parse_markdown(input);
    let mut sheets = Vec::new();
    for (idx, block) in doc.blocks.iter().enumerate() {
        if let Block::Table(tbl) = block {
            let mut rows = Vec::new();
            rows.push(tbl.headers.iter().map(|h| parse_cell(h)).collect());
            for r in &tbl.rows {
                rows.push(r.iter().map(|c| parse_cell(c)).collect());
            }
            sheets.push(Sheet {
                name: format!("Table{}", idx + 1),
                rows,
                freeze_header_row: true,
            });
        }
    }
    if !sheets.is_empty() {
        return Spreadsheet { sheets };
    }

    // Fall back to CSV parsing
    let mut rows = Vec::new();
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cells: Vec<CellValue> = split_csv_line(trimmed)
            .into_iter()
            .map(|c| parse_cell(&c))
            .collect();
        rows.push(cells);
    }
    Spreadsheet {
        sheets: vec![Sheet {
            name: "Sheet1".to_string(),
            rows,
            freeze_header_row: true,
        }],
    }
}

/// Parses a single string cell into a typed [`CellValue`] (recognizing `=...` formulas,
/// numbers, booleans, and text).
#[must_use]
pub fn parse_cell(raw: &str) -> CellValue {
    let t = raw.trim();
    if t.is_empty() {
        return CellValue::Empty;
    }
    if let Some(expr) = t.strip_prefix('=') {
        return CellValue::Formula {
            expr: expr.trim().to_string(),
            cached: None,
        };
    }
    if t.eq_ignore_ascii_case("true") {
        return CellValue::Bool(true);
    }
    if t.eq_ignore_ascii_case("false") {
        return CellValue::Bool(false);
    }
    if let Ok(n) = t.parse::<f64>() {
        if n.is_finite() {
            return CellValue::Number(n);
        }
    }
    CellValue::Text(t.to_string())
}

/// Exports a [`Spreadsheet`] to valid native SpreadsheetML `.xlsx` bytes.
pub fn export_xlsx_bytes(book: &Spreadsheet) -> Result<Vec<u8>> {
    let default_sheets = vec![Sheet {
        name: "Sheet1".to_string(),
        rows: Vec::new(),
        freeze_header_row: true,
    }];
    let sheets = if book.sheets.is_empty() {
        &default_sheets
    } else {
        &book.sheets
    };

    let mut shared_strings: Vec<String> = Vec::new();
    let mut ss_index: HashMap<String, usize> = HashMap::new();
    let mut intern = |s: &str| -> usize {
        if let Some(&idx) = ss_index.get(s) {
            idx
        } else {
            let idx = shared_strings.len();
            shared_strings.push(s.to_string());
            ss_index.insert(s.to_string(), idx);
            idx
        }
    };

    let mut sheet_xmls = Vec::with_capacity(sheets.len());
    for sheet in sheets {
        sheet_xmls.push(build_sheet_xml(sheet, &mut intern));
    }

    let mut zip = ZipWriter::new();
    zip.add_deflated(
        "[Content_Types].xml",
        build_content_types(sheets.len()).as_bytes(),
    )?;
    zip.add_deflated("_rels/.rels", ROOT_RELS.as_bytes())?;
    zip.add_deflated("xl/workbook.xml", build_workbook_xml(sheets).as_bytes())?;
    zip.add_deflated(
        "xl/_rels/workbook.xml.rels",
        build_workbook_rels(sheets.len()).as_bytes(),
    )?;
    zip.add_deflated("xl/styles.xml", STYLES_XML.as_bytes())?;
    zip.add_deflated(
        "xl/sharedStrings.xml",
        build_shared_strings_xml(&shared_strings).as_bytes(),
    )?;
    for (idx, xml) in sheet_xmls.iter().enumerate() {
        zip.add_deflated(&format!("xl/worksheets/sheet{}.xml", idx + 1), xml.as_bytes())?;
    }
    zip.finish()
}

/// Atomically writes a `.xlsx` workbook to `out_path`.
pub fn write_xlsx_file(book: &Spreadsheet, out_path: &Path) -> Result<()> {
    let bytes = export_xlsx_bytes(book)?;
    atomic_write_bytes(out_path, &bytes)
}

fn build_sheet_xml<F>(sheet: &Sheet, intern: &mut F) -> String
where
    F: FnMut(&str) -> usize,
{
    let mut rows_xml = String::new();
    for (r_idx, row) in sheet.rows.iter().enumerate() {
        let r_num = r_idx + 1;
        rows_xml.push_str(&format!(r#"    <row r="{r_num}">"#));
        for (c_idx, cell) in row.iter().enumerate() {
            let col_ref = format!("{}{r_num}", col_index_to_letters(c_idx));
            let style_attr = if r_idx == 0 { r#" s="1""# } else { "" };
            match cell {
                CellValue::Empty => {}
                CellValue::Text(s) => {
                    let si = intern(s);
                    rows_xml.push_str(&format!(
                        r#"<c r="{col_ref}" t="s"{style_attr}><v>{si}</v></c>"#
                    ));
                }
                CellValue::Number(n) => {
                    rows_xml.push_str(&format!(
                        r#"<c r="{col_ref}"{style_attr}><v>{n}</v></c>"#
                    ));
                }
                CellValue::Bool(b) => {
                    let v = if *b { 1 } else { 0 };
                    rows_xml.push_str(&format!(
                        r#"<c r="{col_ref}" t="b"{style_attr}><v>{v}</v></c>"#
                    ));
                }
                CellValue::Formula { expr, cached } => {
                    let computed = cached.or_else(|| evaluate_basic_formula(expr, &sheet.rows));
                    let v_tag = computed.map(|v| format!("<v>{v}</v>")).unwrap_or_default();
                    rows_xml.push_str(&format!(
                        r#"<c r="{col_ref}"{style_attr}><f>{}</f>{v_tag}</c>"#,
                        xml_escape(expr)
                    ));
                }
            }
        }
        rows_xml.push_str("</row>\n");
    }

    let freeze_xml = if sheet.freeze_header_row {
        r#"<sheetViews><sheetView tabSelected="1" workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>"#
    } else {
        r#"<sheetViews><sheetView tabSelected="1" workbookViewId="0"/></sheetViews>"#
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  {freeze_xml}
  <sheetData>
{rows_xml}  </sheetData>
</worksheet>
"#
    )
}

/// Evaluates basic aggregate Excel formulas (`SUM`, `AVERAGE`, `MIN`, `MAX`, `COUNT`)
/// over A1:B5 ranges to populate cached `<v>` values alongside live `<f>` formulas.
fn evaluate_basic_formula(expr: &str, rows: &[Vec<CellValue>]) -> Option<f64> {
    let trimmed = expr.trim();
    let open = trimmed.find('(')?;
    let close = trimmed.rfind(')')?;
    let func = trimmed[..open].trim().to_ascii_uppercase();
    let arg = trimmed[open + 1..close].trim();
    let (start_ref, end_ref) = arg.split_once(':')?;
    let (c1, r1) = parse_a1(start_ref)?;
    let (c2, r2) = parse_a1(end_ref)?;

    let mut nums = Vec::new();
    for r in r1.min(r2)..=r1.max(r2) {
        if let Some(row) = rows.get(r) {
            for c in c1.min(c2)..=c1.max(c2) {
                if let Some(CellValue::Number(v)) = row.get(c) {
                    nums.push(*v);
                }
            }
        }
    }
    if nums.is_empty() {
        return None;
    }
    match func.as_str() {
        "SUM" => Some(nums.iter().sum()),
        "AVERAGE" => Some(nums.iter().sum::<f64>() / nums.len() as f64),
        "MIN" => nums.into_iter().reduce(f64::min),
        "MAX" => nums.into_iter().reduce(f64::max),
        "COUNT" => Some(nums.len() as f64),
        _ => None,
    }
}

fn parse_a1(cell_ref: &str) -> Option<(usize, usize)> {
    let s = cell_ref.trim().replace('$', "");
    let letters: String = s.chars().take_while(char::is_ascii_alphabetic).collect();
    let digits: String = s.chars().skip(letters.len()).collect();
    if letters.is_empty() || digits.is_empty() {
        return None;
    }
    let mut col = 0usize;
    for ch in letters.to_ascii_uppercase().bytes() {
        col = col * 26 + usize::from(ch - b'A' + 1);
    }
    let row = digits.parse::<usize>().ok()?;
    if row == 0 || col == 0 {
        return None;
    }
    Some((col - 1, row - 1))
}

fn col_index_to_letters(mut idx: usize) -> String {
    let mut out = Vec::new();
    loop {
        out.push((b'A' + (idx % 26) as u8) as char);
        if idx < 26 {
            break;
        }
        idx = idx / 26 - 1;
    }
    out.into_iter().rev().collect()
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut cells = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => cells.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    cells.push(cur);
    cells
}

fn build_content_types(sheet_count: usize) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
  <Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>
"#,
    );
    for n in 1..=sheet_count {
        xml.push_str(&format!(
            r#"  <Override PartName="/xl/worksheets/sheet{n}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#
        ));
        xml.push('\n');
    }
    xml.push_str("</Types>\n");
    xml
}

fn build_workbook_xml(sheets: &[Sheet]) -> String {
    let mut entries = String::new();
    for (idx, sheet) in sheets.iter().enumerate() {
        let n = idx + 1;
        let name = if sheet.name.is_empty() {
            format!("Sheet{n}")
        } else {
            sheet.name.chars().take(31).collect()
        };
        entries.push_str(&format!(
            r#"    <sheet name="{}" sheetId="{n}" r:id="rIdSheet{n}"/>"#,
            xml_escape(&name)
        ));
        entries.push('\n');
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets>
{entries}  </sheets>
</workbook>
"#
    )
}

fn build_workbook_rels(sheet_count: usize) -> String {
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rIdStyles" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
  <Relationship Id="rIdSharedStrings" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>
"#,
    );
    for n in 1..=sheet_count {
        xml.push_str(&format!(
            r#"  <Relationship Id="rIdSheet{n}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{n}.xml"/>"#
        ));
        xml.push('\n');
    }
    xml.push_str("</Relationships>\n");
    xml
}

fn build_shared_strings_xml(strings: &[String]) -> String {
    let mut xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="{}" uniqueCount="{}">
"#,
        strings.len(),
        strings.len()
    );
    for s in strings {
        xml.push_str(&format!("  <si><t>{}</t></si>\n", xml_escape(s)));
    }
    xml.push_str("</sst>\n");
    xml
}

const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>
"#;

const STYLES_XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <fonts count="2">
    <font><sz val="11"/><name val="Calibri"/></font>
    <font><b/><sz val="11"/><name val="Calibri"/></font>
  </fonts>
  <fills count="1"><fill><patternFill patternType="none"/></fill></fills>
  <borders count="1"><border/></borders>
  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
  <cellXfs count="2">
    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>
    <xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/>
  </cellXfs>
</styleSheet>
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use heyho_core::xml::validate_well_formed_xml;
    use heyho_core::zip::ZipReader;

    #[test]
    fn xlsx_preserves_live_formulas_cached_values_and_freeze_panes() {
        let csv = "Item,Score\nA,10\nB,20\nTotal,=SUM(B2:B3)\n";
        let book = spreadsheet_from_markdown_or_csv(csv);
        let bytes = export_xlsx_bytes(&book).unwrap();
        let zr = ZipReader::from_bytes(&bytes).unwrap();
        let sheet1 = zr.read_text("xl/worksheets/sheet1.xml").unwrap();
        validate_well_formed_xml(&sheet1).unwrap();
        assert!(sheet1.contains(r#"state="frozen""#));
        assert!(sheet1.contains("<f>SUM(B2:B3)</f><v>30</v>"));
    }
}
