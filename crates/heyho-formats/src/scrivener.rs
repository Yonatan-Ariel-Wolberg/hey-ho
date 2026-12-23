//! Pure-Rust Scrivener 3 `.scriv` package (`.scrivx` + `Files/Data/<UUID>/content.rtf`)
//! Importer & Exporter with hardened RTF <-> Markdown conversion.
//!
//! Hardening:
//! - Proper signed 16-bit `\uN?` UTF-16 encoding (including surrogate pairs for emoji/astral chars).
//! - Full Windows-1252 (`CP1252`) table for `\'80`..`\'9f` and raw non-ASCII bytes.
//! - Group-scoped `\ucN` skip count, `\plain` formatting reset, and non-clobbering nested
//!   `skip_group_depth` (so `{\fonttbl{\*\fname ...}}` never leaks stylesheet text).
//! - Bounded `<BinderItem>` `<Title>` extraction and binary-safe `fs::read` on `.rtf` files.

use crate::ir::{Block, Document, Inline};
use crate::markdown::parse_markdown;
use heyho_core::binder::{BinderProject, BinderSection};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write, safe_join};
use heyho_core::xml::{extract_attr, xml_escape, xml_unescape};
use std::fs;
use std::path::Path;

/// One document recovered from a Scrivener 3 `.scriv` package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScrivDocument {
    pub uuid: String,
    pub title: String,
    pub markdown: String,
}

/// Converts Markdown to clean RTF 1.x preserving headings, bold, italic, and paragraphs.
#[must_use]
pub fn markdown_to_rtf(md: &str) -> String {
    let doc = parse_markdown(md);
    let mut rtf = String::from(
        r"{\rtf1\ansi\ansicpg1252\deff0{\fonttbl{\f0\fnil\fcharset0 Georgia;}{\f1\fmodern\fcharset0 Courier New;}}\f0\fs24 ",
    );
    for block in &doc.blocks {
        match block {
            Block::Heading { level, inlines } => {
                let sz = match level {
                    1 => 36,
                    2 => 30,
                    _ => 26,
                };
                rtf.push_str(&format!(r"{{\b\fs{sz} "));
                write_rtf_inlines(inlines, &mut rtf);
                rtf.push_str(r"}\par ");
            }
            Block::Paragraph(inlines) | Block::BlockQuote(inlines) => {
                write_rtf_inlines(inlines, &mut rtf);
                rtf.push_str(r"\par ");
            }
            Block::List { items, .. } => {
                for item in items {
                    rtf.push_str("- ");
                    write_rtf_inlines(item, &mut rtf);
                    rtf.push_str(r"\par ");
                }
            }
            Block::CodeBlock { code, .. } | Block::MathBlock(code) => {
                rtf.push_str(r"{\f1 ");
                rtf.push_str(&rtf_escape(code));
                rtf.push_str(r"}\par ");
            }
            Block::Table(tbl) => {
                rtf.push_str(&rtf_escape(&tbl.headers.join(" | ")));
                rtf.push_str(r"\par ");
                for row in &tbl.rows {
                    rtf.push_str(&rtf_escape(&row.join(" | ")));
                    rtf.push_str(r"\par ");
                }
            }
            Block::HorizontalRule => rtf.push_str(r"---\par "),
            Block::Image { alt, .. } => {
                rtf.push_str(&rtf_escape(&format!("[Figure: {alt}]")));
                rtf.push_str(r"\par ");
            }
            Block::SectionBreak(_) | Block::TocField(_) => {}
        }
    }
    rtf.push('}');
    rtf
}

/// Converts RTF text back into clean Markdown, recovering paragraphs, bold, italic, and Unicode escapes.
#[must_use]
pub fn rtf_to_markdown(rtf: &str) -> String {
    rtf_bytes_to_markdown(rtf.as_bytes())
}

/// Converts raw RTF bytes (UTF-8 or legacy Windows-1252 / CP1252) cleanly into Markdown.
#[must_use]
pub fn rtf_bytes_to_markdown(bytes: &[u8]) -> String {
    let mut i = 0usize;
    let mut out = String::new();
    let mut skip_group_depth: Option<usize> = None;
    let mut depth = 0usize;
    let mut bold_stack: Vec<bool> = vec![false];
    let mut italic_stack: Vec<bool> = vec![false];
    let mut uc_stack: Vec<usize> = vec![1];
    let mut bold_open = false;
    let mut italic_open = false;
    let mut pending_high_surrogate: Option<u16> = None;

    let flush_surrogate = |pending: &mut Option<u16>, out: &mut String| {
        if pending.take().is_some() {
            out.push('\u{FFFD}');
        }
    };

    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b'{' => {
                depth += 1;
                bold_stack.push(*bold_stack.last().unwrap_or(&false));
                italic_stack.push(*italic_stack.last().unwrap_or(&false));
                uc_stack.push(*uc_stack.last().unwrap_or(&1));
                i += 1;
            }
            b'}' => {
                flush_surrogate(&mut pending_high_surrogate, &mut out);
                if let Some(sd) = skip_group_depth {
                    if depth == sd {
                        skip_group_depth = None;
                    }
                }
                if bold_stack.len() > 1 {
                    bold_stack.pop();
                }
                if italic_stack.len() > 1 {
                    italic_stack.pop();
                }
                if uc_stack.len() > 1 {
                    uc_stack.pop();
                }
                let want_b = *bold_stack.last().unwrap_or(&false);
                let want_i = *italic_stack.last().unwrap_or(&false);
                if italic_open && !want_i {
                    out.push('*');
                    italic_open = false;
                }
                if bold_open && !want_b {
                    out.push_str("**");
                    bold_open = false;
                }
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'\\' => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                let esc = bytes[i];
                if esc == b'\\' || esc == b'{' || esc == b'}' {
                    flush_surrogate(&mut pending_high_surrogate, &mut out);
                    if skip_group_depth.is_none() {
                        out.push(esc as char);
                    }
                    i += 1;
                    continue;
                }
                if esc == b'~' {
                    flush_surrogate(&mut pending_high_surrogate, &mut out);
                    if skip_group_depth.is_none() {
                        out.push('\u{00A0}');
                    }
                    i += 1;
                    continue;
                }
                if esc == b'\'' && i + 2 < bytes.len() {
                    flush_surrogate(&mut pending_high_surrogate, &mut out);
                    let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("20");
                    if skip_group_depth.is_none() {
                        if let Ok(code) = u8::from_str_radix(hex, 16) {
                            out.push(cp1252_to_char(code));
                        }
                    }
                    i += 3;
                    continue;
                }
                if esc == b'*' {
                    // Only enter skip mode if not ALREADY inside an outer skipped group!
                    if skip_group_depth.is_none() {
                        skip_group_depth = Some(depth);
                    }
                    i += 1;
                    continue;
                }
                if esc == b'\n' || esc == b'\r' {
                    flush_surrogate(&mut pending_high_surrogate, &mut out);
                    if skip_group_depth.is_none() {
                        out.push_str("\n\n");
                    }
                    i += 1;
                    continue;
                }
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                    i += 1;
                }
                let word = std::str::from_utf8(&bytes[start..i]).unwrap_or("");
                let mut sign = 1i32;
                if i < bytes.len() && bytes[i] == b'-' {
                    sign = -1;
                    i += 1;
                }
                let num_start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                let param: Option<i32> = if i > num_start {
                    std::str::from_utf8(&bytes[num_start..i])
                        .ok()
                        .and_then(|s| s.parse::<i32>().ok())
                        .map(|n| n.saturating_mul(sign))
                } else {
                    None
                };
                if i < bytes.len() && bytes[i] == b' ' {
                    i += 1;
                }

                if matches!(
                    word,
                    "fonttbl"
                        | "colortbl"
                        | "stylesheet"
                        | "info"
                        | "header"
                        | "footer"
                        | "pict"
                        | "listtable"
                        | "listoverridetable"
                ) {
                    if skip_group_depth.is_none() {
                        skip_group_depth = Some(depth);
                    }
                    continue;
                }
                if skip_group_depth.is_some() {
                    continue;
                }
                if word != "u" {
                    flush_surrogate(&mut pending_high_surrogate, &mut out);
                }
                match word {
                    "uc" => {
                        if let Some(n) = param {
                            if let Some(top) = uc_stack.last_mut() {
                                *top = n.clamp(0, 16) as usize;
                            }
                        }
                    }
                    "plain" => {
                        if let Some(top) = bold_stack.last_mut() {
                            *top = false;
                        }
                        if let Some(top) = italic_stack.last_mut() {
                            *top = false;
                        }
                        if italic_open {
                            out.push('*');
                            italic_open = false;
                        }
                        if bold_open {
                            out.push_str("**");
                            bold_open = false;
                        }
                    }
                    "par" | "line" => {
                        if italic_open {
                            out.push('*');
                            italic_open = false;
                        }
                        if bold_open {
                            out.push_str("**");
                            bold_open = false;
                        }
                        out.push_str("\n\n");
                    }
                    "tab" => out.push('\t'),
                    "emdash" => out.push('—'),
                    "endash" => out.push('–'),
                    "lquote" => out.push('‘'),
                    "rquote" => out.push('’'),
                    "ldblquote" => out.push('“'),
                    "rdblquote" => out.push('”'),
                    "b" => {
                        let on = param.unwrap_or(1) != 0;
                        if let Some(top) = bold_stack.last_mut() {
                            *top = on;
                        }
                        if on && !bold_open {
                            out.push_str("**");
                            bold_open = true;
                        } else if !on && bold_open {
                            out.push_str("**");
                            bold_open = false;
                        }
                    }
                    "i" => {
                        let on = param.unwrap_or(1) != 0;
                        if let Some(top) = italic_stack.last_mut() {
                            *top = on;
                        }
                        if on && !italic_open {
                            out.push('*');
                            italic_open = true;
                        } else if !on && italic_open {
                            out.push('*');
                            italic_open = false;
                        }
                    }
                    "u" => {
                        if let Some(code) = param {
                            let unit = if code < 0 {
                                (code + 65_536) as u32
                            } else {
                                code as u32
                            };
                            if (0xD800..=0xDBFF).contains(&unit) {
                                flush_surrogate(&mut pending_high_surrogate, &mut out);
                                pending_high_surrogate = Some(unit as u16);
                            } else if (0xDC00..=0xDFFF).contains(&unit) {
                                if let Some(hi) = pending_high_surrogate.take() {
                                    let pair = [hi, unit as u16];
                                    if let Some(Ok(ch)) = char::decode_utf16(pair).next() {
                                        out.push(ch);
                                    }
                                }
                            } else {
                                flush_surrogate(&mut pending_high_surrogate, &mut out);
                                if let Some(ch) = char::from_u32(unit) {
                                    out.push(ch);
                                }
                            }
                            let skip_count = *uc_stack.last().unwrap_or(&1);
                            for _ in 0..skip_count {
                                if i >= bytes.len() {
                                    break;
                                }
                                if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'\''
                                {
                                    i += 4;
                                } else if bytes[i] != b'{' && bytes[i] != b'}' {
                                    i += 1;
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            b'\r' | b'\n' => i += 1,
            other => {
                flush_surrogate(&mut pending_high_surrogate, &mut out);
                if skip_group_depth.is_none() {
                    out.push(cp1252_to_char(other));
                }
                i += 1;
            }
        }
    }

    flush_surrogate(&mut pending_high_surrogate, &mut out);
    if italic_open {
        out.push('*');
    }
    if bold_open {
        out.push_str("**");
    }

    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// Decodes a single Windows-1252 (CP1252) byte cleanly to its Unicode scalar value.
fn cp1252_to_char(b: u8) -> char {
    match b {
        0x80 => '\u{20AC}',
        0x82 => '\u{201A}',
        0x83 => '\u{0192}',
        0x84 => '\u{201E}',
        0x85 => '\u{2026}',
        0x86 => '\u{2020}',
        0x87 => '\u{2021}',
        0x88 => '\u{02C6}',
        0x89 => '\u{2030}',
        0x8A => '\u{0160}',
        0x8B => '\u{2039}',
        0x8C => '\u{0152}',
        0x8E => '\u{017D}',
        0x91 => '\u{2018}',
        0x92 => '\u{2019}',
        0x93 => '\u{201C}',
        0x94 => '\u{201D}',
        0x95 => '\u{2022}',
        0x96 => '\u{2013}',
        0x97 => '\u{2014}',
        0x98 => '\u{02DC}',
        0x99 => '\u{2122}',
        0x9A => '\u{0161}',
        0x9B => '\u{203A}',
        0x9C => '\u{0153}',
        0x9E => '\u{017E}',
        0x9F => '\u{0178}',
        0x81 | 0x8D | 0x8F | 0x90 | 0x9D => ' ',
        other => other as char,
    }
}

/// Exports a single Markdown [`Document`] into a Scrivener 3 `.scriv` package directory.
pub fn export_document_to_scriv(doc: &Document, scriv_dir: &Path) -> Result<()> {
    let md = crate::markdown::render_markdown(doc);
    let items = vec![ScrivDocument {
        uuid: "11111111-1111-4111-8111-111111111111".to_string(),
        title: if doc.title.is_empty() {
            "Draft".to_string()
        } else {
            doc.title.clone()
        },
        markdown: md,
    }];
    export_items_to_scriv(&doc.title, &items, scriv_dir)
}

/// Exports a multi-file [`BinderProject`] into a Scrivener 3 `.scriv` package directory.
pub fn export_binder_to_scriv(project: &BinderProject, scriv_dir: &Path) -> Result<()> {
    let mut items = Vec::new();
    for (idx, item) in project.items.iter().enumerate() {
        if item.section == BinderSection::Trash {
            continue;
        }
        let content = project.read_item(&item.id)?;
        items.push(ScrivDocument {
            uuid: format!("{:08X}-0000-4000-8000-00000000{:04X}", idx + 1, idx + 1),
            title: item.title.clone(),
            markdown: content,
        });
    }
    export_items_to_scriv(&project.title, &items, scriv_dir)
}

/// Writes `.scrivx` and `Files/Data/<UUID>/content.rtf` inside `scriv_dir`.
pub fn export_items_to_scriv(
    project_title: &str,
    items: &[ScrivDocument],
    scriv_dir: &Path,
) -> Result<()> {
    fs::create_dir_all(scriv_dir.join("Files/Data"))?;
    let stem = scriv_dir
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "project".to_string());

    let mut children_xml = String::new();
    for item in items {
        let rtf = markdown_to_rtf(&item.markdown);
        let rel = format!("Files/Data/{}/content.rtf", item.uuid);
        let target = safe_join(scriv_dir, &rel)?;
        atomic_write(&target, &rtf)?;
        children_xml.push_str(&format!(
            r#"        <BinderItem UUID="{}" Type="Text"><Title>{}</Title></BinderItem>"#,
            xml_escape(&item.uuid),
            xml_escape(&item.title)
        ));
        children_xml.push('\n');
    }

    let scrivx = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ScrivenerProject Identifier="HEYHO-SCRIV-3" Version="2.0" Creator="Hey-Ho">
  <Binder>
    <BinderItem UUID="DRAFT-FOLDER" Type="DraftFolder">
      <Title>{}</Title>
      <Children>
{children_xml}      </Children>
    </BinderItem>
    <BinderItem UUID="RESEARCH-FOLDER" Type="ResearchFolder"><Title>Research</Title></BinderItem>
    <BinderItem UUID="TRASH-FOLDER" Type="TrashFolder"><Title>Trash</Title></BinderItem>
  </Binder>
</ScrivenerProject>
"#,
        xml_escape(project_title)
    );

    let scrivx_path = safe_join(scriv_dir, format!("{stem}.scrivx"))?;
    atomic_write(&scrivx_path, &scrivx)
}

/// Imports a Scrivener 3 `.scriv` package directory into [`ScrivDocument`] records.
pub fn import_scriv(scriv_dir: &Path) -> Result<Vec<ScrivDocument>> {
    let mut scrivx_path = None;
    for entry in fs::read_dir(scriv_dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("scrivx") {
            scrivx_path = Some(path);
            break;
        }
    }
    let scrivx_path = scrivx_path.ok_or_else(|| {
        HeyHoError::NotFound("no .scrivx manifest found in .scriv package".into())
    })?;
    let xml = fs::read_to_string(&scrivx_path)?;

    let mut docs = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<BinderItem ") {
        let start = pos + rel;
        let Some(gt) = xml[start..].find('>') else {
            break;
        };
        let open_tag = &xml[start..start + gt + 1];
        let item_type = extract_attr(open_tag, "Type").unwrap_or_default();
        let uuid = extract_attr(open_tag, "UUID").unwrap_or_default();
        let body_start = start + gt + 1;
        // Bound `<Title>` search strictly to this `<BinderItem>` before `</BinderItem>` or `<Children>`
        let item_limit = xml[body_start..]
            .find("</BinderItem>")
            .into_iter()
            .chain(xml[body_start..].find("<Children>"))
            .min()
            .unwrap_or(xml.len() - body_start);
        let item_slice = &xml[body_start..body_start + item_limit];

        if item_type == "Text" && !uuid.is_empty() {
            let title = item_slice
                .find("<Title>")
                .and_then(|t_rel| {
                    let t_start = t_rel + "<Title>".len();
                    let t_end = item_slice[t_start..].find("</Title>")?;
                    Some(xml_unescape(&item_slice[t_start..t_start + t_end]))
                })
                .unwrap_or_else(|| uuid.clone());
            let rtf_rel = format!("Files/Data/{uuid}/content.rtf");
            let rtf_path = safe_join(scriv_dir, &rtf_rel)?;
            let markdown = if rtf_path.exists() {
                let raw_bytes = fs::read(&rtf_path)?;
                rtf_bytes_to_markdown(&raw_bytes)
            } else {
                String::new()
            };
            docs.push(ScrivDocument {
                uuid,
                title,
                markdown,
            });
        }
        pos = body_start;
    }

    Ok(docs)
}

fn write_rtf_inlines(inlines: &[Inline], out: &mut String) {
    for inl in inlines {
        match inl {
            Inline::Text(s) | Inline::CriticInsert(s) | Inline::CriticHighlight(s) => {
                out.push_str(&rtf_escape(s));
            }
            Inline::Bold(s) => {
                out.push_str(r"{\b ");
                out.push_str(&rtf_escape(s));
                out.push('}');
            }
            Inline::Italic(s) | Inline::Math(s) => {
                out.push_str(r"{\i ");
                out.push_str(&rtf_escape(s));
                out.push('}');
            }
            Inline::Code(s) => {
                out.push_str(r"{\f1 ");
                out.push_str(&rtf_escape(s));
                out.push('}');
            }
            Inline::Strike(s) | Inline::CriticDelete(s) => {
                out.push_str(r"{\strike ");
                out.push_str(&rtf_escape(s));
                out.push('}');
            }
            Inline::Link { text, .. } => out.push_str(&rtf_escape(text)),
            Inline::Citation(keys) => out.push_str(&rtf_escape(&format!("[{}]", keys.join("; ")))),
            Inline::CriticSub { new, .. } => out.push_str(&rtf_escape(new)),
            Inline::CriticComment(_) => {}
        }
    }
}

/// Encodes non-ASCII Unicode scalars as RTF 1.x signed 16-bit UTF-16 code units (`\uN?`).
fn rtf_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut u16_buf = [0u16; 2];
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '{' => out.push_str(r"\{"),
            '}' => out.push_str(r"\}"),
            '\n' => out.push_str(r"\line "),
            c if c.is_ascii() => out.push(c),
            c => {
                for unit in c.encode_utf16(&mut u16_buf) {
                    let signed = *unit as i16;
                    out.push_str(&format!(r"\u{signed}?"));
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn scriv_package_roundtrip_and_hardened_rtf_encoding() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "heyho_scriv_{}_{}.scriv",
            std::process::id(),
            nanos
        ));
        let doc = parse_markdown("# Scrivener Chapter\n\nHello **bold**, *italic*, Zané, —, and 🧬.");
        export_document_to_scriv(&doc, &dir).unwrap();

        let imported = import_scriv(&dir).unwrap();
        assert_eq!(imported.len(), 1);
        assert!(imported[0].markdown.contains("**bold**"));
        assert!(imported[0].markdown.contains("*italic*"));
        assert!(imported[0].markdown.contains("Zané"));
        assert!(imported[0].markdown.contains('🧬'));
        let _ = fs::remove_dir_all(&dir);

        // Nested skipped group {\fonttbl{\*\fname BadFont;}Georgia;} must NOT leak "Georgia;"
        let nested_rtf = br"{\rtf1\ansi{\fonttbl{\f0{\*\fname BadFont;}Georgia;}}Real \'93quoted\'94 text\plain  plain\par}";
        let md = rtf_bytes_to_markdown(nested_rtf);
        assert!(!md.contains("Georgia"));
        assert!(!md.contains("BadFont"));
        assert!(md.contains("“quoted”"));
        assert!(md.contains("Real"));
    }
}
