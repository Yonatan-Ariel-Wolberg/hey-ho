//! **QuillBinder** — `.scriv` compatible binder package and hardened RTF codec.
//!
//! - **Crate / Layer:** `heyho-formats` (Document Interchange & Publishing Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; `safe_join` jailed package I/O and atomic writes; binary-safe CP1252/UTF-16 surrogate RTF decoding; non-clobbering nested `skip_group_depth`; bounded `<BinderItem>` `<Title>` extraction
//! - **Key Public APIs:** `ScrivDocument`, `markdown_to_rtf`, `rtf_to_markdown`, `rtf_bytes_to_markdown`, `export_document_to_scriv`, `export_binder_to_scriv`, `export_items_to_scriv`, `import_scriv`
//!
//! Imports and exports `.scriv` package directories (`.scrivx` manifest + `Files/Data/<UUID>/content.rtf`) and converts between Markdown and RTF 1.x with lossless signed 16-bit `\uN?` UTF-16 surrogate pairs and Windows-1252 byte mapping.

use crate::ir::{Block, Document, Inline};
use crate::markdown::parse_markdown;
use heyho_core::binder::{BinderProject, BinderSection};
use heyho_core::error::{HeyHoError, Result};
use heyho_core::fs_safe::{atomic_write, safe_join};
use heyho_core::xml::{extract_attr, xml_escape, xml_unescape};
use heyho_core::zip::{reject_xml_dtd_and_entities, validate_zip_entry_name, ZipReader};
use std::collections::HashMap;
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
    // Tracks the outermost skipped destination depth (`{\fonttbl...}`, `{\*\...}`); never overwritten
    // by nested `\*` groups so exiting an inner skipped group cannot leak outer metadata text.
    let mut skip_group_depth: Option<usize> = None;
    let mut depth = 0usize;
    // Group-scoped formatting and `\ucN` ANSI fallback-skip stacks inherit on `{` and pop on `}`.
    let mut bold_stack: Vec<bool> = vec![false];
    let mut italic_stack: Vec<bool> = vec![false];
    let mut uc_stack: Vec<usize> = vec![1];
    let mut bold_open = false;
    let mut italic_open = false;
    // Buffers a UTF-16 high surrogate (`0xD800..=0xDBFF`) until paired with a following low surrogate.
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
                            // RTF `\uN` encodes UTF-16 code units as signed 16-bit integers (`< 0` wraps via +65536);
                            // reassemble astral surrogate pairs and consume the group-scoped `\ucN` ANSI fallback bytes.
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

/// Decodes raw Scrivener scene bytes (RTF 1.x or plain UTF-8/CP1252 `.txt`) into Markdown.
fn decode_scriv_scene_bytes(raw: &[u8], prefer_rtf: bool) -> String {
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if prefer_rtf || trimmed.starts_with(b"{\\rtf") {
        rtf_bytes_to_markdown(raw)
    } else {
        let stripped = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
        let text = match std::str::from_utf8(stripped) {
            Ok(s) => s.to_string(),
            Err(_) => stripped.iter().map(|&b| cp1252_to_char(b)).collect(),
        };
        text.replace("\r\n", "\n").replace('\r', "\n")
    }
}

/// Resolves a multi-component relative path under `base` with `safe_join`, falling back to
/// ASCII case-insensitive directory matching on case-sensitive filesystems (Linux).
fn resolve_scriv_rel_file(base: &Path, rel: &str) -> Result<Option<std::path::PathBuf>> {
    let exact = safe_join(base, rel)?;
    if exact.is_file() {
        return Ok(Some(exact));
    }
    let mut cur = base.to_path_buf();
    for seg in rel.split('/') {
        if seg.is_empty() {
            continue;
        }
        let direct = cur.join(seg);
        if direct.exists() {
            cur = direct;
            continue;
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            return Ok(None);
        };
        let mut matched = None;
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(seg))
            {
                matched = Some(entry.path());
                break;
            }
        }
        let Some(next) = matched else {
            return Ok(None);
        };
        cur = next;
    }
    if cur.is_file() {
        let rel_resolved = cur
            .strip_prefix(base)
            .map_err(|_| HeyHoError::SecurityViolation("path escaped .scriv root".into()))?;
        let jailed = safe_join(base, rel_resolved)?;
        Ok(Some(jailed))
    } else {
        Ok(None)
    }
}

/// Decodes raw `.scrivx` XML bytes supporting UTF-16LE/BE BOM, UTF-8 (with optional BOM),
/// and Windows-1252 fallback (strictly after XXE/DTD rejection).
fn decode_scrivx_xml(raw_xml: &[u8]) -> String {
    if raw_xml.len() >= 2 && raw_xml[0] == 0xFF && raw_xml[1] == 0xFE {
        let units: Vec<u16> = raw_xml[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    if raw_xml.len() >= 2 && raw_xml[0] == 0xFE && raw_xml[1] == 0xFF {
        let units: Vec<u16> = raw_xml[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    let stripped = raw_xml.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw_xml);
    match std::str::from_utf8(stripped) {
        Ok(s) => s.to_string(),
        Err(_) => stripped.iter().map(|&b| cp1252_to_char(b)).collect(),
    }
}

/// Parses `<BinderItem>` records `(item_type, primary_id, alt_id, title)` from raw `.scrivx` XML
/// bytes after fail-closed XXE/DTD rejection, tolerating UTF-16/CP1252, multiline tags, dual
/// Scrivener 2/3 `UUID`+`ID` attributes, and skipping `TrashFolder` subtrees.
fn parse_scrivx_binder_items(
    raw_xml: &[u8],
    ctx: &str,
) -> Result<Vec<(String, String, Option<String>, String)>> {
    reject_xml_dtd_and_entities(raw_xml, ctx)?;
    let xml_full = decode_scrivx_xml(raw_xml);
    let xml = xml_full.strip_prefix('\u{FEFF}').unwrap_or(&xml_full);

    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut trash_depth: usize = 0;

    while pos < xml.len() {
        let next_open = xml[pos..].find("<BinderItem").and_then(|rel| {
            let after = pos + rel + "<BinderItem".len();
            let ch = xml[after..].chars().next()?;
            if ch.is_ascii_whitespace() || ch == '>' || ch == '/' {
                Some(pos + rel)
            } else {
                None
            }
        });
        let next_close = xml[pos..].find("</BinderItem>").map(|rel| pos + rel);

        match (next_open, next_close) {
            (None, None) => break,
            (Some(o), Some(c)) if c < o => {
                trash_depth = trash_depth.saturating_sub(1);
                pos = c + "</BinderItem>".len();
            }
            (None, Some(c)) => {
                trash_depth = trash_depth.saturating_sub(1);
                pos = c + "</BinderItem>".len();
            }
            (Some(start), _) => {
                let Some(gt) = xml[start..].find('>') else {
                    break;
                };
                let open_tag = &xml[start..start + gt + 1];
                let self_closing = open_tag.trim_end().ends_with("/>");
                let item_type = extract_attr(open_tag, "Type").unwrap_or_default();
                let is_trash = item_type.eq_ignore_ascii_case("TrashFolder");
                if trash_depth > 0 || is_trash {
                    if !self_closing {
                        trash_depth += 1;
                    }
                    pos = start + gt + 1;
                    continue;
                }
                // Support Scrivener 3 (`UUID="..."`), Scrivener 2 (`ID="..."`), and migrated
                // bundles that carry BOTH attributes simultaneously.
                let attr_uuid = extract_attr(open_tag, "UUID").filter(|s| !s.is_empty());
                let attr_id = extract_attr(open_tag, "ID").filter(|s| !s.is_empty());
                let (uuid, alt_id) = match (attr_uuid, attr_id) {
                    (Some(u), Some(i)) if !u.eq_ignore_ascii_case(&i) => (u, Some(i)),
                    (Some(u), _) => (u, None),
                    (None, Some(i)) => (i, None),
                    (None, None) => (String::new(), None),
                };
                let body_start = start + gt + 1;
                let item_limit = xml[body_start..]
                    .find("</BinderItem>")
                    .into_iter()
                    .chain(xml[body_start..].find("<Children>"))
                    .chain(xml[body_start..].find("<Children "))
                    .min()
                    .unwrap_or(xml.len() - body_start);
                let item_slice = &xml[body_start..body_start + item_limit];

                if !uuid.is_empty() {
                    let title = item_slice
                        .find("<Title>")
                        .and_then(|t_rel| {
                            let t_start = t_rel + "<Title>".len();
                            let t_end = item_slice[t_start..].find("</Title>")?;
                            Some(xml_unescape(&item_slice[t_start..t_start + t_end]))
                        })
                        .unwrap_or_else(|| uuid.clone());
                    out.push((item_type, uuid, alt_id, title));
                }
                pos = body_start;
            }
        }
    }
    Ok(out)
}

/// Imports a Scrivener 2/3 `.scriv` package directory — or a direct `.scrivx` manifest file
/// inside a `.scriv` package — into [`ScrivDocument`] records.
pub fn import_scriv(scriv_path: &Path) -> Result<Vec<ScrivDocument>> {
    let (scriv_dir, scrivx_path) = if scriv_path.is_file()
        && scriv_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("scrivx"))
    {
        let parent = scriv_path.parent().ok_or_else(|| {
            HeyHoError::InvalidFormat(".scrivx file has no parent directory".into())
        })?;
        let fname = scriv_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| HeyHoError::InvalidFormat("invalid .scrivx filename".into()))?;
        let verified = safe_join(parent, fname)?;
        (parent.to_path_buf(), verified)
    } else {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        for entry in fs::read_dir(scriv_path)? {
            let path = entry?.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("scrivx"))
            {
                candidates.push(path);
            }
        }
        candidates.sort();
        let folder_stem = scriv_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        let chosen = candidates
            .iter()
            .find(|p| {
                p.file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case(folder_stem))
            })
            .cloned()
            .or_else(|| candidates.into_iter().next())
            .ok_or_else(|| {
                HeyHoError::NotFound("no .scrivx manifest found in .scriv package".into())
            })?;
        (scriv_path.to_path_buf(), chosen)
    };
    let raw_xml = fs::read(&scrivx_path)?;
    let ctx = scrivx_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "project.scrivx".to_string());
    let items = parse_scrivx_binder_items(&raw_xml, &ctx)?;

    let mut docs = Vec::new();
    for (item_type, uuid, alt_id, title) in items {
        let is_text = item_type.eq_ignore_ascii_case("Text");
        let is_folder = item_type.eq_ignore_ascii_case("Folder");
        if !is_text && !is_folder {
            continue;
        }
        // Jail UUID/ID-derived scene lookups inside `scriv_dir`, supporting Scrivener 3
        // (`Files/Data/<UUID>/content.{rtf,txt,rtfd/TXT.rtf}`) and Scrivener 2 / Hey-Ho Web
        // (`Files/Docs/<ID>.{rtf,txt,rtfd/TXT.rtf}`).
        let mut id_keys = vec![uuid.as_str()];
        if let Some(ref alt) = alt_id {
            id_keys.push(alt.as_str());
        }
        let mut found_md: Option<String> = None;
        'id_search: for id_key in id_keys {
            let candidates = [
                (format!("Files/Data/{id_key}/content.rtf"), true),
                (format!("Files/Data/{id_key}/content.txt"), false),
                (format!("Files/Data/{id_key}/content.rtfd/TXT.rtf"), true),
                (format!("Files/Docs/{id_key}.rtf"), true),
                (format!("Files/Docs/{id_key}.txt"), false),
                (format!("Files/Docs/{id_key}.rtfd/TXT.rtf"), true),
            ];
            for (rel, prefer_rtf) in &candidates {
                if let Some(p) = resolve_scriv_rel_file(&scriv_dir, rel)? {
                    let raw_bytes = fs::read(&p)?;
                    found_md = Some(decode_scriv_scene_bytes(&raw_bytes, *prefer_rtf));
                    break 'id_search;
                }
            }
        }
        if is_text {
            docs.push(ScrivDocument {
                uuid,
                title,
                markdown: found_md.unwrap_or_default(),
            });
        } else if let Some(md) = found_md.filter(|m| !m.trim().is_empty()) {
            docs.push(ScrivDocument {
                uuid,
                title,
                markdown: md,
            });
        }
    }

    Ok(docs)
}

/// Imports a standalone `.scrivx` manifest from raw XML bytes (e.g., single-file browser upload
/// without sibling `Files/` RTF directories), recovering the binder outline and scene titles.
pub fn import_scrivx_manifest_bytes(xml_bytes: &[u8], ctx: &str) -> Result<Vec<ScrivDocument>> {
    let items = parse_scrivx_binder_items(xml_bytes, ctx)?;
    let mut docs: Vec<ScrivDocument> = items
        .iter()
        .filter(|(t, _, _, _)| t.eq_ignore_ascii_case("Text"))
        .map(|(_, uuid, _, title)| ScrivDocument {
            uuid: uuid.clone(),
            title: title.clone(),
            markdown: String::new(),
        })
        .collect();
    if docs.is_empty() {
        for (item_type, uuid, _, title) in items {
            if !item_type.eq_ignore_ascii_case("TrashFolder") {
                docs.push(ScrivDocument {
                    uuid,
                    title,
                    markdown: String::new(),
                });
            }
        }
    }
    Ok(docs)
}

/// Imports a Scrivener 2/3 package from an in-memory map of `(relative_path, bytes)` entries
/// (used by both zipped `.scriv.zip` uploads and browser `webkitdirectory` `.scriv` folder uploads).
pub fn import_scriv_from_files(files: &[(String, Vec<u8>)]) -> Result<Vec<ScrivDocument>> {
    let mut normalized: Vec<(String, &[u8])> = Vec::with_capacity(files.len());
    for (raw_path, data) in files {
        let cleaned = raw_path.replace('\\', "/");
        if cleaned.is_empty() || cleaned.ends_with('/') {
            continue;
        }
        validate_zip_entry_name(&cleaned)?;
        let mut trimmed = cleaned.as_str();
        while let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        }
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if low.starts_with("__macosx/") || low.contains("/__macosx/") {
            continue;
        }
        let base = trimmed.rsplit('/').next().unwrap_or(trimmed);
        if base.starts_with("._") {
            continue;
        }
        normalized.push((trimmed.to_string(), data.as_slice()));
    }

    // Locate the shallowest `.scrivx` manifest inside the uploaded bundle
    let mut scrivx_candidates: Vec<(usize, &str, &[u8])> = normalized
        .iter()
        .filter(|(p, _)| p.to_ascii_lowercase().ends_with(".scrivx"))
        .map(|(p, d)| (p.matches('/').count(), p.as_str(), *d))
        .collect();
    scrivx_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    let lookup: HashMap<String, &[u8]> = normalized
        .iter()
        .map(|(p, d)| (p.to_ascii_lowercase(), *d))
        .collect();

    if let Some((_, sx_path, sx_bytes)) = scrivx_candidates.first().copied() {
        let prefix = match sx_path.rfind('/') {
            Some(idx) => &sx_path[..=idx],
            None => "",
        };
        let prefix_low = prefix.to_ascii_lowercase();
        let ctx = sx_path.rsplit('/').next().unwrap_or("project.scrivx");
        let items = parse_scrivx_binder_items(sx_bytes, ctx)?;
        let mut docs = Vec::new();
        for (item_type, uuid, alt_id, title) in items {
            let is_text = item_type.eq_ignore_ascii_case("Text");
            let is_folder = item_type.eq_ignore_ascii_case("Folder");
            if !is_text && !is_folder {
                continue;
            }
            let mut id_lows = vec![uuid.to_ascii_lowercase()];
            if let Some(ref alt) = alt_id {
                id_lows.push(alt.to_ascii_lowercase());
            }
            let mut found_md: Option<String> = None;
            'id_loop: for id_low in &id_lows {
                let candidates = [
                    (
                        format!("{prefix_low}files/data/{id_low}/content.rtf"),
                        true,
                    ),
                    (
                        format!("{prefix_low}files/data/{id_low}/content.txt"),
                        false,
                    ),
                    (
                        format!("{prefix_low}files/data/{id_low}/content.rtfd/txt.rtf"),
                        true,
                    ),
                    (format!("{prefix_low}files/docs/{id_low}.rtf"), true),
                    (format!("{prefix_low}files/docs/{id_low}.txt"), false),
                    (
                        format!("{prefix_low}files/docs/{id_low}.rtfd/txt.rtf"),
                        true,
                    ),
                ];
                for (key, prefer_rtf) in &candidates {
                    if let Some(raw) = lookup.get(key) {
                        found_md = Some(decode_scriv_scene_bytes(raw, *prefer_rtf));
                        break 'id_loop;
                    }
                }
                // Suffix fallback when archive nesting differs from `.scrivx` parent directory
                let suffixes = [
                    (format!("/files/data/{id_low}/content.rtf"), true),
                    (format!("/files/data/{id_low}/content.txt"), false),
                    (
                        format!("/files/data/{id_low}/content.rtfd/txt.rtf"),
                        true,
                    ),
                    (format!("/files/docs/{id_low}.rtf"), true),
                    (format!("/files/docs/{id_low}.txt"), false),
                    (format!("/files/docs/{id_low}.rtfd/txt.rtf"), true),
                ];
                for (sfx, prefer_rtf) in &suffixes {
                    if let Some((_, raw)) = lookup.iter().find(|(k, _)| k.ends_with(sfx.as_str())) {
                        found_md = Some(decode_scriv_scene_bytes(raw, *prefer_rtf));
                        break 'id_loop;
                    }
                }
            }
            if is_text {
                docs.push(ScrivDocument {
                    uuid,
                    title,
                    markdown: found_md.unwrap_or_default(),
                });
            } else if let Some(md) = found_md.filter(|m| !m.trim().is_empty()) {
                docs.push(ScrivDocument {
                    uuid,
                    title,
                    markdown: md,
                });
            }
        }
        let has_any_body = docs.iter().any(|d| !d.markdown.trim().is_empty());
        let has_scene_files = normalized.iter().any(|(p, _)| {
            let l = p.to_ascii_lowercase();
            !l.contains("/snapshots/")
                && !l.contains("/quicklook/")
                && !l.contains("/settings/")
                && (l.ends_with(".rtf")
                    || (l.ends_with(".txt")
                        && (l.contains("files/data/") || l.contains("files/docs/"))))
        });
        if has_any_body || (!docs.is_empty() && !has_scene_files) {
            return Ok(docs);
        }
    }

    // Fallback when RTF/TXT scene files were uploaded without a `.scrivx` manifest
    let mut scene_entries: Vec<(&str, &[u8], bool)> = normalized
        .iter()
        .filter_map(|(p, d)| {
            let l = p.to_ascii_lowercase();
            if l.contains("/snapshots/") || l.contains("/quicklook/") || l.contains("/settings/") {
                return None;
            }
            if l.ends_with(".rtf") {
                Some((p.as_str(), *d, true))
            } else if l.ends_with(".txt")
                && (l.contains("files/data/") || l.contains("files/docs/"))
            {
                Some((p.as_str(), *d, false))
            } else {
                None
            }
        })
        .collect();
    scene_entries.sort_by(|a, b| a.0.cmp(b.0));
    if scene_entries.is_empty() {
        return Err(HeyHoError::NotFound(
            "no .scrivx manifest or .rtf/.txt scene documents found in Scrivener bundle".into(),
        ));
    }
    let mut docs = Vec::with_capacity(scene_entries.len());
    for (idx, (p, raw, prefer_rtf)) in scene_entries.into_iter().enumerate() {
        let stem = Path::new(p)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("Scene");
        docs.push(ScrivDocument {
            uuid: format!("scene-{idx}"),
            title: stem.to_string(),
            markdown: decode_scriv_scene_bytes(raw, prefer_rtf),
        });
    }
    Ok(docs)
}

/// Imports a zipped Scrivener 2/3 archive (`.scriv.zip` or `.zip` containing `.scrivx`) from bytes.
pub fn import_scriv_from_zip_bytes(bytes: &[u8]) -> Result<Vec<ScrivDocument>> {
    let zr = ZipReader::from_bytes(bytes)?;
    let mut files: Vec<(String, Vec<u8>)> = Vec::with_capacity(zr.entries().len());
    for e in zr.entries() {
        validate_zip_entry_name(&e.name)?;
        if !e.name.ends_with('/') {
            files.push((e.name.clone(), e.data.clone()));
        }
    }
    import_scriv_from_files(&files)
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
            Inline::Subscript(s) => {
                out.push_str(r"{\sub ");
                out.push_str(&rtf_escape(s));
                out.push('}');
            }
            Inline::Superscript(s) => {
                out.push_str(r"{\super ");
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
        let doc =
            parse_markdown("# Scrivener Chapter\n\nHello **bold**, *italic*, Zané, —, and 🧬.");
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

    #[test]
    fn rt2_scrivener_rejects_scrivx_dtd_and_entities_utf8_and_utf16() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "heyho_rt2_scriv_xxe_{}_{}.scriv",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. UTF-8 DOCTYPE/ENTITY in .scrivx
        fs::write(
            dir.join("evil.scrivx"),
            r#"<?xml version="1.0"?><!DOCTYPE ScrivenerProject [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ScrivenerProject/>"#,
        )
        .unwrap();
        assert!(matches!(
            import_scriv(&dir),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 2. UTF-16BE DOCTYPE/ENTITY in .scrivx
        let mut utf16be = vec![0xFE, 0xFF];
        for u in
            r#"<?xml version="1.0"?><!DOCTYPE ScrivenerProject><ScrivenerProject/>"#.encode_utf16()
        {
            utf16be.extend_from_slice(&u.to_be_bytes());
        }
        fs::write(dir.join("evil.scrivx"), &utf16be).unwrap();
        assert!(matches!(
            import_scriv(&dir),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            import_scriv(&dir.join("evil.scrivx")),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrivx_direct_path_and_scrivener2_layout_import_cleanly() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir_v3 = std::env::temp_dir().join(format!(
            "heyho_scrivx_v3_{}_{}.scriv",
            std::process::id(),
            nanos
        ));
        let doc = parse_markdown("# Direct Scrivx\n\nBody with **bold** and café.\n");
        export_document_to_scriv(&doc, &dir_v3).unwrap();
        let stem = dir_v3.file_stem().unwrap().to_str().unwrap();
        let scrivx_file = dir_v3.join(format!("{stem}.scrivx"));
        assert!(scrivx_file.is_file());
        let from_dir = import_scriv(&dir_v3).unwrap();
        let from_file = import_scriv(&scrivx_file).unwrap();
        assert_eq!(from_dir.len(), from_file.len());
        assert_eq!(from_dir[0].markdown, from_file[0].markdown);
        assert!(from_file[0].markdown.contains("café"));

        // Scrivener 2 layout (`ID="7"` + `Files/Docs/7.rtf`) via direct `.scrivx`
        let dir_v2 = std::env::temp_dir().join(format!(
            "heyho_scrivx_v2_{}_{}.scriv",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(dir_v2.join("Files/Docs")).unwrap();
        fs::write(
            dir_v2.join("legacy.scrivx"),
            r#"<?xml version="1.0" encoding="UTF-8"?><ScrivenerProject Version="1.0"><Binder><BinderItem ID="7" Type="Text"><Title>Chapter One</Title></BinderItem></Binder></ScrivenerProject>"#,
        )
        .unwrap();
        fs::write(
            dir_v2.join("Files/Docs/7.rtf"),
            r"{\rtf1\ansi Scrivener 2 {\b prose} here.\par}",
        )
        .unwrap();
        let v2_docs = import_scriv(&dir_v2.join("legacy.scrivx")).unwrap();
        assert_eq!(v2_docs.len(), 1);
        assert_eq!(v2_docs[0].title, "Chapter One");
        assert!(v2_docs[0].markdown.contains("**prose**"));

        let _ = fs::remove_dir_all(&dir_v3);
        let _ = fs::remove_dir_all(&dir_v2);
    }

    #[test]
    fn scriv_import_handles_txt_rtfd_bom_multiline_and_skips_trash() {
        let xml = concat!(
            "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n",
            "<ScrivenerProject Version=\"2.0\">\n",
            "  <Binder>\n",
            "    <BinderItem\n      ID=\"1\"\n      Type=\"Text\">\n",
            "      <Title>Web Export Scene</Title>\n",
            "    </BinderItem>\n",
            "    <BinderItem UUID=\"U-RTFD\" Type=\"Text\">\n",
            "      <Title>RTFD Scene</Title>\n",
            "    </BinderItem>\n",
            "    <BinderItem UUID=\"U-TRASH\" Type=\"TrashFolder\">\n",
            "      <Title>Trash</Title>\n",
            "      <Children>\n",
            "        <BinderItem UUID=\"U-DEL\" Type=\"Text\">\n",
            "          <Title>Deleted Draft</Title>\n",
            "        </BinderItem>\n",
            "      </Children>\n",
            "    </BinderItem>\n",
            "  </Binder>\n",
            "</ScrivenerProject>\n"
        );
        let files = vec![
            (
                "hey-ho.scriv/project.scrivx".to_string(),
                xml.as_bytes().to_vec(),
            ),
            (
                "hey-ho.scriv/Files/Docs/1.txt".to_string(),
                b"Plain markdown body from web exporter.\n".to_vec(),
            ),
            (
                "hey-ho.scriv/Files/Data/U-RTFD/content.rtfd/TXT.rtf".to_string(),
                br"{\rtf1\ansi Scene from {\b RTFD} package.\par}".to_vec(),
            ),
            (
                "hey-ho.scriv/Files/Data/U-DEL/content.txt".to_string(),
                b"Must be excluded.".to_vec(),
            ),
        ];
        let docs = import_scriv_from_files(&files).unwrap();
        assert_eq!(docs.len(), 2);
        assert_eq!(docs[0].title, "Web Export Scene");
        assert!(docs[0].markdown.contains("Plain markdown body"));
        assert_eq!(docs[1].title, "RTFD Scene");
        assert!(docs[1].markdown.contains("**RTFD**"));
    }

    #[test]
    fn scriv_import_handles_cp1252_scrivx_and_dual_uuid_id() {
        let mut xml_bytes = concat!(
            "<?xml version=\"1.0\"?><ScrivenerProject><Binder>",
            "<BinderItem UUID=\"U-NEW\" ID=\"42\" Type=\"Text\"><Title>Caf"
        )
        .as_bytes()
        .to_vec();
        xml_bytes.push(0xE9); // CP1252 'é'
        xml_bytes.extend_from_slice(b"</Title></BinderItem></Binder></ScrivenerProject>");
        let files = vec![
            ("Book.scriv/Book.scrivx".to_string(), xml_bytes),
            (
                "Book.scriv/Files/Docs/42.rtf".to_string(),
                br"{\rtf1\ansi Migrated Scrivener 2 to 3 {\b prose}.\par}".to_vec(),
            ),
        ];
        let docs = import_scriv_from_files(&files).unwrap();
        assert_eq!(docs.len(), 1);
        assert_eq!(docs[0].title, "Café");
        assert!(docs[0].markdown.contains("**prose**"));
    }
}
