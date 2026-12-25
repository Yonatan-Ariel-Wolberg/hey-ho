//! **`SafeLedger` / `PolyMorph` XML Primitives** — Hardened Escaping, Validation & Attribute Parser.
//!
//! - **Crate / Layer:** `heyho-core` (Markup & Serialization Primitives)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; rejects `<!ENTITY` declarations (XXE
//!   and billion-laughs defense), strips XML 1.0 illegal C0/C1 control characters and non-characters
//!   (`U+FFFE`, `U+FFFF`), and uses quote-aware tokenization to defeat spoofed attributes.
//! - **Key Public APIs:** `xml_escape`, `xml_unescape`, `validate_well_formed_xml`, `extract_attr`.
//!
//! Shared across all OOXML (`.docx`/`.pptx`/`.xlsx`), ODF (`.odt`), EPUB 3, `.yw7`, `.scriv`,
//! and publication SVG emitters/validators.

use crate::error::{HeyHoError, Result};
use std::collections::HashSet;

/// Returns `true` if `ch` is a legal XML 1.0 character (excluding illegal C0/C1 controls and non-characters).
fn is_valid_xml_char(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x09 | 0x0a | 0x0d | 0x20..=0x7e | 0x85 | 0xa0..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff
    )
}

/// Strictly escapes text for safe inclusion in XML/SVG element bodies and attributes.
/// Strips illegal XML 1.0 control characters (`< 0x20` except `\t`/`\n`/`\r`), C1 controls
/// (`0x7f..=0x84`, `0x86..=0x9f`), and XML non-characters (`U+FFFE`, `U+FFFF`).
#[must_use]
pub fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if is_valid_xml_char(c) => out.push(c),
            _ => {}
        }
    }
    out
}

/// Unescapes standard XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, valid numeric refs).
/// Rejects illegal XML 1.0 numeric character references (such as `&#0;` or `&#xFFFF;`) without
/// decoding them into NUL or invalid codepoints.
#[must_use]
pub fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '&' {
            if let Some(semi_rel) = input[idx..].find(';') {
                let entity = &input[idx + 1..idx + semi_rel];
                let decoded = match entity {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    s if s.starts_with("#x") || s.starts_with("#X") => {
                        u32::from_str_radix(&s[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .filter(|&c| is_valid_xml_char(c))
                    }
                    s if s.starts_with('#') => s[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .filter(|&c| is_valid_xml_char(c)),
                    _ => None,
                };
                if let Some(d) = decoded {
                    out.push(d);
                    let target = idx + semi_rel + 1;
                    while let Some(&(next_i, _)) = chars.peek() {
                        if next_i < target {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                    continue;
                }
            }
        }
        out.push(ch);
    }
    out
}

/// Maximum XML element nesting depth permitted by [`validate_well_formed_xml`] (deep-nesting DoS guard).
const MAX_XML_DEPTH: usize = 512;

/// Validates that an XML document has balanced tags, valid quoted non-duplicate attributes,
/// valid text-node entities, no XXE `<!ENTITY` declarations, bounded nesting depth, and a single root element.
pub fn validate_well_formed_xml(xml: &str) -> Result<()> {
    let bytes = xml.as_bytes();
    let mut pos = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut root_count = 0usize;

    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
        pos = 3;
    }

    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            let text_start = pos;
            while pos < bytes.len() && bytes[pos] != b'<' {
                pos += 1;
            }
            validate_text_node(&xml[text_start..pos])?;
            continue;
        }
        if bytes[pos..].starts_with(b"<!--") {
            let end = find_subslice(&bytes[pos + 4..], b"-->")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML comment".into()))?;
            pos = pos + 4 + end + 3;
            continue;
        }
        if bytes[pos..].starts_with(b"<![CDATA[") {
            let end = find_subslice(&bytes[pos + 9..], b"]]>")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated CDATA".into()))?;
            pos = pos + 9 + end + 3;
            continue;
        }
        if bytes[pos..].starts_with(b"<?") {
            let end = find_subslice(&bytes[pos + 2..], b"?>")
                .ok_or_else(|| HeyHoError::InvalidFormat("unterminated XML PI".into()))?;
            pos = pos + 2 + end + 2;
            continue;
        }
        if bytes[pos..].starts_with(b"<!") {
            // Scan past any internal DTD subset `[...]` before checking for `<!ENTITY` so nested
            // entity declarations inside `<!DOCTYPE root [ <!ENTITY ...> ]>` cannot evade detection.
            let end = find_doctype_end(bytes, pos + 2)?;
            let decl = std::str::from_utf8(&bytes[pos..=end]).map_err(|_| {
                HeyHoError::InvalidFormat("invalid UTF-8 in XML declaration".into())
            })?;
            if decl.to_ascii_uppercase().contains("<!ENTITY") {
                return Err(HeyHoError::SecurityViolation(
                    "XML <!ENTITY declaration rejected (XXE defense)".into(),
                ));
            }
            pos = end + 1;
            continue;
        }

        let end = find_tag_end(bytes, pos + 1)?;
        let raw_tag = std::str::from_utf8(&bytes[pos + 1..end])
            .map_err(|_| HeyHoError::InvalidFormat("invalid UTF-8 in XML tag".into()))?
            .trim();
        if raw_tag.is_empty() {
            return Err(HeyHoError::InvalidFormat("empty XML tag '<>'".into()));
        }

        if let Some(closing) = raw_tag.strip_prefix('/') {
            let name = closing.trim();
            if name.is_empty() || name.contains(char::is_whitespace) {
                return Err(HeyHoError::InvalidFormat(format!(
                    "malformed closing XML tag '</{name}>'"
                )));
            }
            let popped = stack.pop().ok_or_else(|| {
                HeyHoError::InvalidFormat(format!("unexpected closing XML tag '</{name}>'"))
            })?;
            if popped != name {
                return Err(HeyHoError::InvalidFormat(format!(
                    "mismatched XML tag: expected '</{popped}>', found '</{name}>'"
                )));
            }
        } else {
            let self_closing = raw_tag.ends_with('/');
            let inner = if self_closing {
                raw_tag[..raw_tag.len() - 1].trim()
            } else {
                raw_tag
            };
            let name_end = inner
                .find(|c: char| c.is_ascii_whitespace())
                .unwrap_or(inner.len());
            let name = &inner[..name_end];
            if name.is_empty() {
                return Err(HeyHoError::InvalidFormat("missing XML tag name".into()));
            }
            let attr_part = &inner[name_end..];
            validate_tag_attributes(attr_part)?;

            if stack.is_empty() {
                root_count += 1;
            }
            if !self_closing {
                if stack.len() >= MAX_XML_DEPTH {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "XML nesting depth exceeded safety limit ({MAX_XML_DEPTH})"
                    )));
                }
                stack.push(name.to_string());
            }
        }

        pos = end + 1;
    }

    if !stack.is_empty() {
        return Err(HeyHoError::InvalidFormat(format!(
            "unclosed XML tag(s): {}",
            stack.join(", ")
        )));
    }
    if root_count != 1 {
        return Err(HeyHoError::InvalidFormat(format!(
            "expected exactly 1 XML root element, found {root_count}"
        )));
    }
    Ok(())
}

fn validate_text_node(text: &str) -> Result<()> {
    if text.contains("]]>") {
        return Err(HeyHoError::InvalidFormat(
            "unescaped ']]>' sequence in XML text node".into(),
        ));
    }
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            let Some(semi_rel) = text[i + 1..].find(';') else {
                return Err(HeyHoError::InvalidFormat(
                    "unescaped '&' in XML text node".into(),
                ));
            };
            let entity = &text[i + 1..i + 1 + semi_rel];
            if !is_valid_entity_ref(entity) {
                return Err(HeyHoError::InvalidFormat(format!(
                    "invalid XML entity reference '&{entity};'"
                )));
            }
            i = i + 1 + semi_rel + 1;
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn is_valid_entity_ref(entity: &str) -> bool {
    if entity.is_empty() || entity.len() > 64 {
        return false;
    }
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
    } else if let Some(dec) = entity.strip_prefix('#') {
        !dec.is_empty() && dec.bytes().all(|b| b.is_ascii_digit())
    } else {
        let mut chars = entity.chars();
        let Some(first) = chars.next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == '_' || first == ':')
            && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
    }
}

fn validate_tag_attributes(attrs: &str) -> Result<()> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    let mut seen: HashSet<&str> = HashSet::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'"'
            && bytes[i] != b'\''
            && bytes[i] != b'<'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        if i == name_start {
            return Err(HeyHoError::InvalidFormat(
                "malformed XML attribute syntax".into(),
            ));
        }
        let name = &attrs[name_start..i];
        // XML 1.0 well-formedness constraint (WFC: Unique Att Spec): reject duplicate attribute names
        // on the same element to prevent parser-differential smuggling across XML consumers.
        if !seen.insert(name) {
            return Err(HeyHoError::InvalidFormat(format!(
                "duplicate XML attribute '{name}'"
            )));
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(HeyHoError::InvalidFormat(format!(
                "XML attribute '{name}' missing '=' value"
            )));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || (bytes[i] != b'"' && bytes[i] != b'\'') {
            return Err(HeyHoError::InvalidFormat(format!(
                "XML attribute '{name}' value must be quoted"
            )));
        }
        let quote = bytes[i];
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            if bytes[i] == b'<' {
                return Err(HeyHoError::InvalidFormat(format!(
                    "unescaped '<' inside XML attribute '{name}'"
                )));
            }
            i += 1;
        }
        if i >= bytes.len() {
            return Err(HeyHoError::InvalidFormat(format!(
                "unterminated quoted value for XML attribute '{name}'"
            )));
        }
        let _ = &attrs[val_start..i];
        i += 1;
    }
    Ok(())
}

/// Extracts an attribute value from a raw XML start tag fragment (e.g., `<w:pStyle w:val="Heading1"/>`
/// or `w:val="Heading1"`).
///
/// Uses a quote-aware tokenizer so attribute-like text inside OTHER attributes' quoted values
/// (e.g., `title=" id='spoof'" id="real"`) never produces false matches, and empty `attr_name`
/// immediately returns `None`.
#[must_use]
pub fn extract_attr(tag_fragment: &str, attr_name: &str) -> Option<String> {
    if attr_name.is_empty() || tag_fragment.is_empty() {
        return None;
    }
    let bytes = tag_fragment.as_bytes();
    let mut i = 0usize;

    // Skip leading whitespace
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    // If fragment begins with `<tagName`, skip past `<` and the tag name
    if i < bytes.len() && bytes[i] == b'<' {
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
    }

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        if bytes[i] == b'/' {
            // Self-closing `/>` or stray slash
            if i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                break;
            }
            i += 1;
            continue;
        }

        // Read token/attribute name
        let name_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/' | b'"' | b'\'')
        {
            i += 1;
        }
        if i == name_start {
            // Advance safely past unexpected byte to guarantee termination
            i += 1;
            continue;
        }
        let name = &tag_fragment[name_start..i];

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }

        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i < bytes.len() {
                    let val_slice = &tag_fragment[val_start..i];
                    i += 1; // consume closing quote
                    if name == attr_name {
                        return Some(xml_unescape(val_slice));
                    }
                } else {
                    break;
                }
            } else {
                // Skip unquoted malformed value until whitespace/tag end
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && bytes[i] != b'>'
                    && bytes[i] != b'/'
                {
                    i += 1;
                }
            }
        }
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn find_tag_end(bytes: &[u8], mut i: usize) -> Result<usize> {
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Ok(i),
            None => {}
        }
        i += 1;
    }
    Err(HeyHoError::InvalidFormat("unterminated XML tag".into()))
}

/// Finds the closing `>` of a `<!DOCTYPE ...>` (tracking `[...]` internal DTD subset depth).
fn find_doctype_end(bytes: &[u8], mut i: usize) -> Result<usize> {
    let mut quote: Option<u8> = None;
    let mut bracket_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'[' => bracket_depth += 1,
            None if b == b']' => bracket_depth = bracket_depth.saturating_sub(1),
            None if b == b'>' && bracket_depth == 0 => return Ok(i),
            None => {}
        }
        i += 1;
    }
    Err(HeyHoError::InvalidFormat(
        "unterminated XML DOCTYPE declaration".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_xss_payloads_and_illegal_xml_chars() {
        let evil = r#"<script>alert("x&y")</script>"#;
        let escaped = xml_escape(evil);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert_eq!(xml_unescape(&escaped), evil);

        // Strips XML 1.0 illegal non-characters and C1 controls
        let dirty = "ok\u{0000}\u{007f}\u{0084}\u{fffe}\u{ffff}\tend";
        assert_eq!(xml_escape(dirty), "ok\tend");

        // Does not decode illegal numeric references into NUL or U+FFFF
        assert!(!xml_unescape("a&#0;b&#xFFFF;c").contains('\0'));
        assert!(!xml_unescape("a&#0;b&#xFFFF;c").contains('\u{ffff}'));
    }

    #[test]
    fn validates_xml_balance_attributes_and_xxe() {
        assert!(validate_well_formed_xml(
            r#"<?xml version="1.0"?><root><a k="1"/><b x="2">hi &amp; bye</b></root>"#
        )
        .is_ok());
        assert!(validate_well_formed_xml("<root><a></b></root>").is_err());
        assert!(validate_well_formed_xml("<root><a></root>").is_err());
        assert!(validate_well_formed_xml(r#"<root><a k="1" k="2"/></root>"#).is_err());
        assert!(validate_well_formed_xml("<root><a k=unquoted/></root>").is_err());
        assert!(validate_well_formed_xml("<root>bare & ampersand</root>").is_err());
        assert!(validate_well_formed_xml("<root>bad ]]> text</root>").is_err());
        assert!(matches!(
            validate_well_formed_xml(
                r#"<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>"#
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn extract_attr_handles_empty_name_and_ignores_quoted_spoofs() {
        // Regression test: empty attr_name must return None immediately (no infinite loop!)
        assert_eq!(extract_attr(r#"<a id="1"/>"#, ""), None);
        assert_eq!(extract_attr("", ""), None);

        // Regression test: attribute-like substring inside ANOTHER attribute's quoted value must be ignored
        let tag = r#"<item title=" id='spoof' w:val='fake'" id="real" w:val="Heading1"/>"#;
        assert_eq!(extract_attr(tag, "id").as_deref(), Some("real"));
        assert_eq!(extract_attr(tag, "w:val").as_deref(), Some("Heading1"));
        assert_eq!(
            extract_attr(tag, "title").as_deref(),
            Some(" id='spoof' w:val='fake'")
        );

        // Must stop at end of opening tag and not leak into child tags
        let nested = r#"<w:comment w:id="7"><w:p w:id="999"/></w:comment>"#;
        assert_eq!(extract_attr(nested, "w:id").as_deref(), Some("7"));
        assert_eq!(
            extract_attr(r#"<w:comment><w:p w:id="999"/></w:comment>"#, "w:id"),
            None
        );
    }
}
