//! Pure-Rust XML escaping, unescaping, well-formedness validation, and lightweight DOM helpers.

use crate::error::{HeyHoError, Result};

/// Strictly escapes text for safe inclusion in XML/SVG element bodies and attributes.
/// Also strips illegal XML 1.0 control characters.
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
            '\t' | '\n' | '\r' => out.push(ch),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Unescapes standard XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, numeric refs).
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
                        u32::from_str_radix(&s[2..], 16).ok().and_then(char::from_u32)
                    }
                    s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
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

/// Validates that an XML document has balanced tags, valid attribute quoting, and a single root.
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
            pos += 1;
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
            let end = find_tag_end(bytes, pos + 2)?;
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
            let name = inner
                .split(|c: char| c.is_ascii_whitespace())
                .next()
                .unwrap_or("");
            if name.is_empty() {
                return Err(HeyHoError::InvalidFormat("missing XML tag name".into()));
            }
            if stack.is_empty() {
                root_count += 1;
            }
            if !self_closing {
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

/// Extracts an attribute value from a raw XML start tag fragment (e.g., `w:val="Heading1"`).
#[must_use]
pub fn extract_attr(tag_fragment: &str, attr_name: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = tag_fragment[search_from..].find(attr_name) {
        let idx = search_from + rel;
        let boundary_ok = idx == 0
            || tag_fragment.as_bytes()[idx - 1].is_ascii_whitespace()
            || tag_fragment.as_bytes()[idx - 1] == b'<';
        let after_name = idx + attr_name.len();
        if boundary_ok && after_name < tag_fragment.len() {
            let rest = tag_fragment[after_name..].trim_start();
            if let Some(after_eq) = rest.strip_prefix('=') {
                let after_eq = after_eq.trim_start();
                if let Some(quote) = after_eq.chars().next() {
                    if quote == '"' || quote == '\'' {
                        let content = &after_eq[1..];
                        if let Some(close) = content.find(quote) {
                            return Some(xml_unescape(&content[..close]));
                        }
                    }
                }
            }
        }
        search_from = after_name;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_xss_payloads() {
        let evil = r#"<script>alert("x&y")</script>"#;
        let escaped = xml_escape(evil);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert_eq!(xml_unescape(&escaped), evil);
    }

    #[test]
    fn validates_xml_balance() {
        assert!(validate_well_formed_xml(
            r#"<?xml version="1.0"?><root><a k="1"/><b x="2">hi</b></root>"#
        )
        .is_ok());
        assert!(validate_well_formed_xml("<root><a></b></root>").is_err());
        assert!(validate_well_formed_xml("<root><a></root>").is_err());
    }
}
