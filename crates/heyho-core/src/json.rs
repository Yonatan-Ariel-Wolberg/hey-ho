//! **`heyho-core` RFC 8259 JSON Codec** — Strict Linear-Time Parser, AST & Deterministic Serializer.
//!
//! - **Crate / Layer:** `heyho-core` (Serialization Primitives)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; `MAX_DEPTH = 128` parser & writer recursion
//!   caps against stack-exhaustion DoS, strict `O(N)` string scanning, UTF-8 BOM tolerance, and
//!   rejection of non-finite floats or RFC-8259-illegal leading zeros.
//! - **Key Public APIs:** `JsonValue`, `parse_json`, `write_json_string`.
//!
//! Deterministic `BTreeMap`-backed JSON engine used across project metadata, WAL journals,
//! `ProofSeal` ledgers, `CipherGate` headers, CLI `--json` outputs, and Studio HTTP APIs.

use crate::error::{HeyHoError, Result};
use std::collections::BTreeMap;

const MAX_WRITE_DEPTH: usize = 128;

/// Dynamic JSON value representation.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    /// Creates an empty JSON object.
    #[must_use]
    pub fn object() -> Self {
        Self::Object(BTreeMap::new())
    }

    /// Returns a string slice if this value is `JsonValue::String`.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns `f64` if this value is `JsonValue::Number`.
    #[must_use]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Number(n) => Some(*n),
            _ => None,
        }
    }

    /// Returns `u64` if this value is an exact non-negative finite integer within IEEE-754 exact range.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        // Bound at `2^53` (9,007,199,254,740,992) because IEEE-754 `f64` loses unit precision above it.
        match self {
            Self::Number(n)
                if n.is_finite()
                    && *n >= 0.0
                    && n.fract() == 0.0
                    && *n <= 9_007_199_254_740_992.0 =>
            {
                Some(*n as u64)
            }
            _ => None,
        }
    }

    /// Returns `bool` if this value is `JsonValue::Bool`.
    #[must_use]
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Returns slice if this value is `JsonValue::Array`.
    #[must_use]
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    /// Returns map if this value is `JsonValue::Object`.
    #[must_use]
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Looks up a field on an object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        self.as_object()?.get(key)
    }

    /// Serializes to compact JSON string.
    #[must_use]
    pub fn to_compact_string(&self) -> String {
        let mut out = String::new();
        self.write_fmt(&mut out, false, 0, 0);
        out
    }

    /// Serializes to 2-space indented pretty JSON string.
    #[must_use]
    pub fn to_pretty_string(&self) -> String {
        let mut out = String::new();
        self.write_fmt(&mut out, true, 0, 0);
        out
    }

    fn write_fmt(&self, out: &mut String, pretty: bool, indent: usize, depth: usize) {
        if depth > MAX_WRITE_DEPTH {
            out.push_str("null");
            return;
        }
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(true) => out.push_str("true"),
            Self::Bool(false) => out.push_str("false"),
            Self::Number(n) => {
                if !n.is_finite() {
                    out.push_str("null");
                } else if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                    out.push_str(&format!("{}", *n as i64));
                } else {
                    out.push_str(&format!("{n}"));
                }
            }
            Self::String(s) => write_json_string(s, out),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        for _ in 0..(indent + 2) {
                            out.push(' ');
                        }
                    }
                    item.write_fmt(out, pretty, indent + 2, depth + 1);
                }
                if pretty && !items.is_empty() {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                }
                out.push(']');
            }
            Self::Object(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    if pretty {
                        out.push('\n');
                        for _ in 0..(indent + 2) {
                            out.push(' ');
                        }
                    }
                    write_json_string(k, out);
                    out.push(':');
                    if pretty {
                        out.push(' ');
                    }
                    v.write_fmt(out, pretty, indent + 2, depth + 1);
                }
                if pretty && !map.is_empty() {
                    out.push('\n');
                    for _ in 0..indent {
                        out.push(' ');
                    }
                }
                out.push('}');
            }
        }
    }
}

/// Escapes a string literal according to RFC 8259.
pub fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Parses an RFC 8259 JSON string into a [`JsonValue`] in strict `O(N)` time.
pub fn parse_json(input: &str) -> Result<JsonValue> {
    let trimmed = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut parser = Parser {
        input: trimmed,
        bytes: trimmed.as_bytes(),
        pos: 0,
        depth: 0,
    };
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(HeyHoError::InvalidFormat(format!(
            "trailing characters in JSON at byte {}",
            parser.pos
        )));
    }
    Ok(val)
}

struct Parser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    const MAX_DEPTH: usize = 128;

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| HeyHoError::InvalidFormat("unexpected EOF in JSON".into()))?;
        match b {
            b'n' => {
                self.expect_lit(b"null")?;
                Ok(JsonValue::Null)
            }
            b't' => {
                self.expect_lit(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            b'f' => {
                self.expect_lit(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            b'"' => Ok(JsonValue::String(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            other => Err(HeyHoError::InvalidFormat(format!(
                "unexpected byte 0x{other:02x} in JSON at {}",
                self.pos
            ))),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<()> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(HeyHoError::InvalidFormat(format!(
                "expected '{}' at byte {}",
                String::from_utf8_lossy(lit),
                self.pos
            )))
        }
    }

    /// Strictly O(N) string scanner: slices uninterrupted non-escaped UTF-8 chunks directly
    /// from the already-validated `&str` without re-validating `&self.bytes[start..]` per char.
    fn parse_string(&mut self) -> Result<String> {
        if self.peek() != Some(b'"') {
            return Err(HeyHoError::InvalidFormat("expected '\"'".into()));
        }
        self.pos += 1;
        let mut out = String::new();
        let mut chunk_start = self.pos;

        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            // Safe UTF-8 fast path: all non-ASCII UTF-8 bytes are >= 0x80 (>= 0x20),
            // and never collide with '"' (0x22) or '\\' (0x5c).
            if b >= 0x20 && b != b'"' && b != b'\\' {
                self.pos += 1;
                continue;
            }
            if self.pos > chunk_start {
                out.push_str(&self.input[chunk_start..self.pos]);
            }
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(HeyHoError::InvalidFormat("unterminated escape".into()));
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            // RFC 8259 §7: UTF-16 high surrogates (`0xD800..=0xDBFF`) MUST be
                            // immediately followed by a valid low surrogate (`0xDC00..=0xDFFF`)
                            // to decode astral Unicode scalar values (`U+10000..=U+10FFFF`).
                            if (0xd800..=0xdbff).contains(&code) {
                                if self.bytes[self.pos..].starts_with(b"\\u") {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if (0xdc00..=0xdfff).contains(&low) {
                                        let combined = 0x10000
                                            + (((u32::from(code) - 0xd800) << 10)
                                                | (u32::from(low) - 0xdc00));
                                        if let Some(ch) = char::from_u32(combined) {
                                            out.push(ch);
                                            chunk_start = self.pos;
                                            continue;
                                        }
                                    }
                                }
                                return Err(HeyHoError::InvalidFormat(
                                    "invalid UTF-16 surrogate pair in JSON".into(),
                                ));
                            }
                            let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                HeyHoError::InvalidFormat("invalid Unicode scalar".into())
                            })?;
                            out.push(ch);
                        }
                        _ => {
                            return Err(HeyHoError::InvalidFormat(format!(
                                "invalid JSON escape '\\{}'",
                                esc as char
                            )))
                        }
                    }
                    chunk_start = self.pos;
                }
                0x00..=0x1f => {
                    return Err(HeyHoError::InvalidFormat(
                        "unescaped control character in JSON string".into(),
                    ))
                }
                _ => unreachable!(),
            }
        }
        Err(HeyHoError::InvalidFormat("unterminated JSON string".into()))
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(HeyHoError::InvalidFormat("truncated \\uXXXX escape".into()));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| HeyHoError::InvalidFormat("invalid hex".into()))?;
        self.pos += 4;
        u16::from_str_radix(hex, 16)
            .map_err(|_| HeyHoError::InvalidFormat(format!("invalid hex escape: {hex}")))
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(HeyHoError::InvalidFormat(
                        "leading zero not permitted in RFC 8259 JSON number".into(),
                    ));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {}
        }
        if self.pos == digits_start {
            return Err(HeyHoError::InvalidFormat("invalid JSON number".into()));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(HeyHoError::InvalidFormat(
                    "invalid fractional JSON number".into(),
                ));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(HeyHoError::InvalidFormat("invalid JSON exponent".into()));
            }
        }
        let slice = &self.input[start..self.pos];
        let num = slice
            .parse::<f64>()
            .map_err(|_| HeyHoError::InvalidFormat(format!("invalid number '{slice}'")))?;
        if !num.is_finite() {
            return Err(HeyHoError::InvalidFormat(format!(
                "non-finite JSON number '{slice}'"
            )));
        }
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self) -> Result<JsonValue> {
        self.depth += 1;
        if self.depth > Self::MAX_DEPTH {
            return Err(HeyHoError::SecurityViolation(
                "JSON nesting depth limit exceeded".into(),
            ));
        }
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "expected ',' or ']' in JSON array at {}",
                        self.pos
                    )))
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue> {
        self.depth += 1;
        if self.depth > Self::MAX_DEPTH {
            return Err(HeyHoError::SecurityViolation(
                "JSON nesting depth limit exceeded".into(),
            ));
        }
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(HeyHoError::InvalidFormat(format!(
                    "expected ':' after JSON object key at {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                _ => {
                    return Err(HeyHoError::InvalidFormat(format!(
                        "expected ',' or '}}' in JSON object at {}",
                        self.pos
                    )))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn roundtrip_complex_json() {
        let raw = r#"{"title":"Hey-Ho \u00e9","nums":[1,-2.5,3e2],"ok":true,"empty":null}"#;
        let parsed = parse_json(raw).unwrap();
        assert_eq!(
            parsed.get("title").and_then(JsonValue::as_str),
            Some("Hey-Ho é")
        );
        assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
        let pretty = parsed.to_pretty_string();
        let reparsed = parse_json(&pretty).unwrap();
        assert_eq!(parsed, reparsed);
    }

    #[test]
    fn rejects_deep_nesting() {
        let evil = "[".repeat(200) + &"]".repeat(200);
        assert!(matches!(
            parse_json(&evil),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn parse_string_is_linear_on_large_utf8_payload() {
        // Regression test for NEW-01: O(N^2) UTF-8 scanning DoS.
        // 1 MiB mixed ASCII + multi-byte UTF-8 + escapes must parse in milliseconds, not minutes.
        let chunk = "Research résumé — αβγδ \u{1F4DA} \\\"quoted\\\" line\\n";
        let repeated = chunk.repeat(20_000); // ~1.0 MiB
        let json = format!(r#"{{"blob":"{repeated}"}}"#);

        let t0 = Instant::now();
        let parsed = parse_json(&json).unwrap();
        let elapsed = t0.elapsed();

        let blob = parsed.get("blob").and_then(JsonValue::as_str).unwrap();
        assert!(blob.len() > 800_000);
        assert!(blob.contains("résumé — αβγδ 📚 \"quoted\" line\n"));
        assert!(
            elapsed.as_secs() < 2,
            "JSON string parsing took too long ({elapsed:?}); suspected non-linear regression"
        );
    }

    #[test]
    fn rejects_leading_zeros_overflow_and_accepts_bom() {
        assert!(parse_json("01").is_err());
        assert!(parse_json("-00").is_err());
        assert!(parse_json("1e400").is_err());
        assert_eq!(JsonValue::Number(1.9).as_u64(), None);
        assert_eq!(JsonValue::Number(42.0).as_u64(), Some(42));

        let with_bom = "\u{FEFF}{\"ok\":true}";
        let parsed = parse_json(with_bom).unwrap();
        assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
    }
}
