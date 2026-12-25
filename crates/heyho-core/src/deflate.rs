//! **`PolyMorph` / `SafeLedger` RFC 1951 DEFLATE Codec** — Streaming LZ77 Encoder & Bounded INFLATE Decoder.
//!
//! - **Crate / Layer:** `heyho-core` (Compression & Archive Primitives)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; strict `max_output_bytes` bomb cap,
//!   Kraft-inequality Huffman validation, and `MAX_CONSECUTIVE_EMPTY_BLOCKS` anti-CPU-DoS guard.
//! - **Key Public APIs:** `inflate_raw`, `deflate_raw`.
//!
//! Provides the raw RFC 1951 compression/decompression core powering ZIP archives (`.docx`, `.odt`,
//! `.pptx`, `.xlsx`, `.epub`, `.hhbackup.zip`) and PDF `/FlateDecode` stream inspection.

use crate::error::{HeyHoError, Result};

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const MAX_CONSECUTIVE_EMPTY_BLOCKS: usize = 4_096;

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn ensure_bits(&mut self, n: u8) -> Result<()> {
        while self.bit_count < n {
            if self.byte_pos >= self.data.len() {
                return Err(HeyHoError::InvalidFormat(
                    "unexpected end of DEFLATE stream".into(),
                ));
            }
            self.bit_buf |= u32::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    fn read_bits(&mut self, n: u8) -> Result<u16> {
        if n == 0 {
            return Ok(0);
        }
        self.ensure_bits(n)?;
        let mask = (1u32 << n) - 1;
        let val = (self.bit_buf & mask) as u16;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_byte(&mut self) {
        let drop = self.bit_count % 8;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }

    fn read_u16_aligned(&mut self) -> Result<u16> {
        let lo = self.read_bits(8)?;
        let hi = self.read_bits(8)?;
        Ok(lo | (hi << 8))
    }

    fn read_bytes_aligned(&mut self, len: usize, out: &mut Vec<u8>, max_out: usize) -> Result<()> {
        if out.len().saturating_add(len) > max_out {
            return Err(HeyHoError::SecurityViolation(format!(
                "DEFLATE stream exceeded max uncompressed limit ({max_out} bytes)"
            )));
        }
        for _ in 0..len {
            let b = self.read_bits(8)? as u8;
            out.push(b);
        }
        Ok(())
    }
}

struct HuffmanTree {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTree {
    /// Builds a canonical Huffman decoding table and validates Kraft's inequality.
    ///
    /// - Always rejects oversubscribed trees (`sum(2^(15-l)) > 32768`).
    /// - Rejects incomplete trees except for RFC 1951 single-symbol (`counts[1] == 1`)
    ///   trees and empty distance trees (`allow_empty == true`).
    fn from_lengths(lengths: &[u8], allow_empty: bool) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(HeyHoError::InvalidFormat("Huffman code length > 15".into()));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }

        let mut offsets = [0usize; 16];
        let mut total = 0usize;
        for bits in 1..16 {
            offsets[bits] = total;
            total += usize::from(counts[bits]);
        }

        if total == 0 {
            if allow_empty {
                return Ok(Self {
                    counts,
                    symbols: Vec::new(),
                });
            }
            return Err(HeyHoError::InvalidFormat(
                "empty Huffman table is invalid in this context".into(),
            ));
        }

        // Validate Kraft's inequality: left tracks remaining available leaf slots at each depth.
        let mut left: i32 = 1;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= i32::from(count);
            if left < 0 {
                return Err(HeyHoError::InvalidFormat(
                    "oversubscribed Huffman table (Kraft inequality violated)".into(),
                ));
            }
        }
        // RFC 1951 §3.2.7 permits an incomplete tree only for a single symbol of bit length 1.
        if left > 0 && !(total == 1 && counts[1] == 1) {
            return Err(HeyHoError::InvalidFormat(
                "incomplete Huffman table (Kraft inequality violated)".into(),
            ));
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = offsets[usize::from(len)];
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16> {
        if self.symbols.is_empty() {
            return Err(HeyHoError::InvalidFormat(
                "attempted to decode symbol from empty Huffman table".into(),
            ));
        }
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0usize;
        for len in 1..=15 {
            code |= i32::from(br.read_bits(1)?);
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or_else(|| HeyHoError::InvalidFormat("corrupt Huffman symbol".into()));
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(HeyHoError::InvalidFormat(
            "invalid Huffman code in DEFLATE stream".into(),
        ))
    }
}

fn fixed_trees() -> Result<(HuffmanTree, HuffmanTree)> {
    let mut lit_lengths = [0u8; 288];
    for len in &mut lit_lengths[0..=143] {
        *len = 8;
    }
    for len in &mut lit_lengths[144..=255] {
        *len = 9;
    }
    for len in &mut lit_lengths[256..=279] {
        *len = 7;
    }
    for len in &mut lit_lengths[280..=287] {
        *len = 8;
    }
    let dist_lengths = [5u8; 32];
    Ok((
        HuffmanTree::from_lengths(&lit_lengths, false)?,
        HuffmanTree::from_lengths(&dist_lengths, false)?,
    ))
}

fn read_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree)> {
    let hlit = usize::from(br.read_bits(5)?) + 257;
    let hdist = usize::from(br.read_bits(5)?) + 1;
    let hclen = usize::from(br.read_bits(4)?) + 4;

    // RFC 1951 permits hlit in 257..=286 and hdist in 1..=32 (reserved distance codes 30..=31
    // may have zero lengths emitted by zlib/libdeflate; actual decoded distance > 29 is rejected).
    if hlit > 286 || hdist > 32 {
        return Err(HeyHoError::InvalidFormat(
            "invalid dynamic Huffman table sizes".into(),
        ));
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        cl_lengths[idx] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lengths, false)?;

    let mut all_lengths = Vec::with_capacity(hlit + hdist);
    while all_lengths.len() < hlit + hdist {
        let sym = cl_tree.decode(br)?;
        match sym {
            0..=15 => all_lengths.push(sym as u8),
            16 => {
                let prev = *all_lengths.last().ok_or_else(|| {
                    HeyHoError::InvalidFormat("repeat code 16 with no previous length".into())
                })?;
                let repeat = usize::from(br.read_bits(2)?) + 3;
                for _ in 0..repeat {
                    all_lengths.push(prev);
                }
            }
            17 => {
                let repeat = usize::from(br.read_bits(3)?) + 3;
                all_lengths.resize(all_lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = usize::from(br.read_bits(7)?) + 11;
                all_lengths.resize(all_lengths.len() + repeat, 0);
            }
            _ => {
                return Err(HeyHoError::InvalidFormat(
                    "invalid code-length Huffman symbol".into(),
                ))
            }
        }
        if all_lengths.len() > hlit + hdist {
            return Err(HeyHoError::InvalidFormat(
                "Huffman code-length overflow".into(),
            ));
        }
    }

    if all_lengths[256] == 0 {
        return Err(HeyHoError::InvalidFormat(
            "dynamic Huffman literal table missing end-of-block symbol 256".into(),
        ));
    }

    let lit_tree = HuffmanTree::from_lengths(&all_lengths[..hlit], false)?;
    let dist_tree = HuffmanTree::from_lengths(&all_lengths[hlit..], true)?;
    Ok((lit_tree, dist_tree))
}

/// Inflates a raw RFC 1951 DEFLATE stream while strictly enforcing `max_output_bytes`.
pub fn inflate_raw(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(input);
    let mut out = Vec::new();
    let mut empty_blocks = 0usize;

    loop {
        let before_len = out.len();
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;

        match btype {
            0 => {
                br.align_byte();
                let len = br.read_u16_aligned()?;
                let nlen = br.read_u16_aligned()?;
                if len != !nlen {
                    return Err(HeyHoError::InvalidFormat(
                        "stored DEFLATE block LEN/NLEN mismatch".into(),
                    ));
                }
                br.read_bytes_aligned(usize::from(len), &mut out, max_output_bytes)?;
            }
            1 | 2 => {
                let (lit_tree, dist_tree) = if btype == 1 {
                    fixed_trees()?
                } else {
                    read_dynamic_trees(&mut br)?
                };
                loop {
                    let sym = lit_tree.decode(&mut br)?;
                    match sym {
                        0..=255 => {
                            if out.len() >= max_output_bytes {
                                return Err(HeyHoError::SecurityViolation(format!(
                                    "DEFLATE stream exceeded max uncompressed limit ({max_output_bytes} bytes)"
                                )));
                            }
                            out.push(sym as u8);
                        }
                        256 => break,
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let length = usize::from(LENGTH_BASE[idx])
                                + usize::from(br.read_bits(LENGTH_EXTRA[idx])?);
                            let dist_sym = dist_tree.decode(&mut br)?;
                            if dist_sym > 29 {
                                return Err(HeyHoError::InvalidFormat(
                                    "invalid DEFLATE distance symbol".into(),
                                ));
                            }
                            let dist_idx = usize::from(dist_sym);
                            let dist = usize::from(DIST_BASE[dist_idx])
                                + usize::from(br.read_bits(DIST_EXTRA[dist_idx])?);
                            if dist == 0 || dist > out.len() {
                                return Err(HeyHoError::InvalidFormat(
                                    "DEFLATE back-reference out of bounds".into(),
                                ));
                            }
                            if out.len().saturating_add(length) > max_output_bytes {
                                return Err(HeyHoError::SecurityViolation(format!(
                                    "DEFLATE stream exceeded max uncompressed limit ({max_output_bytes} bytes)"
                                )));
                            }
                            // Byte-by-byte copy handles overlapping LZ77 runs where `length > dist`
                            // (run-length repetition reading bytes just appended into `out`).
                            for _ in 0..length {
                                let b = out[out.len() - dist];
                                out.push(b);
                            }
                        }
                        _ => {
                            return Err(HeyHoError::InvalidFormat(
                                "invalid literal/length symbol in DEFLATE".into(),
                            ))
                        }
                    }
                }
            }
            _ => {
                return Err(HeyHoError::InvalidFormat(
                    "reserved DEFLATE block type 3".into(),
                ))
            }
        }

        if bfinal != 0 {
            break;
        }
        if out.len() == before_len {
            empty_blocks += 1;
            if empty_blocks > MAX_CONSECUTIVE_EMPTY_BLOCKS {
                return Err(HeyHoError::SecurityViolation(
                    "DEFLATE stream exceeded consecutive empty-block limit".into(),
                ));
            }
        } else {
            empty_blocks = 0;
        }
    }

    Ok(out)
}

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl BitWriter {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn write_bits(&mut self, val: u32, n: u8) {
        self.bit_buf |= val << self.bit_count;
        self.bit_count += n;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    fn write_huffman_bits(&mut self, code: u16, len: u8) {
        // RFC 1951 §3.1.1 packs Huffman codes MSB-first, opposite to non-Huffman data fields
        // which are packed LSB-first; reverse the `len` bits before pushing to the LSB bit buffer.
        let mut rev = 0u32;
        for i in 0..len {
            if (code & (1 << (len - 1 - i))) != 0 {
                rev |= 1 << i;
            }
        }
        self.write_bits(rev, len);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xff) as u8);
        }
        self.out
    }
}

fn write_fixed_lit(bw: &mut BitWriter, sym: u16) {
    match sym {
        0..=143 => bw.write_huffman_bits(0b0011_0000 + sym, 8),
        144..=255 => bw.write_huffman_bits(0b1_1001_0000 + (sym - 144), 9),
        256..=279 => bw.write_huffman_bits(sym - 256, 7),
        280..=287 => bw.write_huffman_bits(0b1100_0000 + (sym - 280), 8),
        _ => unreachable!(),
    }
}

fn encode_length(len: usize) -> (u16, u8, u16) {
    if len == 258 {
        return (285, 0, 0);
    }
    for i in (0..28).rev() {
        let base = usize::from(LENGTH_BASE[i]);
        if len >= base {
            return (257 + i as u16, LENGTH_EXTRA[i], (len - base) as u16);
        }
    }
    (257, 0, 0)
}

fn encode_distance(dist: usize) -> (u16, u8, u16) {
    for i in (0..30).rev() {
        let base = usize::from(DIST_BASE[i]);
        if dist >= base {
            return (i as u16, DIST_EXTRA[i], (dist - base) as u16);
        }
    }
    (0, 0, 0)
}

fn hash3(data: &[u8], pos: usize) -> usize {
    let v = (usize::from(data[pos]) << 10)
        ^ (usize::from(data[pos + 1]) << 5)
        ^ usize::from(data[pos + 2]);
    v & 0x7fff
}

/// Compresses bytes into a raw RFC 1951 DEFLATE stream using LZ77 (32 KiB ring buffer) + Fixed Huffman.
#[must_use]
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    // Emit a single final (`BFINAL=1`) Fixed-Huffman (`BTYPE=01`) RFC 1951 block using
    // a constant-memory 32 KiB 3-byte hash-chain ring buffer capped at 32 probe steps per byte.
    let mut bw = BitWriter::new();
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    const WINDOW: usize = 32_768;
    const WINDOW_MASK: usize = WINDOW - 1;
    const NIL: usize = usize::MAX;
    let mut head = vec![NIL; WINDOW];
    let mut prev = vec![NIL; WINDOW];
    let mut pos = 0usize;

    while pos < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= input.len() {
            let h = hash3(input, pos);
            let mut cand = head[h];
            prev[pos & WINDOW_MASK] = cand;
            head[h] = pos;

            let max_len = (input.len() - pos).min(258);
            let mut steps = 0usize;
            while cand != NIL && steps < 32 {
                let dist = pos.wrapping_sub(cand);
                if dist == 0 || dist > WINDOW {
                    break;
                }
                let mut mlen = 0usize;
                while mlen < max_len && input[cand + mlen] == input[pos + mlen] {
                    mlen += 1;
                }
                if mlen >= 3 && mlen > best_len {
                    best_len = mlen;
                    best_dist = dist;
                    if best_len == max_len {
                        break;
                    }
                }
                let next_cand = prev[cand & WINDOW_MASK];
                if next_cand >= cand {
                    break;
                }
                cand = next_cand;
                steps += 1;
            }
        }

        if best_len >= 3 {
            let (lsym, lextra, lval) = encode_length(best_len);
            write_fixed_lit(&mut bw, lsym);
            if lextra > 0 {
                bw.write_bits(u32::from(lval), lextra);
            }
            let (dsym, dextra, dval) = encode_distance(best_dist);
            bw.write_huffman_bits(dsym, 5);
            if dextra > 0 {
                bw.write_bits(u32::from(dval), dextra);
            }
            let end = pos + best_len;
            pos += 1;
            while pos < end {
                if pos + 3 <= input.len() {
                    let h = hash3(input, pos);
                    prev[pos & WINDOW_MASK] = head[h];
                    head[h] = pos;
                }
                pos += 1;
            }
        } else {
            write_fixed_lit(&mut bw, u16::from(input[pos]));
            pos += 1;
        }
    }

    write_fixed_lit(&mut bw, 256);
    bw.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_repetitive_xml() {
        let sample = b"<w:p><w:r><w:t>Hello Hey-Ho Pure Rust DEFLATE!</w:t></w:r></w:p>".repeat(50);
        let compressed = deflate_raw(&sample);
        assert!(compressed.len() < sample.len() / 4);
        let restored = inflate_raw(&compressed, sample.len() + 64).unwrap();
        assert_eq!(restored, sample);
    }

    #[test]
    fn inflate_enforces_max_output_limit() {
        let sample = vec![b'A'; 10_000];
        let compressed = deflate_raw(&sample);
        let err = inflate_raw(&compressed, 512).unwrap_err();
        assert!(matches!(err, HeyHoError::SecurityViolation(_)));
    }

    #[test]
    fn huffman_validates_kraft_inequality() {
        // Oversubscribed: three symbols of length 1 (3 * 1/2 = 1.5 > 1)
        assert!(HuffmanTree::from_lengths(&[1, 1, 1], false).is_err());
        // Incomplete: two symbols of length 2 (2 * 1/4 = 0.5 < 1)
        assert!(HuffmanTree::from_lengths(&[2, 2], false).is_err());
        // Complete: two symbols of length 1 (2 * 1/2 = 1.0)
        assert!(HuffmanTree::from_lengths(&[1, 1], false).is_ok());
        // Single-symbol RFC 1951 exception: one symbol of length 1
        assert!(HuffmanTree::from_lengths(&[0, 1, 0], false).is_ok());
        // Empty allowed for distance tree only
        assert!(HuffmanTree::from_lengths(&[0, 0, 0], true).is_ok());
        assert!(HuffmanTree::from_lengths(&[0, 0, 0], false).is_err());
    }

    #[test]
    fn inflate_accepts_rfc1951_dynamic_block_with_hdist_32() {
        // Craft a minimal valid RFC 1951 dynamic block (btype=2) with:
        // hlit = 257 (0), hdist = 32 (31!), hclen = 19 (15)
        // cl_tree: sym 0 -> len 1 (code 0), sym 1 -> len 2 (code 10), sym 18 -> len 2 (code 11)
        // Lit lengths (257): 256 zeros (using two sym 18 repeats: 138 + 118 = 256), then sym 256 has len 1
        // Dist lengths (32): 32 zeros (using sym 18 repeat of 32)
        // Body: EOB symbol 256 (bit 0) -> empty valid output!
        // Emit a single final (`BFINAL=1`) Fixed-Huffman (`BTYPE=01`) RFC 1951 block using
        // a constant-memory 32 KiB 3-byte hash-chain ring buffer capped at 32 probe steps per byte.
        let mut bw = BitWriter::new();
        bw.write_bits(1, 1); // bfinal = 1
        bw.write_bits(2, 2); // btype = 2 (dynamic)
        bw.write_bits(0, 5); // hlit = 257
        bw.write_bits(31, 5); // hdist = 32 (RFC 1951 legal 31..=32!)
        bw.write_bits(15, 4); // hclen = 19

        let mut cl_lens = [0u8; 19];
        cl_lens[0] = 1;
        cl_lens[1] = 2;
        cl_lens[18] = 2;
        for &idx in &CL_ORDER {
            bw.write_bits(u32::from(cl_lens[idx]), 3);
        }
        // Canonical codes for cl_tree:
        // len 1: sym 0 -> 0 (1 bit)
        // len 2: sym 1 -> 10 (2 bits), sym 18 -> 11 (2 bits)
        // Emit 138 zeros via sym 18 (11 + 127 in 7 bits)
        bw.write_huffman_bits(0b11, 2);
        bw.write_bits(127, 7);
        // Emit 118 zeros via sym 18 (11 + 107 in 7 bits) -> total 256 zeros
        bw.write_huffman_bits(0b11, 2);
        bw.write_bits(107, 7);
        // Emit length 1 for symbol 256 via sym 1 (code 10)
        bw.write_huffman_bits(0b10, 2);
        // Emit 32 zeros for hdist=32 via sym 18 (11 + 21 in 7 bits)
        bw.write_huffman_bits(0b11, 2);
        bw.write_bits(21, 7);
        // Body: single symbol 256 (code 0, 1 bit)
        bw.write_huffman_bits(0, 1);

        let stream = bw.finish();
        let out = inflate_raw(&stream, 1024).unwrap();
        assert!(out.is_empty());
    }
}
