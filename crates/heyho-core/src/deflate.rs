//! Pure-Rust RFC 1951 raw DEFLATE encoder and bounded INFLATE decoder.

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
    fn from_lengths(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(HeyHoError::InvalidFormat(
                    "Huffman code length > 15".into(),
                ));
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
        HuffmanTree::from_lengths(&lit_lengths)?,
        HuffmanTree::from_lengths(&dist_lengths)?,
    ))
}

fn read_dynamic_trees(br: &mut BitReader<'_>) -> Result<(HuffmanTree, HuffmanTree)> {
    let hlit = usize::from(br.read_bits(5)?) + 257;
    let hdist = usize::from(br.read_bits(5)?) + 1;
    let hclen = usize::from(br.read_bits(4)?) + 4;

    if hlit > 286 || hdist > 30 {
        return Err(HeyHoError::InvalidFormat(
            "invalid dynamic Huffman table sizes".into(),
        ));
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in CL_ORDER.iter().take(hclen) {
        cl_lengths[idx] = br.read_bits(3)? as u8;
    }
    let cl_tree = HuffmanTree::from_lengths(&cl_lengths)?;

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

    let lit_tree = HuffmanTree::from_lengths(&all_lengths[..hlit])?;
    let dist_tree = HuffmanTree::from_lengths(&all_lengths[hlit..])?;
    Ok((lit_tree, dist_tree))
}

/// Inflates a raw RFC 1951 DEFLATE stream while strictly enforcing `max_output_bytes`.
pub fn inflate_raw(input: &[u8], max_output_bytes: usize) -> Result<Vec<u8>> {
    let mut br = BitReader::new(input);
    let mut out = Vec::new();

    loop {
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

/// Compresses bytes into a raw RFC 1951 DEFLATE stream using LZ77 + Fixed Huffman.
#[must_use]
pub fn deflate_raw(input: &[u8]) -> Vec<u8> {
    let mut bw = BitWriter::new();
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    const NIL: usize = usize::MAX;
    let mut head = vec![NIL; 32768];
    let mut prev = vec![NIL; input.len()];
    let mut pos = 0usize;

    while pos < input.len() {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= input.len() {
            let h = hash3(input, pos);
            let mut cand = head[h];
            prev[pos] = cand;
            head[h] = pos;

            let max_len = (input.len() - pos).min(258);
            let mut steps = 0usize;
            while cand != NIL && steps < 32 {
                let dist = pos - cand;
                if dist > 32768 {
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
                cand = prev[cand];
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
                    prev[pos] = head[h];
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
}
