//! **`SafeLedger` / `PolyMorph` CRC-32** — IEEE 802.3 Checksum Engine.
//!
//! - **Crate / Layer:** `heyho-core` (Archive & Integrity Primitives)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; compile-time `const fn` lookup table,
//!   deterministic constant-memory streaming updates.
//! - **Key Public APIs:** `Crc32Hasher`, `crc32`.
//!
//! Computes standard IEEE 802.3 CRC-32 checksums (check value `0xCBF43926` for `"123456789"`)
//! used by the pure-Rust ZIP reader/writer across `.docx`, `.odt`, `.pptx`, `.xlsx`, `.epub`, and `.hhbackup.zip`.

// Compile-time 256-entry lookup table for the reflected IEEE 802.3 CRC-32 polynomial
// (`0xEDB88320`, bit-reversal of `0x04C11DB7`), avoiding any runtime initialization or allocation.
const fn build_crc32_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_TABLE: [u32; 256] = build_crc32_table();

/// Streaming IEEE 802.3 CRC-32 hasher.
#[derive(Clone, Debug)]
pub struct Crc32Hasher {
    crc: u32,
}

impl Default for Crc32Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Crc32Hasher {
    /// Creates a new CRC-32 hasher initialized to `0xffff_ffff`.
    #[must_use]
    pub fn new() -> Self {
        Self { crc: 0xffff_ffff }
    }

    /// Feeds bytes into the running CRC-32 state.
    pub fn update(&mut self, data: &[u8]) {
        let mut crc = self.crc;
        for &byte in data {
            let idx = ((crc ^ u32::from(byte)) & 0xff) as usize;
            crc = (crc >> 8) ^ CRC32_TABLE[idx];
        }
        self.crc = crc;
    }

    /// Finalizes and returns the IEEE 802.3 CRC-32 checksum.
    #[must_use]
    pub fn finalize(self) -> u32 {
        // Post-conditioning XOR with `0xFFFF_FFFF` completes the standard IEEE 802.3 CRC-32 framing.
        !self.crc
    }
}

/// Computes the IEEE 802.3 CRC-32 checksum of `data`.
#[must_use]
pub fn crc32(data: &[u8]) -> u32 {
    let mut h = Crc32Hasher::new();
    h.update(data);
    h.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0x0000_0000);
    }

    #[test]
    fn streaming_matches_oneshot() {
        let data = b"Hey-Ho streaming CRC-32 verification payload 0123456789";
        let mut h = Crc32Hasher::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finalize(), crc32(data));
    }
}
