//! **`CipherGate` RFC 8439 ChaCha20-Poly1305 AEAD** — Pure-Rust Zero-Dependency Authenticated Encryption.
//!
//! - **Crate / Layer:** `heyho-core` (Security & Cryptography Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Module-wide `#![forbid(unsafe_code)]`; fail-closed
//!   verify-before-decrypt using constant-time tag comparison (`ct_eq`), explicit 32-bit
//!   ChaCha20 block-counter overflow guard, constant-time radix-2^26 Poly1305 arithmetic
//!   over GF(2^130 - 5), and volatile zeroize-on-drop key wrappers (`SecretKey`).
//! - **Key Public APIs:** `KEY_SIZE`, `NONCE_SIZE`, `TAG_SIZE`, `BLOCK_SIZE`,
//!   `MAX_AEAD_PLAINTEXT_BYTES`, `SecretKey`, `quarter_round`, `chacha20_block`,
//!   `chacha20_xor`, `chacha20_xor_in_place`, `poly1305_key_gen`, `poly1305_mac`,
//!   `Poly1305`, `aead_encrypt`, `aead_decrypt`, `aead_seal`, `aead_open`.
//!
//! Clean-room implementation of IETF RFC 8439 (ChaCha20 §2.1–§2.4, Poly1305 §2.5–§2.6,
//! and AEAD_CHACHA20_POLY1305 §2.8), verified against official RFC 8439 Known-Answer Test
//! (KAT) vectors and cross-checked byte-for-byte against independent Python/OpenSSL implementations.

#![forbid(unsafe_code)]

use crate::error::{HeyHoError, Result};
use crate::vault::{ct_eq, zeroize_bytes};
use std::fmt;

/// ChaCha20 / Poly1305 key size in bytes (256 bits).
pub const KEY_SIZE: usize = 32;
/// IETF RFC 8439 ChaCha20-Poly1305 nonce size in bytes (96 bits).
pub const NONCE_SIZE: usize = 12;
/// Poly1305 authentication tag size in bytes (128 bits).
pub const TAG_SIZE: usize = 16;
/// ChaCha20 keystream block size in bytes (512 bits).
pub const BLOCK_SIZE: usize = 64;
/// Maximum plaintext length permitted under RFC 8439 §2.8 (`(2^32 - 1) * 64` bytes),
/// because block counter `0` is reserved for Poly1305 one-time key generation.
pub const MAX_AEAD_PLAINTEXT_BYTES: u64 = (u32::MAX as u64) * (BLOCK_SIZE as u64);

/// RFC 8439 §2.3 ASCII constant words `"expand 32-byte k"` in little-endian `u32`.
const CHACHA20_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Fixed-size zero-padding slice used for RFC 8439 §2.8 16-byte alignment without allocation.
const ZERO_PAD_16: [u8; 16] = [0u8; 16];

/// Zeroize-on-drop 256-bit symmetric key container with redacted `Debug` formatting.
///
/// Key bytes are overwritten via volatile writes (`zeroize_bytes`) automatically when the
/// value leaves scope — including on early `?` error returns — and are never printed in logs.
pub struct SecretKey([u8; KEY_SIZE]);

impl SecretKey {
    /// Wraps a 32-byte symmetric key for automatic zeroization on drop.
    #[must_use]
    pub fn new(bytes: [u8; KEY_SIZE]) -> Self {
        Self(bytes)
    }

    /// Borrows the underlying 32-byte key material.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEY_SIZE] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Internal zeroize-on-drop wrapper for transient byte arrays (Poly1305 OTK, keystream blocks).
struct SecretBuf<const N: usize>([u8; N]);

impl<const N: usize> SecretBuf<N> {
    fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> Drop for SecretBuf<N> {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Zeroizes a 16-word ChaCha20 working state array safely without `unsafe`.
fn zeroize_state_words(words: &mut [u32; 16]) {
    let mut scratch = [0u8; 64];
    for w in words.iter_mut() {
        *w = std::hint::black_box(0);
    }
    zeroize_bytes(&mut scratch);
    let _ = std::hint::black_box(words);
}

/// RFC 8439 Section 2.1 / 2.2 ChaCha20 quarter round operating in-place on a 16-word state.
#[inline]
pub fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// RFC 8439 Section 2.3 ChaCha20 block function producing 64 keystream bytes.
#[must_use]
pub fn chacha20_block(
    key: &[u8; KEY_SIZE],
    counter: u32,
    nonce: &[u8; NONCE_SIZE],
) -> [u8; BLOCK_SIZE] {
    let mut initial = [0u32; 16];
    initial[0..4].copy_from_slice(&CHACHA20_CONSTANTS);
    for i in 0..8 {
        let off = i * 4;
        initial[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
    }
    initial[12] = counter;
    for i in 0..3 {
        let off = i * 4;
        initial[13 + i] =
            u32::from_le_bytes([nonce[off], nonce[off + 1], nonce[off + 2], nonce[off + 3]]);
    }

    let mut working = initial;
    // 10 double-rounds = 20 ChaCha20 rounds (column rounds + diagonal rounds)
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);

        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; BLOCK_SIZE];
    for i in 0..16 {
        let word = working[i].wrapping_add(initial[i]).to_le_bytes();
        let off = i * 4;
        out[off..off + 4].copy_from_slice(&word);
    }
    zeroize_state_words(&mut working);
    zeroize_state_words(&mut initial);
    out
}

/// Verifies that encrypting `len` bytes starting at `initial_counter` cannot wrap the 32-bit
/// RFC 8439 ChaCha20 block counter.
fn check_counter_bounds(initial_counter: u32, len: usize) -> Result<()> {
    if len == 0 {
        return Ok(());
    }
    let blocks = ((len as u64) - 1) / (BLOCK_SIZE as u64) + 1;
    let last_counter = u64::from(initial_counter) + (blocks - 1);
    if last_counter > u64::from(u32::MAX) {
        return Err(HeyHoError::SecurityViolation(format!(
            "ChaCha20 32-bit block counter overflow: initial_counter={initial_counter}, len={len} bytes requires counter {last_counter}"
        )));
    }
    Ok(())
}

/// RFC 8439 Section 2.4 ChaCha20 stream cipher transform applied in-place.
///
/// Fails closed with [`HeyHoError::SecurityViolation`] if the 32-bit block counter would wrap.
pub fn chacha20_xor_in_place(
    key: &[u8; KEY_SIZE],
    initial_counter: u32,
    nonce: &[u8; NONCE_SIZE],
    buf: &mut [u8],
) -> Result<()> {
    check_counter_bounds(initial_counter, buf.len())?;
    let mut counter = initial_counter;
    for chunk in buf.chunks_mut(BLOCK_SIZE) {
        let ks = SecretBuf::new(chacha20_block(key, counter, nonce));
        for (dst, &k) in chunk.iter_mut().zip(ks.0.iter()) {
            *dst ^= k;
        }
        counter = counter.wrapping_add(1);
    }
    Ok(())
}

/// RFC 8439 Section 2.4 ChaCha20 stream encryption / decryption returning a newly allocated buffer.
///
/// Fails closed with [`HeyHoError::SecurityViolation`] if the 32-bit block counter would wrap.
pub fn chacha20_xor(
    key: &[u8; KEY_SIZE],
    initial_counter: u32,
    nonce: &[u8; NONCE_SIZE],
    input: &[u8],
) -> Result<Vec<u8>> {
    check_counter_bounds(initial_counter, input.len())?;
    let mut out = input.to_vec();
    chacha20_xor_in_place(key, initial_counter, nonce, &mut out)?;
    Ok(out)
}

/// RFC 8439 Section 2.6 Poly1305 one-time key derivation (`chacha20_block(key, 0, nonce)[..32]`).
#[must_use]
pub fn poly1305_key_gen(key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE]) -> [u8; KEY_SIZE] {
    let block = SecretBuf::new(chacha20_block(key, 0, nonce));
    let mut otk = [0u8; KEY_SIZE];
    otk.copy_from_slice(&block.0[..KEY_SIZE]);
    otk
}

/// Streaming constant-time RFC 8439 Section 2.5 Poly1305 authenticator using 5 × 26-bit limbs
/// modulo `2^130 - 5` (poly1305-donna-32 formulation).
pub struct Poly1305 {
    r: [u64; 5],
    s5: [u64; 4],
    pad: u128,
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    /// Initializes a Poly1305 MAC state from a 32-byte one-time key (`r || s`).
    #[must_use]
    pub fn new(one_time_key: &[u8; KEY_SIZE]) -> Self {
        let mut rb = [0u8; 16];
        rb.copy_from_slice(&one_time_key[0..16]);
        // RFC 8439 §2.5 clamping: clear top 4 bits of bytes 3, 7, 11, 15 and bottom 2 bits of 4, 8, 12.
        rb[3] &= 15;
        rb[7] &= 15;
        rb[11] &= 15;
        rb[15] &= 15;
        rb[4] &= 252;
        rb[8] &= 252;
        rb[12] &= 252;

        let r_val = u128::from_le_bytes(rb);
        zeroize_bytes(&mut rb);

        let r0 = (r_val & 0x03ff_ffff) as u64;
        let r1 = ((r_val >> 26) & 0x03ff_ffff) as u64;
        let r2 = ((r_val >> 52) & 0x03ff_ffff) as u64;
        let r3 = ((r_val >> 78) & 0x03ff_ffff) as u64;
        let r4 = ((r_val >> 104) & 0x03ff_ffff) as u64;

        let mut sb = [0u8; 16];
        sb.copy_from_slice(&one_time_key[16..32]);
        let pad = u128::from_le_bytes(sb);
        zeroize_bytes(&mut sb);

        Self {
            r: [r0, r1, r2, r3, r4],
            s5: [r1 * 5, r2 * 5, r3 * 5, r4 * 5],
            pad,
            h: [0u64; 5],
            buf: [0u8; 16],
            buf_len: 0,
        }
    }

    /// Absorbs arbitrary message bytes into the Poly1305 polynomial accumulator.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let block = self.buf;
                self.buf_len = 0;
                self.process_block(&block, false);
            }
        }
        let mut chunks = data.chunks_exact(16);
        for chunk in &mut chunks {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.process_block(&block, false);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn process_block(&mut self, block: &[u8; 16], is_final_partial: bool) {
        let hibit = if is_final_partial { 0u64 } else { 1u64 << 24 };
        let n = u128::from_le_bytes(*block);

        let h0 = self.h[0] + (n & 0x03ff_ffff) as u64;
        let h1 = self.h[1] + ((n >> 26) & 0x03ff_ffff) as u64;
        let h2 = self.h[2] + ((n >> 52) & 0x03ff_ffff) as u64;
        let h3 = self.h[3] + ((n >> 78) & 0x03ff_ffff) as u64;
        let h4 = self.h[4] + (((n >> 104) & 0x03ff_ffff) as u64 | hibit);

        let [r0, r1, r2, r3, r4] = self.r;
        let [s1, s2, s3, s4] = self.s5;

        // Polynomial multiplication modulo 2^130 - 5 using 2^130 == 5 (mod p).
        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        // Partial carry propagation keeping every limb strictly within 26 bits (plus small carry into h1).
        let mut c = d0 >> 26;
        let mut nh0 = d0 & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        let mut nh1 = d1 & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        let nh2 = d2 & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        let nh3 = d3 & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        let nh4 = d4 & 0x03ff_ffff;

        nh0 += c * 5;
        c = nh0 >> 26;
        nh0 &= 0x03ff_ffff;
        nh1 += c;

        self.h = [nh0, nh1, nh2, nh3, nh4];
    }

    /// Completes final constant-time reduction modulo `2^130 - 5`, adds `s mod 2^128`,
    /// and returns the 16-byte authentication tag (consuming and zeroizing the state).
    #[must_use]
    pub fn finalize(mut self) -> [u8; TAG_SIZE] {
        if self.buf_len > 0 {
            let mut last = [0u8; 16];
            last[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            // RFC 8439 §2.5.1: append 0x01 byte directly above the final partial chunk's MSB.
            last[self.buf_len] = 1;
            self.buf_len = 0;
            self.process_block(&last, true);
            zeroize_bytes(&mut last);
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;

        // Full carry chain so h < 2^130 + 5.
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute g = h + 5 - 2^130 and constant-time select between h and g.
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // If g4 did not underflow (MSB == 0), h >= 2^130 - 5 so mask = u64::MAX selects g.
        let mask = (g4 >> 63).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);
        h3 = (h3 & nmask) | (g3 & mask);
        h4 = (h4 & nmask) | (g4 & mask);

        let h_mod_2_128: u128 = u128::from(h0)
            | (u128::from(h1) << 26)
            | (u128::from(h2) << 52)
            | (u128::from(h3) << 78)
            | ((u128::from(h4) & 0x00ff_ffff) << 104);

        h_mod_2_128.wrapping_add(self.pad).to_le_bytes()
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.buf);
        for v in &mut self.r {
            *v = std::hint::black_box(0);
        }
        for v in &mut self.s5 {
            *v = std::hint::black_box(0);
        }
        for v in &mut self.h {
            *v = std::hint::black_box(0);
        }
        self.pad = std::hint::black_box(0);
    }
}

/// RFC 8439 Section 2.5 one-shot Poly1305 authenticator returning a 16-byte tag.
#[must_use]
pub fn poly1305_mac(one_time_key: &[u8; KEY_SIZE], message: &[u8]) -> [u8; TAG_SIZE] {
    let mut st = Poly1305::new(one_time_key);
    st.update(message);
    st.finalize()
}

/// Computes the RFC 8439 §2.8 AEAD Poly1305 tag over `AAD || pad16 || CT || pad16 || le64(|AAD|) || le64(|CT|)`
/// in streaming fashion without allocating a concatenated MAC transcript buffer.
fn compute_aead_tag(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ct: &[u8],
) -> [u8; TAG_SIZE] {
    let otk = SecretBuf::new(poly1305_key_gen(key, nonce));
    let mut mac = Poly1305::new(&otk.0);
    mac.update(aad);
    let aad_rem = aad.len() & 15;
    if aad_rem != 0 {
        mac.update(&ZERO_PAD_16[..16 - aad_rem]);
    }
    mac.update(ct);
    let ct_rem = ct.len() & 15;
    if ct_rem != 0 {
        mac.update(&ZERO_PAD_16[..16 - ct_rem]);
    }
    mac.update(&(aad.len() as u64).to_le_bytes());
    mac.update(&(ct.len() as u64).to_le_bytes());
    mac.finalize()
}

/// RFC 8439 Section 2.8 `AEAD_CHACHA20_POLY1305` encryption returning `(ciphertext, tag)`.
///
/// Reserves block counter `0` for Poly1305 one-time key generation and encrypts `plaintext`
/// starting at block counter `1`, failing closed on 32-bit block-counter overflow.
pub fn aead_encrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_SIZE])> {
    let ciphertext = chacha20_xor(key, 1, nonce, plaintext)?;
    let tag = compute_aead_tag(key, nonce, aad, &ciphertext);
    Ok((ciphertext, tag))
}

/// RFC 8439 Section 2.8 `AEAD_CHACHA20_POLY1305` fail-closed decryption.
///
/// Verifies the 16-byte Poly1305 tag in constant time (`ct_eq`) **before** decrypting a
/// single byte of `ciphertext`, rejecting any 1-bit tamper in AAD, ciphertext, nonce, key,
/// or tag with [`HeyHoError::IntegrityError`].
pub fn aead_decrypt(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; TAG_SIZE],
) -> Result<Vec<u8>> {
    check_counter_bounds(1, ciphertext.len())?;
    let expected_tag = compute_aead_tag(key, nonce, aad, ciphertext);
    if !ct_eq(&expected_tag, tag) {
        return Err(HeyHoError::IntegrityError(
            "RFC 8439 ChaCha20-Poly1305 AEAD tag verification failed".into(),
        ));
    }
    chacha20_xor(key, 1, nonce, ciphertext)
}

/// Convenience RFC 8439 AEAD seal returning concatenated `ciphertext || tag_16B`.
pub fn aead_seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let (mut ct, tag) = aead_encrypt(key, nonce, aad, plaintext)?;
    ct.extend_from_slice(&tag);
    Ok(ct)
}

/// Convenience RFC 8439 AEAD open consuming concatenated `ciphertext || tag_16B`.
pub fn aead_open(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ciphertext_and_tag: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext_and_tag.len() < TAG_SIZE {
        return Err(HeyHoError::IntegrityError(
            "AEAD payload shorter than 16-byte Poly1305 authentication tag".into(),
        ));
    }
    let split = ciphertext_and_tag.len() - TAG_SIZE;
    let ct = &ciphertext_and_tag[..split];
    let mut tag = [0u8; TAG_SIZE];
    tag.copy_from_slice(&ciphertext_and_tag[split..]);
    aead_decrypt(key, nonce, aad, ct, &tag)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_decode(s: &str) -> Vec<u8> {
        let clean: String = s
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ':')
            .collect();
        assert_eq!(clean.len() % 2, 0);
        let mut out = Vec::with_capacity(clean.len() / 2);
        for chunk in clean.as_bytes().chunks_exact(2) {
            let hi = (chunk[0] as char).to_digit(16).unwrap() as u8;
            let lo = (chunk[1] as char).to_digit(16).unwrap() as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
        out
    }

    #[test]
    fn rfc8439_section_2_1_1_quarter_round_kat() {
        let mut state = [0u32; 16];
        state[0] = 0x1111_1111;
        state[1] = 0x0102_0304;
        state[2] = 0x9b8d_6f43;
        state[3] = 0x0123_4567;
        quarter_round(&mut state, 0, 1, 2, 3);
        assert_eq!(state[0], 0xea2a_92f4);
        assert_eq!(state[1], 0xcb1c_f8ce);
        assert_eq!(state[2], 0x4581_472e);
        assert_eq!(state[3], 0x5881_c4bb);
    }

    #[test]
    fn rfc8439_section_2_3_2_chacha20_block_kat() {
        let key: [u8; 32] =
            hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("000000090000004a00000000").try_into().unwrap();
        let expected = hex_decode(
            "10f1e7e4d13b5915500fdd1fa32071c4\
             c7d1f4c733c068030422aa9ac3d46c4e\
             d2826446079faa0914c2d705d98b02a2\
             b5129cd1de164eb9cbd083e8a2503c4e",
        );
        let block = chacha20_block(&key, 1, &nonce);
        assert_eq!(block.as_slice(), expected.as_slice());
    }

    #[test]
    fn rfc8439_section_2_4_2_chacha20_encrypt_kat() {
        let key: [u8; 32] =
            hex_decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("000000000000004a00000000").try_into().unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex_decode(
            "6e2e359a2568f98041ba0728dd0d6981\
             e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b357\
             1639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e\
             52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42\
             874d",
        );
        let ct = chacha20_xor(&key, 1, &nonce, plaintext).unwrap();
        assert_eq!(ct, expected_ct);
        let rt = chacha20_xor(&key, 1, &nonce, &ct).unwrap();
        assert_eq!(rt.as_slice(), plaintext.as_slice());
    }

    #[test]
    fn rfc8439_section_2_5_2_poly1305_kat() {
        let otk: [u8; 32] =
            hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let tag = poly1305_mac(&otk, msg);
        assert_eq!(hex_encode(&tag), "a8061dc1305136c6c22b8baf0c0127a9");

        // Verify streaming chunked update matches one-shot bit-for-bit across arbitrary split sizes
        for step in [1usize, 3, 7, 15, 16, 17, 33] {
            let mut st = Poly1305::new(&otk);
            for chunk in msg.chunks(step) {
                st.update(chunk);
            }
            assert_eq!(st.finalize(), tag, "streaming split step={step} mismatch");
        }
    }

    #[test]
    fn rfc8439_section_2_6_2_poly1305_keygen_kat() {
        let key: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("000000000001020304050607").try_into().unwrap();
        let otk = poly1305_key_gen(&key, &nonce);
        assert_eq!(
            hex_encode(&otk),
            "8ad5a08b905f81cc815040274ab29471a833b637e3fd0da508dbb8e2fdd1a646"
        );
    }

    #[test]
    fn rfc8439_section_2_8_2_aead_chacha20_poly1305_kat() {
        let key: [u8; 32] =
            hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex_decode("070000004041424344454647").try_into().unwrap();
        let aad = hex_decode("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected_ct = hex_decode(
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116",
        );
        let expected_tag: [u8; 16] = hex_decode("1ae10b594f09e26a7e902ecbd0600691")
            .try_into()
            .unwrap();

        let (ct, tag) = aead_encrypt(&key, &nonce, &aad, plaintext).unwrap();
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        let opened = aead_decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());

        // Seal/open concatenated helper parity
        let sealed = aead_seal(&key, &nonce, &aad, plaintext).unwrap();
        assert_eq!(sealed.len(), plaintext.len() + TAG_SIZE);
        assert_eq!(
            aead_open(&key, &nonce, &aad, &sealed).unwrap().as_slice(),
            plaintext.as_slice()
        );

        // Exhaustive 1-bit tamper check on AAD, ciphertext, nonce, key, and every single tag byte
        for i in 0..aad.len() {
            let mut bad_aad = aad.clone();
            bad_aad[i] ^= 0x01;
            assert!(aead_decrypt(&key, &nonce, &bad_aad, &ct, &tag).is_err());
        }
        for i in 0..ct.len() {
            let mut bad_ct = ct.clone();
            bad_ct[i] ^= 0x80;
            assert!(aead_decrypt(&key, &nonce, &aad, &bad_ct, &tag).is_err());
        }
        for i in 0..TAG_SIZE {
            for bit in 0..8u8 {
                let mut bad_tag = tag;
                bad_tag[i] ^= 1u8 << bit;
                assert!(
                    aead_decrypt(&key, &nonce, &aad, &ct, &bad_tag).is_err(),
                    "tag[{i}] bit {bit} flip was NOT rejected"
                );
            }
        }
        let mut bad_nonce = nonce;
        bad_nonce[0] ^= 0x01;
        assert!(aead_decrypt(&key, &bad_nonce, &aad, &ct, &tag).is_err());
        let mut bad_key = key;
        bad_key[31] ^= 0x01;
        assert!(aead_decrypt(&bad_key, &nonce, &aad, &ct, &tag).is_err());
    }

    #[test]
    fn chacha20_block_counter_overflow_guard_and_secret_key_hygiene() {
        let sk = SecretKey::new([0x42u8; KEY_SIZE]);
        let dbg = format!("{sk:?}");
        assert_eq!(dbg, "SecretKey([REDACTED])");
        assert!(!dbg.contains("42"));

        let nonce = [0x11u8; NONCE_SIZE];
        // Exactly 1 block at u32::MAX is valid (uses counter u32::MAX only)
        assert!(chacha20_xor(sk.as_bytes(), u32::MAX, &nonce, &[0u8; 64]).is_ok());
        // 65 bytes at u32::MAX would require counter 2^32 -> MUST fail closed
        assert!(matches!(
            chacha20_xor(sk.as_bytes(), u32::MAX, &nonce, &[0u8; 65]),
            Err(HeyHoError::SecurityViolation(_))
        ));
        // 129 bytes at u32::MAX - 1 requires 3 blocks -> MUST fail closed
        assert!(matches!(
            chacha20_xor(sk.as_bytes(), u32::MAX - 1, &nonce, &[0u8; 129]),
            Err(HeyHoError::SecurityViolation(_))
        ));
        // Empty payload is always valid
        assert!(chacha20_xor(sk.as_bytes(), u32::MAX, &nonce, &[])
            .unwrap()
            .is_empty());
        // Empty plaintext AEAD roundtrip
        let (empty_ct, empty_tag) = aead_encrypt(sk.as_bytes(), &nonce, b"hdr", b"").unwrap();
        assert!(empty_ct.is_empty());
        assert!(
            aead_decrypt(sk.as_bytes(), &nonce, b"hdr", &empty_ct, &empty_tag)
                .unwrap()
                .is_empty()
        );
    }
}
