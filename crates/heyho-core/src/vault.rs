//! **`CipherGate` & `ShieldScan`** — Authenticated `.hhvault` Encryption, Project Gate, Rootless Guard & Privacy/Phishing Scanners.
//!
//! - **Crate / Layer:** `heyho-core` (Security, Cryptography, Rootless Policy & Pre-Export Hygiene Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Enforces strict unprivileged user-space execution via
//!   `enforce_rootless_unprivileged` (zero-`unsafe` Linux `/proc/self/status` `Uid` parser, Unix
//!   elevation-env & `id -u` check, Windows system-account check); scoped `unsafe` restricted solely
//!   to `ptr::write_volatile` secret zeroization and Win32 `BCryptGenRandom` OS CSPRNG FFI.
//! - **Key Public APIs:** `VAULT_MAGIC`, `VAULT_V2_MAGIC`, `VAULT_VERSION`, `VAULT_VERSION_V2`,
//!   `VAULT_V2_HEADER_SIZE`, `VAULT_V2_AEAD_TAG_SIZE`, `DEFAULT_PBKDF2_ITERS`,
//!   `MIN_VAULT_V2_PBKDF2_ITERS`, `zeroize_bytes`, `ct_eq`, `hmac_sha256`, `pbkdf2_hmac_sha256`,
//!   `hkdf_extract`, `hkdf_expand`, `hkdf_sha256`, `derive_ciphergate_v2_subkeys`,
//!   `derive_vault_v2_aead_key`, `random_bytes`, `csprng_bytes`, `sha256_ctr_xor`,
//!   `encrypt_vault_bytes`, `encrypt_vault_bytes_v2`, `encrypt_vault_v2_aead`,
//!   `encrypt_vault_v2_aead_with_iters`, `decrypt_vault_v2_aead`, `decrypt_vault_bytes`,
//!   `decrypt_vault_bytes_with_aad`, `inspect_vault_envelope`, `seal_path_to_vault_v2`,
//!   `seal_path_to_vault_v2_aead`, `unseal_vault_to_dir`, `unseal_vault_to_dir_with_aad`,
//!   `ProjectPasswordGate`, `PrivacyPreflightScanner`, `scan_phishing_and_scam_links`,
//!   `enforce_rootless_unprivileged`, `validate_rootless_environment`.
//!
//! Implements CipherGate Vault v2 AEAD (`HHVAULT2`: 600,000-iteration PBKDF2-HMAC-SHA256 +
//! RFC 5869 HKDF-SHA256 domain separation + pure-Rust RFC 8439 ChaCha20-Poly1305 AEAD with
//! authenticated header & optional external AAD) alongside 100% backward-compatible CipherGate
//! v1/v2 Encrypt-then-MAC (`HHVAULT1`) reading/decrypting, Unix `0600` exponential-backoff
//! project password gating, read-only redacted PII preflight scanning, and anti-phishing /
//! homograph link detection.

use crate::chacha20_poly1305::{
    aead_decrypt as chacha_aead_decrypt, aead_encrypt as chacha_aead_encrypt, SecretKey,
    NONCE_SIZE as AEAD_NONCE_SIZE, TAG_SIZE as AEAD_TAG_SIZE,
};
use crate::error::{HeyHoError, Result};
#[cfg(not(unix))]
use crate::fs_safe::atomic_write;
use crate::fs_safe::{atomic_write_bytes, safe_join};
use crate::json::{parse_json, JsonValue};
use crate::sha256::Sha256;
use crate::zip::{ZipReader, ZipWriter};
use std::collections::{BTreeMap, HashSet};
use std::fs;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Magic bytes identifying a `hey-ho` encrypted project vault (legacy v1 and HKDF-EtM v2 envelopes).
pub const VAULT_MAGIC: &[u8; 8] = b"HHVAULT1";
/// Magic bytes identifying a CipherGate Vault v2 AEAD (`HHVAULT2`, RFC 8439 ChaCha20-Poly1305) envelope.
pub const VAULT_V2_MAGIC: &[u8; 8] = b"HHVAULT2";
/// Fixed 48-byte binary header size of `HHVAULT2` AEAD envelopes.
pub const VAULT_V2_HEADER_SIZE: usize = 48;
/// Poly1305 AEAD authentication tag size in bytes (`16`).
pub const VAULT_V2_AEAD_TAG_SIZE: usize = AEAD_TAG_SIZE;
/// `HHVAULT2` header version byte (`2`).
pub const VAULT_V2_FORMAT_VERSION: u8 = 2;
/// `HHVAULT2` cipher suite identifier for IETF RFC 8439 `ChaCha20-Poly1305` (`1`).
pub const VAULT_V2_CIPHER_CHACHA20_POLY1305: u8 = 1;
/// `HHVAULT2` KDF identifier for PBKDF2-HMAC-SHA256 + RFC 5869 HKDF-SHA256 (`1`).
pub const VAULT_V2_KDF_PBKDF2_SHA256: u8 = 1;
/// RFC 5869 HKDF info prefix binding `HHVAULT2` AEAD keys to `(version, cipher_id, kdf_id)`.
pub const HHVAULT2_AEAD_INFO_PREFIX: &[u8] = b"HHVAULT2-AEAD-KEY-v2|";
/// Legacy v1 vault envelope format version (HMAC-SHA256 subkeys).
pub const VAULT_VERSION: u16 = 1;
/// CipherGate v2 HKDF-EtM vault envelope format version under `HHVAULT1` magic.
pub const VAULT_VERSION_V2: u16 = 2;
/// Maximum output keying material length permitted by RFC 5869 HKDF-SHA256 (`255 * 32 = 8160` bytes).
pub const HKDF_MAX_OUTPUT_LEN: usize = 255 * 32;
/// RFC 5869 HKDF info label for CipherGate v2 encryption subkey derivation.
pub const CIPHERGATE_V2_ENC_INFO: &[u8] = b"heyho-ciphergate-v2-enc";
/// RFC 5869 HKDF info label for CipherGate v2 MAC subkey derivation.
pub const CIPHERGATE_V2_MAC_INFO: &[u8] = b"heyho-ciphergate-v2-mac";
/// OWASP-recommended PBKDF2-HMAC-SHA256 iteration count (600,000).
pub const DEFAULT_PBKDF2_ITERS: u32 = 600_000;
/// Minimum permitted PBKDF2 iterations for legacy `HHVAULT1` key stretching.
pub const MIN_PBKDF2_ITERS: u32 = 1_000;
/// Minimum permitted PBKDF2 iterations for `HHVAULT2` AEAD vaults (configurable `>= 10,000` for tests).
pub const MIN_VAULT_V2_PBKDF2_ITERS: u32 = 10_000;
/// Maximum permitted PBKDF2 iterations (prevents crafted-header CPU DoS).
pub const MAX_PBKDF2_ITERS: u32 = 2_000_000;

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        h_algorithm: *mut core::ffi::c_void,
        pb_buffer: *mut u8,
        cb_buffer: u32,
        dw_flags: u32,
    ) -> i32;
}

/// Volatile memory zeroization helper for cryptographic key material.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an owned byte in `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Constant-time byte-slice equality check (prevents timing side-channels on MAC checks).
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // Accumulate XOR differences across EVERY byte using `black_box` to defeat compiler
    // short-circuiting so MAC comparison timing never leaks prefix match length.
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let (inner_base, outer_base) = hmac_sha256_key_states(key);
    hmac_sha256_with_states(&inner_base, &outer_base, data)
}

/// Computes lowercase hex HMAC-SHA256 digest.
#[must_use]
pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    bytes_to_hex(&hmac_sha256(key, data))
}

/// Streaming HMAC-SHA256 over two slices (e.g., header || ciphertext).
#[must_use]
pub fn hmac_sha256_two(key: &[u8], part1: &[u8], part2: &[u8]) -> [u8; 32] {
    let (mut inner, mut outer) = hmac_sha256_key_states(key);
    inner.update(part1);
    inner.update(part2);
    let inner_digest = inner.finalize();
    outer.update(&inner_digest);
    outer.finalize()
}

fn hmac_sha256_key_states(key: &[u8]) -> (Sha256, Sha256) {
    let mut kblock = [0u8; 64];
    if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        kblock[..32].copy_from_slice(&h.finalize());
    } else {
        kblock[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= kblock[i];
        opad[i] ^= kblock[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    let mut outer = Sha256::new();
    outer.update(&opad);
    zeroize_bytes(&mut kblock);
    zeroize_bytes(&mut ipad);
    zeroize_bytes(&mut opad);
    (inner, outer)
}

fn hmac_sha256_with_states(inner_base: &Sha256, outer_base: &Sha256, data: &[u8]) -> [u8; 32] {
    let mut inner = inner_base.clone();
    inner.update(data);
    let inner_digest = inner.finalize();
    let mut outer = outer_base.clone();
    outer.update(&inner_digest);
    outer.finalize()
}

/// Pure-Rust RFC 2898 PBKDF2-HMAC-SHA256 key derivation with precomputed HMAC block states.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let iters = iterations.max(1);
    let (inner_base, outer_base) = hmac_sha256_key_states(password);
    let blocks = dk_len.div_ceil(32);
    let mut out = Vec::with_capacity(blocks * 32);

    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&[0u8; 4]);

    for block_idx in 1..=(blocks as u32) {
        let sl = salt.len();
        salt_block[sl..sl + 4].copy_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac_sha256_with_states(&inner_base, &outer_base, &salt_block);
        let mut t = u;
        for _ in 1..iters {
            u = hmac_sha256_with_states(&inner_base, &outer_base, &u);
            for j in 0..32 {
                t[j] ^= u[j];
            }
        }
        out.extend_from_slice(&t);
        zeroize_bytes(&mut u);
        zeroize_bytes(&mut t);
    }
    out.truncate(dk_len);
    out
}

/// Pure-Rust RFC 5869 Section 2.2 `HKDF-Extract(salt, IKM) -> PRK` using HMAC-SHA256.
///
/// When `salt` is empty, RFC 5869 specifies a string of `HashLen` (32) zero octets.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        let zeros = [0u8; 32];
        hmac_sha256(&zeros, ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// Pure-Rust RFC 5869 Section 2.3 `HKDF-Expand(PRK, info, L) -> OKM` using HMAC-SHA256.
///
/// Rejects `okm_len > 255 * 32` (`8160` bytes) per RFC 5869 and zeroizes intermediate
/// chaining blocks before returning.
pub fn hkdf_expand(prk: &[u8], info: &[u8], okm_len: usize) -> Result<Vec<u8>> {
    if okm_len > HKDF_MAX_OUTPUT_LEN {
        return Err(HeyHoError::SecurityViolation(format!(
            "HKDF-SHA256 output length ({okm_len}) exceeds RFC 5869 maximum ({HKDF_MAX_OUTPUT_LEN})"
        )));
    }
    if okm_len == 0 {
        return Ok(Vec::new());
    }
    let blocks = okm_len.div_ceil(32);
    let (inner_base, outer_base) = hmac_sha256_key_states(prk);
    let mut okm = Vec::with_capacity(blocks * 32);
    let mut t_prev = [0u8; 32];

    // RFC 5869 §2.3 chaining: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i), with T(0) = empty.
    // Zeroize every intermediate digest and chaining state before returning OKM.
    for counter in 1..=(blocks as u8) {
        let mut inner = inner_base.clone();
        if counter > 1 {
            inner.update(&t_prev);
        }
        inner.update(info);
        inner.update(&[counter]);
        let mut inner_digest = inner.finalize();

        let mut outer = outer_base.clone();
        outer.update(&inner_digest);
        let mut t = outer.finalize();

        okm.extend_from_slice(&t);
        t_prev.copy_from_slice(&t);
        zeroize_bytes(&mut inner_digest);
        zeroize_bytes(&mut t);
    }

    zeroize_bytes(&mut t_prev);
    okm.truncate(okm_len);
    Ok(okm)
}

/// Pure-Rust RFC 5869 one-shot `HKDF-SHA256(salt, IKM, info, L) -> OKM`.
///
/// Extracts a 32-byte pseudorandom key, expands `okm_len` bytes, and zeroizes the PRK.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm_len: usize) -> Result<Vec<u8>> {
    let mut prk = hkdf_extract(salt, ikm);
    let okm = hkdf_expand(&prk, info, okm_len);
    zeroize_bytes(&mut prk);
    okm
}

/// Derives CipherGate v2 domain-separated encryption and MAC subkeys via RFC 5869 HKDF-SHA256
/// using `heyho-ciphergate-v2-enc` and `heyho-ciphergate-v2-mac`.
pub fn derive_ciphergate_v2_subkeys(
    master_key: &[u8],
    salt: &[u8],
) -> Result<([u8; 32], [u8; 32])> {
    // Domain separation invariant: extract once from `(salt, master_key)` into a single PRK,
    // then expand two cryptographically independent 32-byte subkeys under distinct `info` labels
    // so CTR keystream blocks can never collide with Encrypt-then-MAC authentication tags.
    let mut prk = hkdf_extract(salt, master_key);
    let enc_res = hkdf_expand(&prk, CIPHERGATE_V2_ENC_INFO, 32);
    let mac_res = hkdf_expand(&prk, CIPHERGATE_V2_MAC_INFO, 32);
    zeroize_bytes(&mut prk);

    let mut enc_vec = enc_res?;
    let mut mac_vec = mac_res?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    enc_key.copy_from_slice(&enc_vec[..32]);
    mac_key.copy_from_slice(&mac_vec[..32]);
    zeroize_bytes(&mut enc_vec);
    zeroize_bytes(&mut mac_vec);
    Ok((enc_key, mac_key))
}

/// Generates `N` cryptographically strong random bytes strictly from the OS CSPRNG:
/// - Unix: `/dev/urandom`
/// - Windows: `BCryptGenRandom` (`BCRYPT_USE_SYSTEM_PREFERRED_RNG`, linked against `bcrypt`)
///
/// Never falls back to predictable timestamps, PIDs, or stack addresses: returns `Err`
/// if OS cryptographic entropy cannot be obtained.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    if N == 0 {
        return Ok(buf);
    }
    #[cfg(unix)]
    {
        let mut f = File::open("/dev/urandom").map_err(|e| {
            HeyHoError::SecurityViolation(format!("OS CSPRNG /dev/urandom unavailable: {e}"))
        })?;
        f.read_exact(&mut buf).map_err(|e| {
            HeyHoError::SecurityViolation(format!("OS CSPRNG /dev/urandom read failed: {e}"))
        })?;
        Ok(buf)
    }
    #[cfg(windows)]
    {
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let len = u32::try_from(N).map_err(|_| {
            HeyHoError::SecurityViolation("CSPRNG byte length exceeds u32::MAX".into())
        })?;
        // SAFETY: `buf` is a valid mutable byte array of length `len`; passing a null
        // algorithm handle is the documented Win32 CNG contract when
        // `BCRYPT_USE_SYSTEM_PREFERRED_RNG` is specified.
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                buf.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        if status < 0 {
            return Err(HeyHoError::SecurityViolation(format!(
                "Windows BCryptGenRandom OS CSPRNG failed (NTSTATUS 0x{:08x})",
                status as u32
            )));
        }
        Ok(buf)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(HeyHoError::SecurityViolation(
            "no OS CSPRNG implementation available on this platform".into(),
        ))
    }
}

/// Alias for [`random_bytes`] backed strictly by the OS CSPRNG
/// (`/dev/urandom` on Unix, `BCryptGenRandom` on Windows).
pub fn csprng_bytes<const N: usize>() -> Result<[u8; N]> {
    random_bytes::<N>()
}

/// Authenticated SHA-256 PRF-CTR stream cipher XOR transform.
///
/// Keystream block `i` = `HMAC-SHA256(enc_key, "HHCTR1" || nonce || i.to_be_bytes())`.
#[must_use]
pub fn sha256_ctr_xor(enc_key: &[u8; 32], nonce: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let (inner_base, outer_base) = hmac_sha256_key_states(enc_key);
    let mut out = vec![0u8; data.len()];
    let mut block_input = [0u8; 6 + 16 + 8];
    block_input[0..6].copy_from_slice(b"HHCTR1");
    block_input[6..22].copy_from_slice(nonce);

    for (ctr, (src_chunk, dst_chunk)) in data.chunks(32).zip(out.chunks_mut(32)).enumerate() {
        block_input[22..30].copy_from_slice(&(ctr as u64).to_be_bytes());
        let mut ks = hmac_sha256_with_states(&inner_base, &outer_base, &block_input);
        for i in 0..src_chunk.len() {
            dst_chunk[i] = src_chunk[i] ^ ks[i];
        }
        zeroize_bytes(&mut ks);
    }
    out
}

/// Encrypts `plaintext` into a `.hhvault` v1 authenticated envelope using PBKDF2-HMAC-SHA256
/// with [`DEFAULT_PBKDF2_ITERS`] (600,000 iterations), SHA-256 CTR, and Encrypt-then-MAC HMAC-SHA256.
pub fn encrypt_vault_bytes(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    encrypt_vault_bytes_with_iters(plaintext, passphrase, DEFAULT_PBKDF2_ITERS)
}

/// Encrypts `plaintext` into a `.hhvault` v1 authenticated envelope with explicit PBKDF2 iterations.
pub fn encrypt_vault_bytes_with_iters(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>> {
    encrypt_vault_bytes_versioned(plaintext, passphrase, iterations, VAULT_VERSION)
}

/// Encrypts `plaintext` into a `.hhvault` CipherGate v2 authenticated envelope using
/// PBKDF2-HMAC-SHA256 (600,000 iterations) + RFC 5869 HKDF-SHA256 domain-separated subkeys
/// (`heyho-ciphergate-v2-enc` / `heyho-ciphergate-v2-mac`), SHA-256 CTR, and Encrypt-then-MAC.
pub fn encrypt_vault_bytes_v2(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    encrypt_vault_bytes_v2_with_iters(plaintext, passphrase, DEFAULT_PBKDF2_ITERS)
}

/// Encrypts `plaintext` into a `.hhvault` CipherGate v2 authenticated envelope with explicit PBKDF2 iterations.
pub fn encrypt_vault_bytes_v2_with_iters(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<Vec<u8>> {
    encrypt_vault_bytes_versioned(plaintext, passphrase, iterations, VAULT_VERSION_V2)
}

fn encrypt_vault_bytes_versioned(
    plaintext: &[u8],
    passphrase: &str,
    iterations: u32,
    version: u16,
) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "vault passphrase must not be empty".into(),
        ));
    }
    if !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        return Err(HeyHoError::SecurityViolation(format!(
            "PBKDF2 iterations ({iterations}) outside safe bounds ({MIN_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
        )));
    }
    let salt: [u8; 16] = random_bytes()?;
    let nonce: [u8; 16] = random_bytes()?;
    let mut master = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, iterations, 32);
    let (mut enc_key, mut mac_key) = match version {
        VAULT_VERSION => (
            hmac_sha256(&master, b"HHVAULT-ENC-V1"),
            hmac_sha256(&master, b"HHVAULT-MAC-V1"),
        ),
        VAULT_VERSION_V2 => match derive_ciphergate_v2_subkeys(&master, &salt) {
            Ok(keys) => keys,
            Err(e) => {
                zeroize_bytes(&mut master);
                return Err(e);
            }
        },
        other => {
            zeroize_bytes(&mut master);
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported .hhvault version {other}"
            )));
        }
    };

    let ciphertext = sha256_ctr_xor(&enc_key, &nonce, plaintext);

    // Header: magic (8) + version (2) + iters (4) + salt (16) + nonce (16) + ct_len (8) = 54 bytes
    let mut header = Vec::with_capacity(54);
    header.extend_from_slice(VAULT_MAGIC);
    header.extend_from_slice(&version.to_be_bytes());
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());

    let tag = hmac_sha256_two(&mac_key, &header, &ciphertext);

    zeroize_bytes(&mut master);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);

    let mut out = Vec::with_capacity(header.len() + ciphertext.len() + 32);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Vault envelope header metadata parsed without decrypting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u16,
    pub iterations: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; 16],
    pub ciphertext_len: usize,
}

fn parse_fixed_bytes<const N: usize>(slice: &[u8], label: &str) -> Result<[u8; N]> {
    let Ok(arr) = <[u8; N]>::try_from(slice) else {
        let msg = format!("invalid {label} length");
        return Err(HeyHoError::InvalidFormat(msg));
    };
    Ok(arr)
}

/// Parses and validates `.hhvault` header framing (v1 or v2) without touching plaintext.
pub fn parse_vault_header(vault_bytes: &[u8]) -> Result<VaultHeader> {
    if vault_bytes.len() < 54 + 32 {
        return Err(HeyHoError::InvalidFormat(
            "vault payload truncated (smaller than 86-byte minimum)".into(),
        ));
    }
    if &vault_bytes[0..8] != VAULT_MAGIC {
        return Err(HeyHoError::InvalidFormat(
            "invalid .hhvault magic header".into(),
        ));
    }
    let version = u16::from_be_bytes([vault_bytes[8], vault_bytes[9]]);
    if version != VAULT_VERSION && version != VAULT_VERSION_V2 {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported .hhvault version {version}"
        )));
    }
    let iterations = u32::from_be_bytes([
        vault_bytes[10],
        vault_bytes[11],
        vault_bytes[12],
        vault_bytes[13],
    ]);
    if !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        return Err(HeyHoError::SecurityViolation(format!(
            "vault header PBKDF2 iterations ({iterations}) outside safe bounds ({MIN_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
        )));
    }
    let salt = parse_fixed_bytes(&vault_bytes[14..30], "vault salt")?;
    let nonce = parse_fixed_bytes(&vault_bytes[30..46], "vault nonce")?;
    let ct_len_u64 = u64::from_be_bytes([
        vault_bytes[46],
        vault_bytes[47],
        vault_bytes[48],
        vault_bytes[49],
        vault_bytes[50],
        vault_bytes[51],
        vault_bytes[52],
        vault_bytes[53],
    ]);
    let ct_len = usize::try_from(ct_len_u64)
        .map_err(|_| HeyHoError::InvalidFormat("vault ciphertext length overflow".into()))?;
    let expected_total = 54usize.checked_add(ct_len).and_then(|v| v.checked_add(32));
    if expected_total != Some(vault_bytes.len()) {
        return Err(HeyHoError::IntegrityError(
            "vault envelope length mismatch (truncated or trailing bytes)".into(),
        ));
    }
    Ok(VaultHeader {
        version,
        iterations,
        salt,
        nonce,
        ciphertext_len: ct_len,
    })
}

/// Verifies authentication tag in constant time and decrypts `.hhvault` bytes across ALL
/// supported formats (`HHVAULT2` RFC 8439 ChaCha20-Poly1305 AEAD, plus 100% backward-compatible
/// `HHVAULT1` v1 HMAC-EtM and v2 HKDF-EtM).
pub fn decrypt_vault_bytes(vault_bytes: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    decrypt_vault_bytes_with_aad(vault_bytes, passphrase, &[])
}

/// Verifies authentication tag in constant time and decrypts `.hhvault` bytes with optional
/// external Associated Authenticated Data (`aad`).
///
/// Dispatches transparently between `HHVAULT2` AEAD (supporting arbitrary external `aad`) and
/// legacy `HHVAULT1` (v1/v2-HKDF, which rejects non-empty external `aad` fail-closed).
pub fn decrypt_vault_bytes_with_aad(
    vault_bytes: &[u8],
    passphrase: &str,
    aad: &[u8],
) -> Result<Vec<u8>> {
    if vault_bytes.len() >= 8 && &vault_bytes[0..8] == VAULT_V2_MAGIC {
        return decrypt_vault_v2_aead(vault_bytes, passphrase, aad);
    }
    if !aad.is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "external AAD is only supported for HHVAULT2 AEAD vaults".into(),
        ));
    }
    decrypt_vault_v1_bytes(vault_bytes, passphrase)
}

fn decrypt_vault_v1_bytes(vault_bytes: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    let hdr = parse_vault_header(vault_bytes)?;
    let ct_end = 54usize
        .checked_add(hdr.ciphertext_len)
        .ok_or_else(|| HeyHoError::IntegrityError("vault ciphertext offset overflow".into()))?;
    let header_slice = &vault_bytes[..54];
    let ct_slice = &vault_bytes[54..ct_end];
    let tag_slice = &vault_bytes[ct_end..];

    let mut master = pbkdf2_hmac_sha256(passphrase.as_bytes(), &hdr.salt, hdr.iterations, 32);
    let (mut enc_key, mut mac_key) = match hdr.version {
        VAULT_VERSION => (
            hmac_sha256(&master, b"HHVAULT-ENC-V1"),
            hmac_sha256(&master, b"HHVAULT-MAC-V1"),
        ),
        VAULT_VERSION_V2 => match derive_ciphergate_v2_subkeys(&master, &hdr.salt) {
            Ok(keys) => keys,
            Err(e) => {
                zeroize_bytes(&mut master);
                return Err(e);
            }
        },
        other => {
            zeroize_bytes(&mut master);
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported .hhvault version {other}"
            )));
        }
    };

    // Encrypt-then-MAC invariant: authenticate the full 54-byte header (magic, version, iterations,
    // salt, nonce, ciphertext length) concatenated with ciphertext, then compare in constant time
    // (`ct_eq`) BEFORE releasing ANY decrypted plaintext — defeating chosen-ciphertext, truncation,
    // and v2<->v1 version-downgrade tampering.
    let expected_tag = hmac_sha256_two(&mac_key, header_slice, ct_slice);
    let valid = ct_eq(&expected_tag, tag_slice);

    let result = if valid {
        Ok(sha256_ctr_xor(&enc_key, &hdr.nonce, ct_slice))
    } else {
        Err(HeyHoError::IntegrityError(
            "vault HMAC verification failed: wrong passphrase or tampered vault".into(),
        ))
    };

    zeroize_bytes(&mut master);
    zeroize_bytes(&mut enc_key);
    zeroize_bytes(&mut mac_key);
    result
}

// ---------------------------------------------------------------------------
// CipherGate Vault v2 AEAD (`HHVAULT2`: PBKDF2-HMAC-SHA256 + HKDF-SHA256 + RFC 8439 ChaCha20-Poly1305)
// ---------------------------------------------------------------------------

/// Parsed 48-byte header of a CipherGate Vault v2 AEAD (`HHVAULT2`) envelope.
///
/// Binary layout (network big-endian):
/// - `0..8`:   magic `b"HHVAULT2"`
/// - `8`:      version (`2`)
/// - `9`:      cipher_id (`1` = RFC 8439 ChaCha20-Poly1305)
/// - `10`:     kdf_id (`1` = PBKDF2-HMAC-SHA256 + RFC 5869 HKDF-SHA256)
/// - `11`:     flags (`0x00`; non-zero rejected fail-closed)
/// - `12..16`: iterations (`u32`, default `600_000`, valid `10_000..=2_000_000`)
/// - `16..20`: reserved (`u32 = 0`; non-zero rejected fail-closed)
/// - `20..36`: 16-byte OS CSPRNG salt
/// - `36..48`: 12-byte OS CSPRNG nonce
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultV2AeadHeader {
    pub version: u8,
    pub cipher_id: u8,
    pub kdf_id: u8,
    pub flags: u8,
    pub iterations: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; AEAD_NONCE_SIZE],
    pub ciphertext_len: usize,
}

/// Unified read-only inspection result across `HHVAULT1` (v1/v2-HKDF) and `HHVAULT2` AEAD vaults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultEnvelopeInfo {
    /// Legacy `HHVAULT1` Encrypt-then-MAC envelope (version 1 HMAC subkeys or version 2 HKDF subkeys).
    LegacyV1(VaultHeader),
    /// Modern `HHVAULT2` RFC 8439 ChaCha20-Poly1305 AEAD envelope.
    AeadV2(VaultV2AeadHeader),
}

impl VaultEnvelopeInfo {
    /// ASCII envelope magic string (`"HHVAULT1"` or `"HHVAULT2"`).
    #[must_use]
    pub fn magic(&self) -> &'static str {
        match self {
            Self::LegacyV1(_) => "HHVAULT1",
            Self::AeadV2(_) => "HHVAULT2",
        }
    }

    /// Human-readable cipher identifier.
    #[must_use]
    pub fn cipher_name(&self) -> &'static str {
        match self {
            Self::LegacyV1(h) if h.version == VAULT_VERSION_V2 => "sha256-ctr-hmac-sha256-hkdf-etm",
            Self::LegacyV1(_) => "sha256-ctr-hmac-sha256-etm",
            Self::AeadV2(_) => "chacha20-poly1305",
        }
    }

    /// Human-readable KDF identifier.
    #[must_use]
    pub fn kdf_name(&self) -> &'static str {
        match self {
            Self::LegacyV1(h) if h.version == VAULT_VERSION_V2 => "pbkdf2-hmac-sha256+hkdf-sha256",
            Self::LegacyV1(_) => "pbkdf2-hmac-sha256",
            Self::AeadV2(_) => "pbkdf2-hmac-sha256+hkdf-sha256",
        }
    }

    /// Configured PBKDF2 iteration count.
    #[must_use]
    pub fn iterations(&self) -> u32 {
        match self {
            Self::LegacyV1(h) => h.iterations,
            Self::AeadV2(h) => h.iterations,
        }
    }

    /// Ciphertext byte length.
    #[must_use]
    pub fn ciphertext_len(&self) -> usize {
        match self {
            Self::LegacyV1(h) => h.ciphertext_len,
            Self::AeadV2(h) => h.ciphertext_len,
        }
    }

    /// Serializes parsed read-only vault metadata into deterministic JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("magic".into(), JsonValue::String(self.magic().into()));
        m.insert(
            "cipher".into(),
            JsonValue::String(self.cipher_name().into()),
        );
        m.insert("kdf".into(), JsonValue::String(self.kdf_name().into()));
        m.insert(
            "iterations".into(),
            JsonValue::Number(f64::from(self.iterations())),
        );
        m.insert(
            "ciphertext_len".into(),
            JsonValue::Number(self.ciphertext_len() as f64),
        );
        match self {
            Self::LegacyV1(h) => {
                m.insert("version".into(), JsonValue::Number(f64::from(h.version)));
                m.insert("aead".into(), JsonValue::Bool(false));
                m.insert("salt_len".into(), JsonValue::Number(16.0));
                m.insert("nonce_len".into(), JsonValue::Number(16.0));
                m.insert("tag_len".into(), JsonValue::Number(32.0));
                m.insert("salt_hex".into(), JsonValue::String(bytes_to_hex(&h.salt)));
                m.insert(
                    "nonce_hex".into(),
                    JsonValue::String(bytes_to_hex(&h.nonce)),
                );
            }
            Self::AeadV2(h) => {
                m.insert("version".into(), JsonValue::Number(f64::from(h.version)));
                m.insert(
                    "cipher_id".into(),
                    JsonValue::Number(f64::from(h.cipher_id)),
                );
                m.insert("kdf_id".into(), JsonValue::Number(f64::from(h.kdf_id)));
                m.insert("aead".into(), JsonValue::Bool(true));
                m.insert("salt_len".into(), JsonValue::Number(16.0));
                m.insert(
                    "nonce_len".into(),
                    JsonValue::Number(AEAD_NONCE_SIZE as f64),
                );
                m.insert(
                    "tag_len".into(),
                    JsonValue::Number(VAULT_V2_AEAD_TAG_SIZE as f64),
                );
                m.insert("salt_hex".into(), JsonValue::String(bytes_to_hex(&h.salt)));
                m.insert(
                    "nonce_hex".into(),
                    JsonValue::String(bytes_to_hex(&h.nonce)),
                );
            }
        }
        JsonValue::Object(m)
    }
}

/// Inspects any `.hhvault` envelope (`HHVAULT1` or `HHVAULT2`) read-only without decrypting.
pub fn inspect_vault_envelope(vault_bytes: &[u8]) -> Result<VaultEnvelopeInfo> {
    if vault_bytes.len() >= 8 && &vault_bytes[0..8] == VAULT_V2_MAGIC {
        Ok(VaultEnvelopeInfo::AeadV2(parse_vault_v2_aead_header(
            vault_bytes,
        )?))
    } else {
        Ok(VaultEnvelopeInfo::LegacyV1(parse_vault_header(
            vault_bytes,
        )?))
    }
}

/// Derives a 32-byte domain-separated `HHVAULT2` AEAD key via PBKDF2-HMAC-SHA256 followed by
/// RFC 5869 HKDF-SHA256 bound to `(version, cipher_id, kdf_id)`.
///
/// All intermediate PBKDF2 and HKDF buffers are zeroized before returning a zeroize-on-drop [`SecretKey`].
pub fn derive_vault_v2_aead_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    iterations: u32,
    version: u8,
    cipher_id: u8,
    kdf_id: u8,
) -> Result<SecretKey> {
    if passphrase.is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "vault passphrase must not be empty".into(),
        ));
    }
    if !(MIN_VAULT_V2_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        return Err(HeyHoError::SecurityViolation(format!(
            "HHVAULT2 PBKDF2 iterations ({iterations}) outside safe bounds ({MIN_VAULT_V2_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
        )));
    }
    let mut master = pbkdf2_hmac_sha256(passphrase, salt, iterations, 32);
    let mut info = Vec::with_capacity(HHVAULT2_AEAD_INFO_PREFIX.len() + 3);
    info.extend_from_slice(HHVAULT2_AEAD_INFO_PREFIX);
    info.extend_from_slice(&[version, cipher_id, kdf_id]);

    let okm_res = hkdf_sha256(salt, &master, &info, 32);
    zeroize_bytes(&mut master);
    let mut okm = okm_res?;
    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&okm[..32]);
    zeroize_bytes(&mut okm);
    Ok(SecretKey::new(key_bytes))
}

fn compose_vault_v2_aad(header: &[u8], external_aad: &[u8]) -> Result<Vec<u8>> {
    let ext_len = u32::try_from(external_aad.len()).map_err(|_| {
        HeyHoError::SecurityViolation("HHVAULT2 external AAD length exceeds u32::MAX".into())
    })?;
    let mut out = Vec::with_capacity(header.len() + 4 + external_aad.len());
    out.extend_from_slice(header);
    out.extend_from_slice(&ext_len.to_be_bytes());
    out.extend_from_slice(external_aad);
    Ok(out)
}

/// Parses and validates a 48-byte `HHVAULT2` AEAD header without touching plaintext.
pub fn parse_vault_v2_aead_header(vault_bytes: &[u8]) -> Result<VaultV2AeadHeader> {
    if vault_bytes.len() < VAULT_V2_HEADER_SIZE + VAULT_V2_AEAD_TAG_SIZE {
        return Err(HeyHoError::InvalidFormat(
            "HHVAULT2 payload truncated (smaller than 64-byte minimum)".into(),
        ));
    }
    if &vault_bytes[0..8] != VAULT_V2_MAGIC {
        return Err(HeyHoError::InvalidFormat(
            "invalid HHVAULT2 magic header".into(),
        ));
    }
    let version = vault_bytes[8];
    if version != VAULT_V2_FORMAT_VERSION {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported HHVAULT2 format version {version}"
        )));
    }
    let cipher_id = vault_bytes[9];
    if cipher_id != VAULT_V2_CIPHER_CHACHA20_POLY1305 {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported HHVAULT2 cipher_id {cipher_id}"
        )));
    }
    let kdf_id = vault_bytes[10];
    if kdf_id != VAULT_V2_KDF_PBKDF2_SHA256 {
        return Err(HeyHoError::InvalidFormat(format!(
            "unsupported HHVAULT2 kdf_id {kdf_id}"
        )));
    }
    let flags = vault_bytes[11];
    if flags != 0 {
        return Err(HeyHoError::SecurityViolation(format!(
            "HHVAULT2 header contains non-zero flags byte (0x{flags:02x})"
        )));
    }
    let iterations = u32::from_be_bytes([
        vault_bytes[12],
        vault_bytes[13],
        vault_bytes[14],
        vault_bytes[15],
    ]);
    if !(MIN_VAULT_V2_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        return Err(HeyHoError::SecurityViolation(format!(
            "HHVAULT2 header PBKDF2 iterations ({iterations}) outside safe bounds ({MIN_VAULT_V2_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
        )));
    }
    let reserved = u32::from_be_bytes([
        vault_bytes[16],
        vault_bytes[17],
        vault_bytes[18],
        vault_bytes[19],
    ]);
    if reserved != 0 {
        return Err(HeyHoError::SecurityViolation(format!(
            "HHVAULT2 header contains non-zero reserved field (0x{reserved:08x})"
        )));
    }
    let salt = parse_fixed_bytes(&vault_bytes[20..36], "HHVAULT2 salt")?;
    let nonce = parse_fixed_bytes(&vault_bytes[36..48], "HHVAULT2 nonce")?;

    let ciphertext_len = vault_bytes.len() - VAULT_V2_HEADER_SIZE - VAULT_V2_AEAD_TAG_SIZE;
    Ok(VaultV2AeadHeader {
        version,
        cipher_id,
        kdf_id,
        flags,
        iterations,
        salt,
        nonce,
        ciphertext_len,
    })
}

/// Encrypts `plaintext` into a CipherGate Vault v2 AEAD (`HHVAULT2`) envelope using:
/// - Fresh OS CSPRNG 16-byte salt & 12-byte nonce
/// - OWASP [`DEFAULT_PBKDF2_ITERS`] (600,000-iteration PBKDF2-HMAC-SHA256)
/// - RFC 5869 HKDF-SHA256 domain separation
/// - Pure-Rust IETF RFC 8439 ChaCha20-Poly1305 AEAD authenticating the full 48-byte header
///   plus optional length-prefixed `external_aad`.
pub fn encrypt_vault_v2_aead(
    plaintext: &[u8],
    passphrase: &str,
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    encrypt_vault_v2_aead_with_iters(plaintext, passphrase, external_aad, DEFAULT_PBKDF2_ITERS)
}

/// Encrypts `plaintext` into a CipherGate Vault v2 AEAD (`HHVAULT2`) envelope with an explicit
/// PBKDF2 iteration count (`>= 10,000` and `<= 2,000,000`).
pub fn encrypt_vault_v2_aead_with_iters(
    plaintext: &[u8],
    passphrase: &str,
    external_aad: &[u8],
    iterations: u32,
) -> Result<Vec<u8>> {
    if passphrase.is_empty() {
        return Err(HeyHoError::SecurityViolation(
            "vault passphrase must not be empty".into(),
        ));
    }
    if !(MIN_VAULT_V2_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
        return Err(HeyHoError::SecurityViolation(format!(
            "HHVAULT2 PBKDF2 iterations ({iterations}) outside safe bounds ({MIN_VAULT_V2_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
        )));
    }
    let salt: [u8; 16] = random_bytes()?;
    let nonce: [u8; AEAD_NONCE_SIZE] = random_bytes()?;

    let key = derive_vault_v2_aead_key(
        passphrase.as_bytes(),
        &salt,
        iterations,
        VAULT_V2_FORMAT_VERSION,
        VAULT_V2_CIPHER_CHACHA20_POLY1305,
        VAULT_V2_KDF_PBKDF2_SHA256,
    )?;

    let mut header = Vec::with_capacity(VAULT_V2_HEADER_SIZE);
    header.extend_from_slice(VAULT_V2_MAGIC);
    header.push(VAULT_V2_FORMAT_VERSION);
    header.push(VAULT_V2_CIPHER_CHACHA20_POLY1305);
    header.push(VAULT_V2_KDF_PBKDF2_SHA256);
    header.push(0u8); // flags
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&0u32.to_be_bytes()); // reserved
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), VAULT_V2_HEADER_SIZE);

    let full_aad = compose_vault_v2_aad(&header, external_aad)?;
    let (ciphertext, tag) = chacha_aead_encrypt(key.as_bytes(), &nonce, &full_aad, plaintext)?;

    let mut out =
        Vec::with_capacity(VAULT_V2_HEADER_SIZE + ciphertext.len() + VAULT_V2_AEAD_TAG_SIZE);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verifies the 16-byte Poly1305 AEAD tag in constant time and decrypts an `HHVAULT2` envelope.
///
/// Rejects wrong passphrases, mismatched external AAD, and any 1-bit tamper in header, salt,
/// nonce, AAD, ciphertext, or tag BEFORE releasing any decrypted plaintext.
pub fn decrypt_vault_v2_aead(
    vault_bytes: &[u8],
    passphrase: &str,
    external_aad: &[u8],
) -> Result<Vec<u8>> {
    let hdr = parse_vault_v2_aead_header(vault_bytes)?;
    let header_slice = &vault_bytes[..VAULT_V2_HEADER_SIZE];
    let tag_start = VAULT_V2_HEADER_SIZE + hdr.ciphertext_len;
    let ct_slice = &vault_bytes[VAULT_V2_HEADER_SIZE..tag_start];
    let mut tag = [0u8; VAULT_V2_AEAD_TAG_SIZE];
    tag.copy_from_slice(&vault_bytes[tag_start..]);

    let key = derive_vault_v2_aead_key(
        passphrase.as_bytes(),
        &hdr.salt,
        hdr.iterations,
        hdr.version,
        hdr.cipher_id,
        hdr.kdf_id,
    )?;
    let full_aad = compose_vault_v2_aad(header_slice, external_aad)?;
    chacha_aead_decrypt(key.as_bytes(), &hdr.nonce, &full_aad, ct_slice, &tag).map_err(|_| {
        HeyHoError::IntegrityError(
            "HHVAULT2 AEAD verification failed: wrong passphrase, AAD mismatch, or tampered vault"
                .into(),
        )
    })
}

/// Seals a single file or entire project directory into an atomic `.hhvault` CipherGate
/// Vault v2 AEAD (`HHVAULT2`, RFC 8439 ChaCha20-Poly1305) file.
pub fn seal_path_to_vault_v2_aead(
    input_path: &Path,
    out_vault: &Path,
    passphrase: &str,
    external_aad: &[u8],
    iterations: u32,
) -> Result<usize> {
    let (archive_bytes, count) = build_vault_zip_archive(input_path, out_vault)?;
    let vault_bytes =
        encrypt_vault_v2_aead_with_iters(&archive_bytes, passphrase, external_aad, iterations)?;
    atomic_write_bytes(out_vault, &vault_bytes)?;
    Ok(count)
}

/// Seals a single file or entire project directory into an atomic `.hhvault` v1 file.
/// Automatically excludes `out_vault` itself and `.heyho.lock` when sealing a directory.
/// Returns the number of payload files sealed.
pub fn seal_path_to_vault(
    input_path: &Path,
    out_vault: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<usize> {
    let (archive_bytes, count) = build_vault_zip_archive(input_path, out_vault)?;
    let vault_bytes = encrypt_vault_bytes_with_iters(&archive_bytes, passphrase, iterations)?;
    atomic_write_bytes(out_vault, &vault_bytes)?;
    Ok(count)
}

/// Seals a single file or entire project directory into an atomic `.hhvault` CipherGate v2 file
/// (PBKDF2-HMAC-SHA256 + RFC 5869 HKDF-SHA256 domain-separated subkeys).
/// Returns the number of payload files sealed.
pub fn seal_path_to_vault_v2(
    input_path: &Path,
    out_vault: &Path,
    passphrase: &str,
    iterations: u32,
) -> Result<usize> {
    let (archive_bytes, count) = build_vault_zip_archive(input_path, out_vault)?;
    let vault_bytes = encrypt_vault_bytes_v2_with_iters(&archive_bytes, passphrase, iterations)?;
    atomic_write_bytes(out_vault, &vault_bytes)?;
    Ok(count)
}

fn build_vault_zip_archive(input_path: &Path, out_vault: &Path) -> Result<(Vec<u8>, usize)> {
    let mut zip = ZipWriter::new();
    let skip_out = resolve_comparable_path(out_vault);
    let count = if input_path.is_dir() {
        let mut files = Vec::new();
        collect_files_recursive(input_path, input_path, Some(&skip_out), &mut files)?;
        files.sort();
        for (rel, full) in &files {
            let data = fs::read(full)?;
            zip.add_deflated(rel, &data)?;
        }
        files.len()
    } else {
        let name = input_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "payload.bin".to_string());
        let data = fs::read(input_path)?;
        zip.add_deflated(&name, &data)?;
        1
    };
    let archive_bytes = zip.finish()?;
    Ok((archive_bytes, count))
}

/// Authenticates, decrypts, and safely extracts a `.hhvault` archive (`HHVAULT1` or `HHVAULT2`)
/// into `out_dir`. Returns the number of extracted files.
pub fn unseal_vault_to_dir(vault_path: &Path, out_dir: &Path, passphrase: &str) -> Result<usize> {
    unseal_vault_to_dir_with_aad(vault_path, out_dir, passphrase, &[])
}

/// Authenticates, decrypts (with optional `HHVAULT2` external AAD), and safely extracts a
/// `.hhvault` archive into `out_dir`. Returns the number of extracted files.
pub fn unseal_vault_to_dir_with_aad(
    vault_path: &Path,
    out_dir: &Path,
    passphrase: &str,
    external_aad: &[u8],
) -> Result<usize> {
    let vault_bytes = fs::read(vault_path)?;
    let archive_bytes = decrypt_vault_bytes_with_aad(&vault_bytes, passphrase, external_aad)?;
    let reader = ZipReader::from_bytes(&archive_bytes)?;
    fs::create_dir_all(out_dir)?;
    let mut count = 0usize;
    for entry in reader.entries() {
        if entry.name.ends_with('/') {
            continue;
        }
        let target = safe_join(out_dir, &entry.name)?;
        atomic_write_bytes(&target, &entry.data)?;
        count += 1;
    }
    Ok(count)
}

fn resolve_comparable_path(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        if let Ok(cp) = fs::canonicalize(parent) {
            return cp.join(name);
        }
    }
    path.to_path_buf()
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    skip_path: Option<&Path>,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if file_name == ".heyho.lock" {
            continue;
        }
        if let Some(skip) = skip_path {
            if resolve_comparable_path(&path) == skip {
                continue;
            }
        }
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if file_name == ".git" {
                continue;
            }
            collect_files_recursive(root, &path, skip_path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| HeyHoError::Other(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, path));
        }
    }
    Ok(())
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

// ---------------------------------------------------------------------------
// Read-only PrivacyPreflightScanner (100% Redaction)
// ---------------------------------------------------------------------------

/// Privacy finding category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyCategory {
    SaIdNumber,
    ClinicalOrResearchId,
    PersonalPath,
    ApiKeyOrSecret,
    PemPrivateKey,
    CreditCardNumber,
    CryptoSeedPhrase,
}

impl PrivacyCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SaIdNumber => "SA_ID_NUMBER",
            Self::ClinicalOrResearchId => "CLINICAL_OR_RESEARCH_ID",
            Self::PersonalPath => "PERSONAL_PATH",
            Self::ApiKeyOrSecret => "API_KEY_OR_SECRET",
            Self::PemPrivateKey => "PEM_PRIVATE_KEY",
            Self::CreditCardNumber => "CREDIT_CARD_NUMBER",
            Self::CryptoSeedPhrase => "CRYPTO_SEED_PHRASE",
        }
    }

    #[must_use]
    pub fn severity(self) -> &'static str {
        match self {
            Self::SaIdNumber
            | Self::PemPrivateKey
            | Self::ApiKeyOrSecret
            | Self::CreditCardNumber
            | Self::CryptoSeedPhrase => "CRITICAL",
            Self::ClinicalOrResearchId | Self::PersonalPath => "HIGH",
        }
    }
}

/// One privacy finding with 100% redaction of matched secrets/identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrivacyFinding {
    pub category: PrivacyCategory,
    pub severity: String,
    pub file: Option<String>,
    pub line: usize,
    pub redacted_token: String,
    pub redacted_context: String,
}

/// Aggregate result of a read-only privacy preflight scan.
#[derive(Clone, Debug, Default)]
pub struct PrivacyScanReport {
    pub passed: bool,
    pub files_scanned: usize,
    pub findings: Vec<PrivacyFinding>,
}

impl PrivacyScanReport {
    /// Serializes the redacted report into JSON (strictly zero raw secrets).
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("passed".into(), JsonValue::Bool(self.passed));
        m.insert(
            "files_scanned".into(),
            JsonValue::Number(self.files_scanned as f64),
        );
        m.insert(
            "finding_count".into(),
            JsonValue::Number(self.findings.len() as f64),
        );
        let arr: Vec<JsonValue> = self
            .findings
            .iter()
            .map(|f| {
                let mut fm = BTreeMap::new();
                fm.insert(
                    "category".into(),
                    JsonValue::String(f.category.as_str().into()),
                );
                fm.insert("severity".into(), JsonValue::String(f.severity.clone()));
                if let Some(ref file) = f.file {
                    fm.insert("file".into(), JsonValue::String(file.clone()));
                }
                fm.insert("line".into(), JsonValue::Number(f.line as f64));
                fm.insert(
                    "redacted_token".into(),
                    JsonValue::String(f.redacted_token.clone()),
                );
                fm.insert(
                    "redacted_context".into(),
                    JsonValue::String(f.redacted_context.clone()),
                );
                JsonValue::Object(fm)
            })
            .collect();
        m.insert("findings".into(), JsonValue::Array(arr));
        JsonValue::Object(m)
    }
}

/// Strictly read-only privacy, PHI, path, financial, seed-phrase, and secret scanner with 100% redaction.
#[derive(Clone, Debug, Default)]
pub struct PrivacyPreflightScanner {
    /// Optional user-configured custom identifier prefixes (e.g. `["CASE", "COHORT"]`).
    pub custom_id_prefixes: Vec<String>,
}

impl PrivacyPreflightScanner {
    /// Creates a new read-only privacy preflight scanner with default generic clinical/research prefixes.
    #[must_use]
    pub fn new() -> Self {
        Self {
            custom_id_prefixes: Vec::new(),
        }
    }

    /// Creates a scanner augmented with user-configurable custom identifier prefixes.
    #[must_use]
    pub fn with_custom_prefixes(custom_id_prefixes: Vec<String>) -> Self {
        Self { custom_id_prefixes }
    }

    /// Scans an in-memory UTF-8 text buffer and redacts 100% of matched tokens in output.
    #[must_use]
    pub fn scan_text(&self, text: &str, file_label: Option<&str>) -> PrivacyScanReport {
        let mut findings = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            let spans = detect_sensitive_spans(line, &self.custom_id_prefixes);
            if spans.is_empty() {
                continue;
            }
            let redacted_line = redact_line_with_spans(line, &spans);
            for (_, _, cat) in spans {
                findings.push(PrivacyFinding {
                    category: cat,
                    severity: cat.severity().to_string(),
                    file: file_label.map(ToString::to_string),
                    line: line_no,
                    redacted_token: format!("[REDACTED:{}]", cat.as_str()),
                    redacted_context: redacted_line.clone(),
                });
            }
        }
        PrivacyScanReport {
            passed: findings.is_empty(),
            files_scanned: 1,
            findings,
        }
    }

    /// Strictly read-only scan of a file or directory tree (including XML parts inside `.docx`/`.odt`/`.xlsx`/`.pptx`).
    pub fn scan_path(&self, path: &Path) -> Result<PrivacyScanReport> {
        if path.is_file() {
            let raw = fs::read(path)?;
            let label = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".to_string());
            if is_zip_office_file(path, &raw) {
                return Ok(self.scan_office_zip_bytes(&raw, &label));
            }
            let text = String::from_utf8_lossy(&raw);
            return Ok(self.scan_text(&text, Some(&label)));
        }
        let mut files = Vec::new();
        collect_files_recursive(path, path, None, &mut files)?;
        files.sort();
        let mut all_findings = Vec::new();
        let mut scanned = 0usize;
        for (rel, full) in files {
            if let Ok(raw) = fs::read(&full) {
                if is_zip_office_file(&full, &raw) {
                    scanned += 1;
                    let rep = self.scan_office_zip_bytes(&raw, &rel);
                    all_findings.extend(rep.findings);
                    continue;
                }
                // Skip binary blobs containing NUL bytes
                if raw.iter().take(4096).any(|&b| b == 0) {
                    continue;
                }
                scanned += 1;
                let text = String::from_utf8_lossy(&raw);
                let rep = self.scan_text(&text, Some(&rel));
                all_findings.extend(rep.findings);
            }
        }
        Ok(PrivacyScanReport {
            passed: all_findings.is_empty(),
            files_scanned: scanned,
            findings: all_findings,
        })
    }

    fn scan_office_zip_bytes(&self, raw: &[u8], file_label: &str) -> PrivacyScanReport {
        let Ok(reader) = ZipReader::from_bytes(raw) else {
            return PrivacyScanReport {
                passed: true,
                files_scanned: 1,
                findings: Vec::new(),
            };
        };
        let mut all_findings = Vec::new();
        for entry in reader.entries() {
            if entry.name.ends_with(".xml") || entry.name.ends_with(".rels") {
                if let Ok(xml_text) = std::str::from_utf8(&entry.data) {
                    let sub_label = format!("{file_label}:{}", entry.name);
                    let rep = self.scan_text(xml_text, Some(&sub_label));
                    all_findings.extend(rep.findings);
                }
            }
        }
        PrivacyScanReport {
            passed: all_findings.is_empty(),
            files_scanned: 1,
            findings: all_findings,
        }
    }
}

fn is_zip_office_file(path: &Path, raw: &[u8]) -> bool {
    if !raw.starts_with(b"PK\x03\x04") {
        return false;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("docx" | "odt" | "xlsx" | "pptx")
    )
}

/// Validates a 13-digit South African ID number (valid YYMMDD date with leap-year check +
/// citizenship digit 0/1 + Luhn mod 10 == 0).
#[must_use]
pub fn is_valid_sa_id_number(candidate: &str) -> bool {
    let b = candidate.as_bytes();
    if b.len() != 13 || !b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let yy = ((b[0] - b'0') * 10 + (b[1] - b'0')) as u32;
    let mm = ((b[2] - b'0') * 10 + (b[3] - b'0')) as u32;
    let dd = ((b[4] - b'0') * 10 + (b[5] - b'0')) as u32;
    if !(1..=12).contains(&mm) {
        return false;
    }
    let max_day = match mm {
        2 => {
            if yy % 4 == 0 {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=max_day).contains(&dd) {
        return false;
    }
    let citizenship = b[10] - b'0';
    if citizenship > 1 {
        return false;
    }
    luhn_valid(b)
}

/// Validates a credit card number string (digits only, 13..=19 digits, known network IIN prefix + Luhn).
#[must_use]
pub fn is_valid_credit_card_digits(digits: &[u8]) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) || !digits.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let d0 = digits[0] - b'0';
    let d2 = (digits[0] - b'0') * 10 + (digits[1] - b'0');
    let d4 = u32::from(d2) * 100 + u32::from((digits[2] - b'0') * 10 + (digits[3] - b'0'));
    let valid_network = (d0 == 4 && matches!(len, 13 | 16 | 19)) // Visa
        || ((51..=55).contains(&d2) && len == 16) // Mastercard 51-55
        || ((2221..=2720).contains(&d4) && len == 16) // Mastercard 2-series
        || (matches!(d2, 34 | 37) && len == 15) // Amex
        || ((d4 == 6011 || d2 == 65 || (644..=649).contains(&(d4 / 10))) && matches!(len, 16 | 19)); // Discover
    valid_network && luhn_valid(digits)
}

fn luhn_valid(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &b in digits.iter().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

const DEFAULT_CLINICAL_PREFIXES: &[&str] = &["PAT", "SUBJ", "MRN", "SAMPLE"];

/// High-frequency BIP-39 vocabulary subset for mnemonic seed-phrase detection.
const BIP39_CORE_WORDS: &[&str] = &[
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd",
    "abuse", "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire",
    "across", "act", "action", "actor", "actual", "adapt", "add", "addict", "address", "adjust",
    "admit", "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age",
    "agent", "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol",
    "alert", "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also",
    "alter", "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor",
    "ancient", "anger", "angle", "angry", "animal", "ankle", "announce", "annual", "another",
    "answer", "antenna", "antique", "anxiety", "any", "apart", "apology", "appear", "apple",
    "approve", "april", "arch", "arctic", "area", "arena", "argue", "arm", "armed", "armor",
    "army", "around", "arrange", "arrest", "arrive", "arrow", "art", "artefact", "artist",
    "artwork", "ask", "aspect", "assault", "asset", "assist", "assume", "asthma", "athlete",
    "atom", "attack", "attend", "attitude", "attract", "auction", "audit", "august", "aunt",
    "author", "auto", "autumn", "average", "avocado", "avoid", "awake", "aware", "away", "awesome",
    "awful", "awkward", "axis", "baby", "bachelor", "bacon", "badge", "bag", "balance", "balcony",
    "ball", "bamboo", "banana", "banner", "bar", "barely", "bargain", "barrel", "base", "basic",
    "basket", "battle", "beach", "bean", "beauty", "because", "become", "beef", "before", "begin",
    "behave", "behind", "believe", "below", "belt", "bench", "benefit", "best", "betray", "better",
    "between", "beyond", "bicycle", "bid", "bike", "bind", "biology", "bird", "birth", "bitter",
    "black", "blade", "blame", "blanket", "blast", "bleak", "bless", "blind", "blood", "blossom",
    "blouse", "blue", "blur", "blush", "board", "boat", "body", "boil", "bomb", "bone", "bonus",
    "book", "boost", "border", "boring", "borrow", "boss", "bottom", "bounce", "box", "boy",
    "bracket", "brain", "brand", "brass", "brave", "bread", "breeze", "brick", "bridge", "brief",
    "bright", "bring", "brisk", "broccoli", "broken", "bronze", "broom", "brother", "brown",
    "brush", "bubble", "buddy", "budget", "buffalo", "build", "bulb", "bulk", "bullet", "bundle",
    "bunker", "burden", "burger", "burst", "bus", "business", "busy", "butter", "buyer", "buzz",
    "cabbage", "cabin", "cable", "cactus", "cage", "cake", "call", "calm", "camera", "camp", "can",
    "canal", "cancel", "candy", "cannon", "canoe", "canvas", "canyon", "capable", "capital",
    "captain", "car", "carbon", "card", "cargo", "carpet", "carry", "cart", "case", "cash",
    "casino", "castle", "casual", "cat", "catalog", "catch", "category", "cattle", "caught",
    "cause", "caution", "cave", "ceiling", "celery", "cement", "census", "century", "cereal",
    "certain", "chair", "chalk", "champion", "change", "chaos", "chapter", "charge", "chase",
    "chat", "cheap", "check", "cheese", "chef", "cherry", "chest", "chicken", "chief", "child",
    "chimney", "choice", "choose", "chronic", "chuckle", "chunk", "churn", "cigar", "cinnamon",
    "circle", "citizen", "city", "civil", "claim", "clap", "clarify", "claw", "clay", "clean",
    "clerk", "clever", "click", "client", "cliff", "climb", "clinic", "clip", "clock", "clog",
    "close", "cloth", "cloud", "clown", "club", "clump", "cluster", "clutch", "coach", "coast",
    "coconut", "code", "coffee", "coil", "coin", "collect", "color", "column", "combine", "come",
    "comfort", "comic", "common", "company", "concert", "conduct", "confirm", "congress",
    "connect", "consider", "control", "convince", "cook", "cool", "copper", "copy", "coral",
    "core", "corn", "correct", "cost", "cotton", "couch", "country", "couple", "course", "cousin",
    "cover", "coyote", "crack", "cradle", "craft", "cram", "crane", "crash", "crater", "crawl",
    "crazy", "cream", "credit", "creek", "crew", "cricket", "crime", "crisp", "critic", "crop",
    "cross", "crouch", "crowd", "crucial", "cruel", "cruise", "crumble", "crunch", "crush", "cry",
    "crystal", "cube", "culture", "cup", "cupboard", "curious", "current", "curtain", "curve",
    "cushion", "custom", "cute", "cycle", "collapse", "despair", "doctor", "feed", "ice", "least",
    "legal", "letter", "open", "practice", "road", "sausage", "shame", "thank", "useful", "wave",
    "winner", "witch", "worth", "year", "yellow", "zoo",
];

fn detect_sensitive_spans(
    line: &str,
    custom_prefixes: &[String],
) -> Vec<(usize, usize, PrivacyCategory)> {
    let mut spans: Vec<(usize, usize, PrivacyCategory)> = Vec::new();
    let bytes = line.as_bytes();
    let lower = line.to_ascii_lowercase();

    // 1. PEM / PGP private keys — DO NOT early-return so secrets earlier on the same line are also redacted!
    if let Some(pos) = line.find("-----BEGIN ") {
        if line[pos..].contains("PRIVATE KEY-----")
            || line[pos..].contains("PGP PRIVATE KEY BLOCK-----")
        {
            spans.push((pos, line.len(), PrivacyCategory::PemPrivateKey));
        }
    }

    // 2. SA ID numbers (13 digits, optionally grouped as YYMMDD-SSSS-CAZ or YYMMDD SSSS CAZ)
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let left_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if left_ok {
                let start = i;
                let mut j = i;
                let mut digits = Vec::with_capacity(20);
                while j < bytes.len() && digits.len() <= 20 {
                    if bytes[j].is_ascii_digit() {
                        digits.push(bytes[j]);
                        j += 1;
                    } else if matches!(bytes[j], b'-' | b' ')
                        && j + 1 < bytes.len()
                        && bytes[j + 1].is_ascii_digit()
                    {
                        j += 1;
                    } else {
                        break;
                    }
                }
                let right_ok = j == bytes.len() || !bytes[j].is_ascii_alphanumeric();
                if right_ok {
                    if digits.len() == 13 {
                        if let Ok(cand) = std::str::from_utf8(&digits) {
                            if is_valid_sa_id_number(cand) {
                                spans.push((start, j, PrivacyCategory::SaIdNumber));
                            } else if is_valid_credit_card_digits(&digits) {
                                spans.push((start, j, PrivacyCategory::CreditCardNumber));
                            }
                        }
                    } else if (14..=19).contains(&digits.len())
                        && is_valid_credit_card_digits(&digits)
                    {
                        spans.push((start, j, PrivacyCategory::CreditCardNumber));
                    }
                }
                i = j.max(start + 1);
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }

    // 3. Generic clinical/research identifiers: PAT, SUBJ, MRN, SAMPLE + user-configurable prefixes (case-insensitive)
    let mut all_prefixes: Vec<String> = DEFAULT_CLINICAL_PREFIXES
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for cp in custom_prefixes {
        let trimmed = cp.trim().to_ascii_lowercase();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_alphanumeric()) {
            all_prefixes.push(trimmed);
        }
    }

    for prefix in &all_prefixes {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(prefix.as_str()) {
            let start = search + rel;
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let after = start + prefix.len();
            if left_ok && after < bytes.len() {
                let mut end = after;
                if matches!(bytes[end], b'_' | b'-') {
                    end += 1;
                }
                let digits_start = end;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let digit_count = end.saturating_sub(digits_start);
                let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
                if digit_count >= 3 && right_ok {
                    spans.push((start, end, PrivacyCategory::ClinicalOrResearchId));
                }
            }
            search = after;
        }
    }

    // 4. Personal paths: /home/<user>/, /Users/<user>/, /spaces/<user>/, /root/, /mnt/c/Users/, [A-Za-z]:\Users\
    for prefix in ["/home/", "/users/", "/spaces/", "/root/", "/mnt/c/users/"] {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(prefix) {
            let start = search + rel;
            let mut end = start + prefix.len();
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b' ' | b'\t' | b'"' | b'\'' | b')' | b']' | b'>' | b',' | b';'
                )
            {
                end += 1;
            }
            if end > start + prefix.len() {
                spans.push((start, end, PrivacyCategory::PersonalPath));
            }
            search = end.max(start + prefix.len());
        }
    }
    // Windows drive personal paths: e.g. C:\Users\..., D:\Users\...
    {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(":\\users\\") {
            let colon_pos = search + rel;
            if colon_pos > 0 && bytes[colon_pos - 1].is_ascii_alphabetic() {
                let start = colon_pos - 1;
                let mut end = colon_pos + ":\\users\\".len();
                while end < bytes.len()
                    && !matches!(
                        bytes[end],
                        b' ' | b'\t' | b'"' | b'\'' | b')' | b']' | b'>' | b',' | b';'
                    )
                {
                    end += 1;
                }
                if end > colon_pos + ":\\users\\".len() {
                    spans.push((start, end, PrivacyCategory::PersonalPath));
                }
                search = end.max(colon_pos + 8);
            } else {
                search = colon_pos + 8;
            }
        }
    }

    // 5. API keys / tokens / JWTs
    for prefix in [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "github_pat_",
        "sk-proj-",
        "sk-ant-",
        "sk_live_",
        "pk_live_",
        "sk-",
        "AKIA",
        "ASIA",
        "AIza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "hf_",
        "glpat-",
        "npm_",
    ] {
        let mut search = 0usize;
        while let Some(rel) = line[search..].find(prefix) {
            let start = search + rel;
            let left_ok = start == 0
                || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'_');
            if left_ok {
                let mut end = start + prefix.len();
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'_' | b'-'))
                {
                    end += 1;
                }
                let total_len = end - start;
                let min_len = match prefix {
                    "AKIA" | "ASIA" | "sk-" => 20,
                    _ => 16,
                };
                if total_len >= min_len {
                    spans.push((start, end, PrivacyCategory::ApiKeyOrSecret));
                }
                search = end.max(start + prefix.len());
            } else {
                search = start + prefix.len();
            }
        }
    }
    // JWT detection: eyJ<header>.eyJ<payload>.<sig>
    {
        let mut search = 0usize;
        while let Some(rel) = line[search..].find("eyJ") {
            let start = search + rel;
            let left_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            if left_ok {
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric()
                        || matches!(bytes[end], b'-' | b'_' | b'.'))
                {
                    end += 1;
                }
                let candidate = &line[start..end];
                let parts: Vec<&str> = candidate.split('.').collect();
                if parts.len() == 3
                    && parts[0].len() >= 10
                    && parts[1].len() >= 10
                    && parts[2].len() >= 10
                {
                    spans.push((start, end, PrivacyCategory::ApiKeyOrSecret));
                }
                search = end.max(start + 3);
            } else {
                search = start + 3;
            }
        }
    }

    // 6. Cryptocurrency mnemonic seed phrases (12+ BIP-39 words or labeled seed/recovery phrase)
    if let Some((start, end)) = detect_seed_phrase_span(line, &lower) {
        spans.push((start, end, PrivacyCategory::CryptoSeedPhrase));
    }

    // Deduplicate and merge overlapping spans (earliest start, widest span wins)
    spans.sort_by_key(|&(s, e, _)| (s, std::cmp::Reverse(e)));
    let mut merged: Vec<(usize, usize, PrivacyCategory)> = Vec::new();
    for sp in spans {
        if let Some(last) = merged.last() {
            if sp.0 < last.1 {
                continue;
            }
        }
        merged.push(sp);
    }
    merged
}

fn detect_seed_phrase_span(line: &str, lower: &str) -> Option<(usize, usize)> {
    // Tokenize ASCII lowercase alphabetic words with byte spans
    let bytes = line.as_bytes();
    let mut words: Vec<(usize, usize, &str)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            words.push((start, i, &lower[start..i]));
        } else {
            i += 1;
        }
    }

    // Rule A: Explicit seed/mnemonic/recovery phrase label followed by >= 12 alpha words
    for marker in [
        "seed phrase",
        "recovery phrase",
        "mnemonic phrase",
        "mnemonic:",
        "backup words",
        "secret recovery",
    ] {
        if let Some(mpos) = lower.find(marker) {
            let after = mpos + marker.len();
            let trailing: Vec<&(usize, usize, &str)> =
                words.iter().filter(|w| w.0 >= after).collect();
            if trailing.len() >= 12 {
                let first_start = trailing[0].0;
                let last_end = trailing.last().map(|w| w.1).unwrap_or(line.len());
                return Some((first_start, last_end));
            }
        }
    }

    // Rule B: Contiguous run of >= 12 space-separated lowercase BIP-39 words (with >= 8 distinct words)
    let mut run_start_idx: Option<usize> = None;
    let mut run_count = 0usize;
    let mut run_distinct: HashSet<&str> = HashSet::new();
    for idx in 0..words.len() {
        let (ws, we, w) = words[idx];
        let is_lower_orig = line[ws..we].bytes().all(|b| b.is_ascii_lowercase());
        let contiguous = if let Some(prev_idx) = idx.checked_sub(1) {
            let gap = &line[words[prev_idx].1..ws];
            gap.bytes().all(|b| matches!(b, b' ' | b'\t' | b','))
        } else {
            true
        };
        if is_lower_orig && BIP39_CORE_WORDS.contains(&w) {
            if run_start_idx.is_none() || !contiguous {
                run_start_idx = Some(idx);
                run_count = 1;
                run_distinct.clear();
                run_distinct.insert(w);
            } else {
                run_count += 1;
                run_distinct.insert(w);
            }
            if run_count >= 12 && run_distinct.len() >= 8 {
                let first = run_start_idx.unwrap_or(idx);
                // Extend as far as consecutive BIP-39 words continue
                let mut end_idx = idx;
                while end_idx + 1 < words.len() {
                    let (nws, nwe, nw) = words[end_idx + 1];
                    let ngap = &line[words[end_idx].1..nws];
                    if ngap.bytes().all(|b| matches!(b, b' ' | b'\t' | b','))
                        && line[nws..nwe].bytes().all(|b| b.is_ascii_lowercase())
                        && BIP39_CORE_WORDS.contains(&nw)
                    {
                        end_idx += 1;
                    } else {
                        break;
                    }
                }
                return Some((words[first].0, words[end_idx].1));
            }
        } else {
            run_start_idx = None;
            run_count = 0;
            run_distinct.clear();
        }
    }
    None
}

fn redact_line_with_spans(line: &str, spans: &[(usize, usize, PrivacyCategory)]) -> String {
    let mut out = String::with_capacity(line.len());
    let mut cursor = 0usize;
    for &(start, end, cat) in spans {
        if start >= cursor && end <= line.len() {
            out.push_str(&line[cursor..start]);
            out.push_str(&format!("[REDACTED:{}]", cat.as_str()));
            cursor = end;
        }
    }
    if cursor < line.len() {
        out.push_str(&line[cursor..]);
    }
    out
}

// ---------------------------------------------------------------------------
// Anti-Scammer Phishing & Deceptive-Link Scanner
// ---------------------------------------------------------------------------

/// Category of deceptive link or phishing indicator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PhishingCategory {
    MismatchedLinkTarget,
    PunycodeOrHomograph,
    CredentialStuffedUrl,
    IpLiteralUrl,
    DangerousScheme,
}

impl PhishingCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MismatchedLinkTarget => "MISMATCHED_LINK_TARGET",
            Self::PunycodeOrHomograph => "PUNYCODE_OR_HOMOGRAPH",
            Self::CredentialStuffedUrl => "CREDENTIAL_STUFFED_URL",
            Self::IpLiteralUrl => "IP_LITERAL_URL",
            Self::DangerousScheme => "DANGEROUS_SCHEME",
        }
    }

    #[must_use]
    pub fn severity(self) -> &'static str {
        match self {
            Self::MismatchedLinkTarget
            | Self::CredentialStuffedUrl
            | Self::DangerousScheme
            | Self::PunycodeOrHomograph => "CRITICAL",
            Self::IpLiteralUrl => "HIGH",
        }
    }
}

/// One deceptive-link or phishing finding returned by [`scan_phishing_and_scam_links`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhishingFinding {
    pub category: PhishingCategory,
    pub severity: String,
    pub line: usize,
    pub matched: String,
    pub explanation: String,
}

impl PhishingFinding {
    /// Serializes this finding into [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "category".into(),
            JsonValue::String(self.category.as_str().into()),
        );
        m.insert("severity".into(), JsonValue::String(self.severity.clone()));
        m.insert("line".into(), JsonValue::Number(self.line as f64));
        m.insert("matched".into(), JsonValue::String(self.matched.clone()));
        m.insert(
            "explanation".into(),
            JsonValue::String(self.explanation.clone()),
        );
        JsonValue::Object(m)
    }
}

/// Scans text (Markdown, HTML, or plain prose) for anti-scammer phishing and deceptive links:
/// - Mismatched visible URL vs target URL (`[https://trusted.org](https://scam.xyz)` and `<a href="...">`)
/// - Punycode (`xn--`) and IDN homograph spoofing (mixed Latin+Cyrillic/Greek or homoglyph labels)
/// - Credential-stuffed URLs (`https://bank.com@evil.tld`)
/// - IP-literal links (`http://198.51.100.42/...`, IPv6 literals, hex/decimal obfuscated IPv4)
/// - Dangerous executable/local schemes (`javascript:`, `vbscript:`, `data:text/html`, `file://`,
///   `ms-msdt:`, `search-ms:`)
#[must_use]
pub fn scan_phishing_and_scam_links(text: &str) -> Vec<PhishingFinding> {
    let mut findings = Vec::new();
    let mut seen: HashSet<(usize, PhishingCategory, String)> = HashSet::new();

    let mut push_unique =
        |line: usize, cat: PhishingCategory, matched: String, explanation: String| {
            if seen.insert((line, cat, matched.clone())) {
                findings.push(PhishingFinding {
                    category: cat,
                    severity: cat.severity().to_string(),
                    line,
                    matched,
                    explanation,
                });
            }
        };

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;

        // 1. Parse Markdown links: [visible](target)
        for (visible, target) in extract_markdown_links(line) {
            check_visible_vs_target(line_no, visible, target, &mut push_unique);
            inspect_url_candidate(line_no, target, &mut push_unique);
        }

        // 2. Parse HTML anchor tags: <a ... href="target">visible</a>
        for (visible, target) in extract_html_links(line) {
            check_visible_vs_target(line_no, visible, target, &mut push_unique);
            inspect_url_candidate(line_no, target, &mut push_unique);
        }

        // 3. Scan standalone URLs and dangerous schemes across the line
        for token in extract_raw_url_tokens(line) {
            inspect_url_candidate(line_no, token, &mut push_unique);
        }

        // 4. Scan bare dangerous schemes that might not have `://` (e.g., `javascript:...`, `ms-msdt:...`)
        scan_dangerous_schemes_in_line(line_no, line, &mut push_unique);

        // 5. Scan bare Punycode (`xn--`) or mixed-script domain tokens in prose
        scan_bare_homograph_tokens(line_no, line, &mut push_unique);
    }

    findings
}

fn check_visible_vs_target<F>(line_no: usize, visible: &str, target: &str, push: &mut F)
where
    F: FnMut(usize, PhishingCategory, String, String),
{
    let Some(vis_host) = extract_url_like_host(visible.trim()) else {
        return;
    };
    let clean_target = strip_url_obfuscation(target);
    let target_host = extract_url_like_host(&clean_target);
    let vis_norm = normalize_host_for_compare(&vis_host);
    match target_host {
        Some(th) => {
            let tgt_norm = normalize_host_for_compare(&th);
            if vis_norm != tgt_norm {
                push(
                    line_no,
                    PhishingCategory::MismatchedLinkTarget,
                    format!("[{visible}]({target})"),
                    format!(
                        "Visible link text displays '{vis_host}' but target navigates to different host '{th}'"
                    ),
                );
            }
        }
        None => {
            // Visible text looks like a URL, but target is a non-URL / dangerous scheme
            if !clean_target.starts_with('#') && !clean_target.is_empty() {
                push(
                    line_no,
                    PhishingCategory::MismatchedLinkTarget,
                    format!("[{visible}]({target})"),
                    format!(
                        "Visible link text displays '{vis_host}' but target '{target}' does not match that host"
                    ),
                );
            }
        }
    }
}

fn inspect_url_candidate<F>(line_no: usize, raw_url: &str, push: &mut F)
where
    F: FnMut(usize, PhishingCategory, String, String),
{
    let trimmed = raw_url.trim().trim_matches(|c| matches!(c, '<' | '>'));
    if trimmed.is_empty() {
        return;
    }
    let clean = strip_url_obfuscation(trimmed);
    let lower = clean.to_ascii_lowercase();

    // Dangerous schemes
    for scheme in [
        "javascript:",
        "vbscript:",
        "data:text/html",
        "data:application/xhtml+xml",
        "file://",
        "ms-msdt:",
        "search-ms:",
    ] {
        if lower.starts_with(scheme) {
            push(
                line_no,
                PhishingCategory::DangerousScheme,
                trimmed.to_string(),
                format!("Dangerous URI scheme '{scheme}' can execute scripts or local handlers"),
            );
            return;
        }
    }

    // Inspect http(s):// authority
    if let Some(after_scheme) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        // Use original-case slice after `://` so non-ASCII Unicode chars remain exact
        let orig_after = trimmed
            .find("://")
            .map(|p| &trimmed[p + 3..])
            .unwrap_or(after_scheme);
        let auth_end = orig_after.find(['/', '?', '#']).unwrap_or(orig_after.len());
        let authority = &orig_after[..auth_end];

        // Credential-stuffed URL (`https://bank.com@evil.tld`)
        let host_port = if let Some(at_pos) = authority.rfind('@') {
            push(
                line_no,
                PhishingCategory::CredentialStuffedUrl,
                trimmed.to_string(),
                format!(
                    "URL authority contains '@' credential prefix '{}', which masks the real destination '{}'",
                    &authority[..at_pos],
                    &authority[at_pos + 1..]
                ),
            );
            &authority[at_pos + 1..]
        } else {
            authority
        };

        let host = strip_port_from_host(host_port);
        if host.is_empty() {
            return;
        }

        // IP-literal link
        if is_ip_literal_host(host) {
            push(
                line_no,
                PhishingCategory::IpLiteralUrl,
                trimmed.to_string(),
                format!("Link targets raw IP literal '{host}' instead of a verifiable domain name"),
            );
        }

        // Punycode / IDN homograph check on host
        if let Some(reason) = detect_host_homograph_or_punycode(host) {
            push(
                line_no,
                PhishingCategory::PunycodeOrHomograph,
                trimmed.to_string(),
                reason,
            );
        }
    }
}

fn scan_dangerous_schemes_in_line<F>(line_no: usize, line: &str, push: &mut F)
where
    F: FnMut(usize, PhishingCategory, String, String),
{
    let lower = line.to_ascii_lowercase();
    for scheme in [
        "javascript:",
        "vbscript:",
        "data:text/html",
        "file://",
        "ms-msdt:",
        "search-ms:",
    ] {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(scheme) {
            let start = search + rel;
            let left_ok = start == 0 || !line.as_bytes()[start - 1].is_ascii_alphanumeric();
            if left_ok {
                let mut end = start + scheme.len();
                let bytes = line.as_bytes();
                while end < bytes.len()
                    && !matches!(
                        bytes[end],
                        b' ' | b'\t' | b'"' | b'\'' | b')' | b']' | b'>' | b'<'
                    )
                {
                    end += 1;
                }
                let matched = line[start..end].to_string();
                push(
                    line_no,
                    PhishingCategory::DangerousScheme,
                    matched,
                    format!("Dangerous URI scheme '{scheme}' detected"),
                );
                search = end.max(start + scheme.len());
            } else {
                search = start + scheme.len();
            }
        }
    }
}

fn scan_bare_homograph_tokens<F>(line_no: usize, line: &str, push: &mut F)
where
    F: FnMut(usize, PhishingCategory, String, String),
{
    for raw_tok in line.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(
                c,
                '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',' | ';' | ':' | '!' | '?'
            )
        });
        if tok.contains("://") || !tok.contains('.') {
            continue;
        }
        let host = tok.split('/').next().unwrap_or(tok);
        let host = strip_port_from_host(host);
        if let Some(reason) = detect_host_homograph_or_punycode(host) {
            push(
                line_no,
                PhishingCategory::PunycodeOrHomograph,
                tok.to_string(),
                reason,
            );
        }
    }
}

fn extract_markdown_links(line: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            if let Some(close_br) = line[i + 1..].find(']') {
                let br_end = i + 1 + close_br;
                if br_end + 1 < bytes.len() && bytes[br_end + 1] == b'(' {
                    if let Some(close_par) = find_closing_paren(line, br_end + 2) {
                        let visible = &line[i + 1..br_end];
                        let raw_target = line[br_end + 2..close_par].trim();
                        // Strip optional Markdown title: `(https://x "title")`
                        let target = raw_target.split_whitespace().next().unwrap_or(raw_target);
                        out.push((visible, target));
                        i = close_par + 1;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn find_closing_paren(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_html_links(line: &str) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    let lower = line.to_ascii_lowercase();
    let mut search = 0usize;
    while let Some(rel) = lower[search..].find("<a ") {
        let start = search + rel;
        let Some(tag_end_rel) = line[start..].find('>') else {
            break;
        };
        let tag_end = start + tag_end_rel;
        let open_tag = &line[start..=tag_end];
        let close_pos = lower[tag_end + 1..]
            .find("</a>")
            .map(|r| tag_end + 1 + r)
            .unwrap_or(line.len());
        let visible = line[tag_end + 1..close_pos].trim();
        if let Some(href) = crate::xml::extract_attr(open_tag, "href")
            .or_else(|| crate::xml::extract_attr(open_tag, "HREF"))
        {
            // Locate raw target slice inside open_tag if possible, else skip zero-copy trick by matching
            if let Some(href_pos) = open_tag.find(&href) {
                let target_slice = &open_tag[href_pos..href_pos + href.len()];
                out.push((visible, target_slice));
            }
        }
        search = close_pos.min(line.len());
        if search == start {
            break;
        }
    }
    out
}

fn extract_raw_url_tokens(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let lower = line.to_ascii_lowercase();
    for scheme in ["https://", "http://"] {
        let mut search = 0usize;
        while let Some(rel) = lower[search..].find(scheme) {
            let start = search + rel;
            let bytes = line.as_bytes();
            let mut end = start + scheme.len();
            while end < bytes.len()
                && !matches!(
                    bytes[end],
                    b' ' | b'\t' | b'"' | b'\'' | b')' | b']' | b'>' | b'<'
                )
            {
                end += 1;
            }
            out.push(&line[start..end]);
            search = end.max(start + scheme.len());
        }
    }
    out
}

fn strip_url_obfuscation(url: &str) -> String {
    url.chars()
        .filter(|c| !c.is_ascii_control() && !matches!(c, ' ' | '\t'))
        .collect()
}

fn extract_url_like_host(s: &str) -> Option<String> {
    let trimmed = s.trim().trim_matches(|c| matches!(c, '<' | '>'));
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find("://") {
        let scheme = &lower[..pos];
        if scheme != "http" && scheme != "https" {
            return None;
        }
        let after = &trimmed[pos + 3..];
        let auth_end = after.find(['/', '?', '#']).unwrap_or(after.len());
        let auth = &after[..auth_end];
        let host_port = auth.rsplit('@').next().unwrap_or(auth);
        let host = strip_port_from_host(host_port);
        if host.is_empty() {
            None
        } else {
            Some(host.to_string())
        }
    } else if !trimmed.contains(char::is_whitespace) && trimmed.contains('.') {
        // Bare domain like `www.trusted.org` or `trusted.org/login`
        let host_part = trimmed.split(['/', '?', '#']).next().unwrap_or("");
        let host = strip_port_from_host(host_part);
        let labels: Vec<&str> = host.split('.').collect();
        if labels.len() >= 2 {
            let tld = labels.last().copied().unwrap_or("").to_ascii_lowercase();
            let looks_like_tld = matches!(
                tld.as_str(),
                "com"
                    | "org"
                    | "net"
                    | "edu"
                    | "gov"
                    | "io"
                    | "co"
                    | "za"
                    | "uk"
                    | "de"
                    | "fr"
                    | "au"
                    | "ca"
                    | "xyz"
                    | "info"
                    | "biz"
                    | "app"
                    | "dev"
                    | "ai"
                    | "ac"
                    | "bank"
                    | "tld"
            );
            if looks_like_tld
                && labels
                    .iter()
                    .all(|l| !l.is_empty() && l.chars().all(|c| c.is_alphanumeric() || c == '-'))
            {
                return Some(host.to_string());
            }
        }
        None
    } else {
        None
    }
}

fn normalize_host_for_compare(host: &str) -> String {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower.strip_prefix("www.").unwrap_or(&lower).to_string()
}

fn strip_port_from_host(host_port: &str) -> &str {
    if host_port.starts_with('[') {
        if let Some(close) = host_port.find(']') {
            return &host_port[..=close];
        }
        return host_port;
    }
    host_port.split(':').next().unwrap_or(host_port)
}

fn is_ip_literal_host(host: &str) -> bool {
    // IPv6 literal `[::1]` or `[2001:db8::1]`
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    // Standard IPv4 literal
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // Hex-encoded IPv4 (`0x7f000001`) or single-integer decimal IPv4 (`2130706433`)
    if let Some(hex) = host.strip_prefix("0x").or_else(|| host.strip_prefix("0X")) {
        if !hex.is_empty() && hex.len() <= 8 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
    }
    host.len() >= 7
        && host.len() <= 10
        && host.bytes().all(|b| b.is_ascii_digit())
        && host.parse::<u32>().is_ok()
}

fn detect_host_homograph_or_punycode(host: &str) -> Option<String> {
    let lower = host.to_ascii_lowercase();
    if lower.split('.').any(|label| label.starts_with("xn--")) {
        return Some(format!(
            "Punycode IDN label ('xn--') detected in host '{host}' — inspect carefully for lookalike domain spoofing"
        ));
    }

    let mut has_latin = false;
    let mut has_cyrillic = false;
    let mut has_greek = false;
    for ch in host.chars() {
        if ch.is_ascii_alphabetic() {
            has_latin = true;
        } else if ('\u{0400}'..='\u{04FF}').contains(&ch) {
            has_cyrillic = true;
        } else if ('\u{0370}'..='\u{03FF}').contains(&ch) {
            has_greek = true;
        }
    }

    if has_latin && has_cyrillic {
        return Some(format!(
            "Mixed Latin + Cyrillic IDN homograph spoofing detected in host '{host}'"
        ));
    }
    if has_latin && has_greek {
        return Some(format!(
            "Mixed Latin + Greek IDN homograph spoofing detected in host '{host}'"
        ));
    }
    None
}

// ---------------------------------------------------------------------------
// Project Password Gating (`ProjectPasswordGate`)
// ---------------------------------------------------------------------------

/// Filename of the per-project password gate configuration file stored in `<project_root>`.
pub const PROJECT_GATE_FILE: &str = ".heyho-gate.json";
/// Current schema version for `.heyho-gate.json`.
pub const PROJECT_GATE_VERSION: u32 = 1;
/// Key-derivation algorithm identifier recorded in `.heyho-gate.json`.
pub const PROJECT_GATE_KDF: &str = "pbkdf2-hmac-sha256";
/// Minimum required password length (in Unicode scalar characters) for project password gates.
pub const MIN_GATE_PASSWORD_LEN: usize = 8;

const GATE_VERIFIER_DOMAIN: &[u8] = b"HEYHO-PROJECT-GATE-VERIFIER-V1";

/// Persisted project password gate configuration stored in `<project_root>/.heyho-gate.json`.
///
/// Strictly stores only KDF parameters, random salt, domain-separated verifier hash,
/// optional user hint, at-rest encryption flag, and brute-force lockout counters.
/// Plaintext passwords and raw derived keys are NEVER written to disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectGateConfig {
    pub version: u32,
    pub kdf: String,
    pub iterations: u32,
    pub salt_hex: String,
    pub verifier_hex: String,
    pub hint: Option<String>,
    pub encrypt_at_rest: bool,
    pub failed_attempts: u32,
    pub locked_until_epoch: u64,
    pub created_epoch: u64,
}

impl ProjectGateConfig {
    /// Serializes this configuration into the canonical 10-field JSON object.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::Number(f64::from(self.version)));
        m.insert("kdf".into(), JsonValue::String(self.kdf.clone()));
        m.insert(
            "iterations".into(),
            JsonValue::Number(f64::from(self.iterations)),
        );
        m.insert("salt_hex".into(), JsonValue::String(self.salt_hex.clone()));
        m.insert(
            "verifier_hex".into(),
            JsonValue::String(self.verifier_hex.clone()),
        );
        m.insert(
            "hint".into(),
            JsonValue::String(self.hint.clone().unwrap_or_default()),
        );
        m.insert(
            "encrypt_at_rest".into(),
            JsonValue::Bool(self.encrypt_at_rest),
        );
        m.insert(
            "failed_attempts".into(),
            JsonValue::Number(f64::from(self.failed_attempts)),
        );
        m.insert(
            "locked_until_epoch".into(),
            JsonValue::Number(self.locked_until_epoch as f64),
        );
        m.insert(
            "created_epoch".into(),
            JsonValue::Number(self.created_epoch as f64),
        );
        JsonValue::Object(m)
    }

    /// Parses and strictly validates a `.heyho-gate.json` [`JsonValue`] object.
    pub fn from_json(val: &JsonValue) -> Result<Self> {
        let obj = val.as_object().ok_or_else(|| {
            HeyHoError::InvalidFormat("project gate config must be a JSON object".into())
        })?;

        let version_u64 = obj
            .get("version")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing valid integer 'version'".into(),
                )
            })?;
        let version = u32::try_from(version_u64).map_err(|_| {
            HeyHoError::InvalidFormat("project gate config 'version' out of range".into())
        })?;
        if version != PROJECT_GATE_VERSION {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported project gate config version {version} (expected {PROJECT_GATE_VERSION})"
            )));
        }

        let kdf = obj
            .get("kdf")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat("project gate config missing string 'kdf'".into())
            })?
            .to_string();
        if kdf != PROJECT_GATE_KDF {
            return Err(HeyHoError::InvalidFormat(format!(
                "unsupported project gate KDF '{kdf}' (expected '{PROJECT_GATE_KDF}')"
            )));
        }

        let iters_u64 = obj
            .get("iterations")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing valid integer 'iterations'".into(),
                )
            })?;
        let iterations = u32::try_from(iters_u64).map_err(|_| {
            HeyHoError::SecurityViolation(format!(
                "project gate PBKDF2 iterations ({iters_u64}) outside safe bounds ({MIN_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
            ))
        })?;
        if !(MIN_PBKDF2_ITERS..=MAX_PBKDF2_ITERS).contains(&iterations) {
            return Err(HeyHoError::SecurityViolation(format!(
                "project gate PBKDF2 iterations ({iterations}) outside safe bounds ({MIN_PBKDF2_ITERS}..={MAX_PBKDF2_ITERS})"
            )));
        }

        let salt_hex = obj
            .get("salt_hex")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat("project gate config missing string 'salt_hex'".into())
            })?
            .to_string();
        let mut salt_check = hex_to_bytes(&salt_hex).ok_or_else(|| {
            HeyHoError::InvalidFormat("project gate config 'salt_hex' is not valid hex".into())
        })?;
        let salt_len = salt_check.len();
        zeroize_bytes(&mut salt_check);
        if !(16..=64).contains(&salt_len) {
            return Err(HeyHoError::InvalidFormat(format!(
                "project gate config salt length ({salt_len} bytes) outside permitted 16..=64 byte range"
            )));
        }

        let verifier_hex = obj
            .get("verifier_hex")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing string 'verifier_hex'".into(),
                )
            })?
            .to_string();
        let mut ver_check = hex_to_bytes(&verifier_hex).ok_or_else(|| {
            HeyHoError::InvalidFormat("project gate config 'verifier_hex' is not valid hex".into())
        })?;
        let ver_len = ver_check.len();
        zeroize_bytes(&mut ver_check);
        if ver_len != 32 {
            return Err(HeyHoError::InvalidFormat(format!(
                "project gate config verifier must be 32 bytes (64 hex chars), got {ver_len} bytes"
            )));
        }

        let hint = match obj.get("hint") {
            None | Some(JsonValue::Null) => None,
            Some(JsonValue::String(s)) => normalize_hint(Some(s.as_str())),
            Some(_) => {
                return Err(HeyHoError::InvalidFormat(
                    "project gate config 'hint' must be a string or null".into(),
                ))
            }
        };

        let encrypt_at_rest = obj
            .get("encrypt_at_rest")
            .and_then(JsonValue::as_bool)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing boolean 'encrypt_at_rest'".into(),
                )
            })?;

        let failed_u64 = obj
            .get("failed_attempts")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing valid integer 'failed_attempts'".into(),
                )
            })?;
        let failed_attempts = u32::try_from(failed_u64).map_err(|_| {
            HeyHoError::InvalidFormat("project gate config 'failed_attempts' out of range".into())
        })?;

        let locked_until_epoch = obj
            .get("locked_until_epoch")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing valid integer 'locked_until_epoch'".into(),
                )
            })?;

        let created_epoch = obj
            .get("created_epoch")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| {
                HeyHoError::InvalidFormat(
                    "project gate config missing valid integer 'created_epoch'".into(),
                )
            })?;

        Ok(Self {
            version,
            kdf,
            iterations,
            salt_hex,
            verifier_hex,
            hint,
            encrypt_at_rest,
            failed_attempts,
            locked_until_epoch,
            created_epoch,
        })
    }

    fn to_status(&self, now_epoch: u64) -> ProjectGateStatus {
        let lockout_remaining_secs = self.locked_until_epoch.saturating_sub(now_epoch);
        ProjectGateStatus {
            enabled: true,
            version: self.version,
            kdf: self.kdf.clone(),
            iterations: self.iterations,
            hint: self.hint.clone(),
            encrypt_at_rest: self.encrypt_at_rest,
            failed_attempts: self.failed_attempts,
            locked_out: lockout_remaining_secs > 0,
            lockout_remaining_secs,
            locked_until_epoch: self.locked_until_epoch,
            created_epoch: self.created_epoch,
        }
    }
}

/// Non-sensitive status snapshot of a project's password gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectGateStatus {
    pub enabled: bool,
    pub version: u32,
    pub kdf: String,
    pub iterations: u32,
    pub hint: Option<String>,
    pub encrypt_at_rest: bool,
    pub failed_attempts: u32,
    pub locked_out: bool,
    pub lockout_remaining_secs: u64,
    pub locked_until_epoch: u64,
    pub created_epoch: u64,
}

impl ProjectGateStatus {
    /// Returns a status representing a project without password gating enabled.
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            version: 0,
            kdf: String::new(),
            iterations: 0,
            hint: None,
            encrypt_at_rest: false,
            failed_attempts: 0,
            locked_out: false,
            lockout_remaining_secs: 0,
            locked_until_epoch: 0,
            created_epoch: 0,
        }
    }

    /// Serializes this non-sensitive status snapshot to [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("enabled".into(), JsonValue::Bool(self.enabled));
        m.insert("version".into(), JsonValue::Number(f64::from(self.version)));
        m.insert("kdf".into(), JsonValue::String(self.kdf.clone()));
        m.insert(
            "iterations".into(),
            JsonValue::Number(f64::from(self.iterations)),
        );
        m.insert(
            "hint".into(),
            match &self.hint {
                Some(h) => JsonValue::String(h.clone()),
                None => JsonValue::Null,
            },
        );
        m.insert(
            "encrypt_at_rest".into(),
            JsonValue::Bool(self.encrypt_at_rest),
        );
        m.insert(
            "failed_attempts".into(),
            JsonValue::Number(f64::from(self.failed_attempts)),
        );
        m.insert("locked_out".into(), JsonValue::Bool(self.locked_out));
        m.insert(
            "lockout_remaining_secs".into(),
            JsonValue::Number(self.lockout_remaining_secs as f64),
        );
        m.insert(
            "locked_until_epoch".into(),
            JsonValue::Number(self.locked_until_epoch as f64),
        );
        m.insert(
            "created_epoch".into(),
            JsonValue::Number(self.created_epoch as f64),
        );
        JsonValue::Object(m)
    }
}

/// Outcome of verifying a password against a project's password gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateVerifyOutcome {
    /// Password matched in constant time (failed attempts & lockout cleared).
    Unlocked,
    /// Password did not match; records cumulative failed attempts and any triggered lockout seconds.
    WrongPassword {
        failed_attempts: u32,
        lockout_remaining_secs: u64,
    },
    /// Verification was refused because an exponential backoff lockout is still active.
    LockedOut { remaining_secs: u64 },
    /// Project does not have password gating enabled.
    NotEnabled,
}

impl GateVerifyOutcome {
    /// Returns `true` if the project was successfully unlocked.
    #[must_use]
    pub fn is_unlocked(&self) -> bool {
        matches!(self, Self::Unlocked)
    }

    /// Serializes this verification outcome into [`JsonValue`].
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        match *self {
            Self::Unlocked => {
                m.insert("outcome".into(), JsonValue::String("unlocked".into()));
            }
            Self::WrongPassword {
                failed_attempts,
                lockout_remaining_secs,
            } => {
                m.insert("outcome".into(), JsonValue::String("wrong_password".into()));
                m.insert(
                    "failed_attempts".into(),
                    JsonValue::Number(f64::from(failed_attempts)),
                );
                m.insert(
                    "lockout_remaining_secs".into(),
                    JsonValue::Number(lockout_remaining_secs as f64),
                );
            }
            Self::LockedOut { remaining_secs } => {
                m.insert("outcome".into(), JsonValue::String("locked_out".into()));
                m.insert(
                    "remaining_secs".into(),
                    JsonValue::Number(remaining_secs as f64),
                );
            }
            Self::NotEnabled => {
                m.insert("outcome".into(), JsonValue::String("not_enabled".into()));
            }
        }
        JsonValue::Object(m)
    }
}

/// Pure-Rust Project Password Gate controller managing `<project_root>/.heyho-gate.json`.
///
/// Uses PBKDF2-HMAC-SHA256 (default 600,000 iterations), OS CSPRNG 256-bit salts,
/// domain-separated HMAC-SHA256 verifiers (never storing plaintext passwords or raw derived keys),
/// constant-time verification (`ct_eq`), volatile key zeroization (`zeroize_bytes`),
/// exponential brute-force lockout backoff, and atomic `0600` persistence on Unix.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProjectPasswordGate;

impl ProjectPasswordGate {
    /// Enables password gating for `project_dir`, creating `<project_root>/.heyho-gate.json`
    /// atomically (with `0600` permissions on Unix).
    ///
    /// Enforces a minimum password length of 8 characters and clamps optional `iterations`
    /// to `[MIN_PBKDF2_ITERS, MAX_PBKDF2_ITERS]` (defaulting to [`DEFAULT_PBKDF2_ITERS`] = 600,000).
    pub fn enable(
        project_dir: &Path,
        password: &str,
        hint: Option<&str>,
        encrypt_at_rest: bool,
        iterations: Option<u32>,
    ) -> Result<ProjectGateStatus> {
        validate_gate_password(password)?;
        let gate_path = resolve_gate_path(project_dir)?;
        if fs::symlink_metadata(&gate_path).is_ok() {
            return Err(HeyHoError::SecurityViolation(
                "project password gate is already enabled; use change_password or disable with the current passphrase".into(),
            ));
        }

        let iters = normalize_gate_iterations(iterations);
        let mut salt: [u8; 32] = csprng_bytes()?;
        let mut verifier = derive_gate_verifier(password, &salt, iters);
        let now = current_epoch_secs();

        let config = ProjectGateConfig {
            version: PROJECT_GATE_VERSION,
            kdf: PROJECT_GATE_KDF.to_string(),
            iterations: iters,
            salt_hex: bytes_to_hex(&salt),
            verifier_hex: bytes_to_hex(&verifier),
            hint: normalize_hint(hint),
            encrypt_at_rest,
            failed_attempts: 0,
            locked_until_epoch: 0,
            created_epoch: now,
        };

        zeroize_bytes(&mut salt);
        zeroize_bytes(&mut verifier);

        write_gate_config(&gate_path, &config)?;
        Ok(config.to_status(now))
    }

    /// Returns the non-sensitive gate status for `project_dir`.
    pub fn status(project_dir: &Path) -> Result<ProjectGateStatus> {
        Self::status_at(project_dir, current_epoch_secs())
    }

    /// Returns `true` if `project_dir` has a password gate file present.
    /// Fails closed (returns `true`) if `.heyho-gate.json` exists in a corrupted or symlinked state
    /// so callers never bypass a tampered gate.
    #[must_use]
    pub fn is_enabled(project_dir: &Path) -> bool {
        match safe_join(project_dir, PROJECT_GATE_FILE) {
            Ok(path) => match fs::symlink_metadata(&path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(_) => true,
            },
            Err(_) => fs::symlink_metadata(project_dir.join(PROJECT_GATE_FILE)).is_ok(),
        }
    }

    /// Verifies `password` against `project_dir`'s password gate in constant time with
    /// exponential brute-force backoff (0s attempts 1–3, 5s on 4th, 15s on 5th, 60s on 6th,
    /// 300s cap on >=7th). Resets `failed_attempts` and `locked_until_epoch` atomically on unlock.
    pub fn verify(project_dir: &Path, password: &str) -> Result<GateVerifyOutcome> {
        Self::verify_at(project_dir, password, current_epoch_secs())
    }

    /// Rotates the project password after verifying `current_password` (respecting active lockouts).
    /// Generates a fresh CSPRNG salt, updates the hint and optional iterations, resets failure
    /// counters, preserves `encrypt_at_rest` and `created_epoch`, and writes atomically (`0600`).
    pub fn change_password(
        project_dir: &Path,
        current_password: &str,
        new_password: &str,
        new_hint: Option<&str>,
        iterations: Option<u32>,
    ) -> Result<ProjectGateStatus> {
        let gate_path = resolve_gate_path(project_dir)?;
        if !gate_file_exists(&gate_path)? {
            return Err(HeyHoError::NotFound(
                "project password gate is not enabled for this directory".into(),
            ));
        }
        validate_gate_password(new_password)?;

        match Self::verify(project_dir, current_password)? {
            GateVerifyOutcome::Unlocked => {}
            GateVerifyOutcome::NotEnabled => {
                return Err(HeyHoError::NotFound(
                    "project password gate is not enabled for this directory".into(),
                ));
            }
            GateVerifyOutcome::LockedOut { remaining_secs } => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "project password gate is locked out for {remaining_secs}s due to repeated wrong passphrase attempts"
                )));
            }
            GateVerifyOutcome::WrongPassword {
                failed_attempts,
                lockout_remaining_secs,
            } => {
                return Err(HeyHoError::IntegrityError(format!(
                    "current passphrase is incorrect (failed attempts: {failed_attempts}, lockout: {lockout_remaining_secs}s)"
                )));
            }
        }

        let existing = load_gate_config(&gate_path)?;
        let iters = normalize_gate_iterations(iterations);
        let mut salt: [u8; 32] = csprng_bytes()?;
        let mut verifier = derive_gate_verifier(new_password, &salt, iters);
        let now = current_epoch_secs();

        let updated = ProjectGateConfig {
            version: PROJECT_GATE_VERSION,
            kdf: PROJECT_GATE_KDF.to_string(),
            iterations: iters,
            salt_hex: bytes_to_hex(&salt),
            verifier_hex: bytes_to_hex(&verifier),
            hint: normalize_hint(new_hint),
            encrypt_at_rest: existing.encrypt_at_rest,
            failed_attempts: 0,
            locked_until_epoch: 0,
            created_epoch: existing.created_epoch,
        };

        zeroize_bytes(&mut salt);
        zeroize_bytes(&mut verifier);

        write_gate_config(&gate_path, &updated)?;
        Ok(updated.to_status(now))
    }

    /// Verifies `current_password` (respecting active lockouts) before removing `.heyho-gate.json`.
    pub fn disable(project_dir: &Path, current_password: &str) -> Result<()> {
        let gate_path = resolve_gate_path(project_dir)?;
        if !gate_file_exists(&gate_path)? {
            return Err(HeyHoError::NotFound(
                "project password gate is not enabled for this directory".into(),
            ));
        }

        match Self::verify(project_dir, current_password)? {
            GateVerifyOutcome::Unlocked => {}
            GateVerifyOutcome::NotEnabled => {
                return Err(HeyHoError::NotFound(
                    "project password gate is not enabled for this directory".into(),
                ));
            }
            GateVerifyOutcome::LockedOut { remaining_secs } => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "project password gate is locked out for {remaining_secs}s due to repeated wrong passphrase attempts"
                )));
            }
            GateVerifyOutcome::WrongPassword {
                failed_attempts,
                lockout_remaining_secs,
            } => {
                return Err(HeyHoError::IntegrityError(format!(
                    "current passphrase is incorrect (failed attempts: {failed_attempts}, lockout: {lockout_remaining_secs}s)"
                )));
            }
        }

        fs::remove_file(&gate_path)?;
        #[cfg(unix)]
        if let Some(parent) = gate_path.parent() {
            if let Ok(d) = File::open(parent) {
                let _ = d.sync_all();
            }
        }
        Ok(())
    }

    /// Seals `project_dir` into an authenticated `.hhvault` file at `out_vault` using the existing
    /// vault encryption engine. If password gating is enabled on `project_dir`, `password` is
    /// verified first and the gate's PBKDF2 iteration count is used; otherwise `password` must
    /// satisfy minimum gate length and [`DEFAULT_PBKDF2_ITERS`] is used.
    pub fn seal_project_vault(
        project_dir: &Path,
        password: &str,
        out_vault: &Path,
    ) -> Result<usize> {
        let iterations = match Self::verify(project_dir, password)? {
            GateVerifyOutcome::Unlocked => {
                let gate_path = resolve_gate_path(project_dir)?;
                load_gate_config(&gate_path)?.iterations
            }
            GateVerifyOutcome::NotEnabled => {
                validate_gate_password(password)?;
                DEFAULT_PBKDF2_ITERS
            }
            GateVerifyOutcome::LockedOut { remaining_secs } => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "project password gate is locked out for {remaining_secs}s; cannot seal vault"
                )));
            }
            GateVerifyOutcome::WrongPassword {
                failed_attempts,
                lockout_remaining_secs,
            } => {
                return Err(HeyHoError::IntegrityError(format!(
                    "project gate passphrase is incorrect (failed attempts: {failed_attempts}, lockout: {lockout_remaining_secs}s)"
                )));
            }
        };
        seal_path_to_vault(project_dir, out_vault, password, iterations)
    }

    /// Authenticates, decrypts, and safely extracts a sealed `.hhvault` archive into `out_dir`,
    /// delegating to [`unseal_vault_to_dir`]. On Unix, enforces `0600` permissions if a
    /// `.heyho-gate.json` file was restored inside `out_dir`.
    pub fn unseal_project_vault(
        vault_path: &Path,
        out_dir: &Path,
        password: &str,
    ) -> Result<usize> {
        let count = unseal_vault_to_dir(vault_path, out_dir, password)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(gate_path) = resolve_gate_path(out_dir) {
                if let Ok(meta) = fs::symlink_metadata(&gate_path) {
                    if meta.is_file() {
                        fs::set_permissions(&gate_path, fs::Permissions::from_mode(0o600))?;
                    }
                }
            }
        }
        Ok(count)
    }

    fn status_at(project_dir: &Path, now_epoch: u64) -> Result<ProjectGateStatus> {
        let gate_path = resolve_gate_path(project_dir)?;
        if !gate_file_exists(&gate_path)? {
            return Ok(ProjectGateStatus::disabled());
        }
        let config = load_gate_config(&gate_path)?;
        Ok(config.to_status(now_epoch))
    }

    fn verify_at(project_dir: &Path, password: &str, now_epoch: u64) -> Result<GateVerifyOutcome> {
        let gate_path = resolve_gate_path(project_dir)?;
        if !gate_file_exists(&gate_path)? {
            return Ok(GateVerifyOutcome::NotEnabled);
        }

        let mut config = load_gate_config(&gate_path)?;
        if config.locked_until_epoch > now_epoch {
            return Ok(GateVerifyOutcome::LockedOut {
                remaining_secs: config.locked_until_epoch - now_epoch,
            });
        }

        let mut salt = hex_to_bytes(&config.salt_hex).ok_or_else(|| {
            HeyHoError::InvalidFormat("project gate config 'salt_hex' is invalid hex".into())
        })?;
        let mut expected_verifier = hex_to_bytes(&config.verifier_hex).ok_or_else(|| {
            HeyHoError::InvalidFormat("project gate config 'verifier_hex' is invalid hex".into())
        })?;
        let mut computed_verifier = derive_gate_verifier(password, &salt, config.iterations);
        let matched = ct_eq(&computed_verifier, &expected_verifier);

        zeroize_bytes(&mut salt);
        zeroize_bytes(&mut expected_verifier);
        zeroize_bytes(&mut computed_verifier);

        if matched {
            if config.failed_attempts != 0 || config.locked_until_epoch != 0 {
                config.failed_attempts = 0;
                config.locked_until_epoch = 0;
                write_gate_config(&gate_path, &config)?;
            }
            return Ok(GateVerifyOutcome::Unlocked);
        }

        config.failed_attempts = config.failed_attempts.saturating_add(1);
        let backoff = backoff_secs_for_attempt(config.failed_attempts);
        config.locked_until_epoch = if backoff > 0 {
            now_epoch.saturating_add(backoff)
        } else {
            0
        };
        write_gate_config(&gate_path, &config)?;
        Ok(GateVerifyOutcome::WrongPassword {
            failed_attempts: config.failed_attempts,
            lockout_remaining_secs: backoff,
        })
    }
}

/// Computes the exponential brute-force backoff delay (in seconds) for cumulative `failed_attempts`:
/// - Attempts 1–3: `0` s
/// - Attempt 4: `5` s
/// - Attempt 5: `15` s
/// - Attempt 6: `60` s
/// - Attempt >=7: `300` s (cap)
#[must_use]
pub fn backoff_secs_for_attempt(failed_attempts: u32) -> u64 {
    match failed_attempts {
        0..=3 => 0,
        4 => 5,
        5 => 15,
        6 => 60,
        _ => 300,
    }
}

fn validate_gate_password(password: &str) -> Result<()> {
    let char_len = password.chars().count();
    if char_len < MIN_GATE_PASSWORD_LEN {
        return Err(HeyHoError::SecurityViolation(format!(
            "project gate passphrase is too short ({char_len} characters): minimum required length is {MIN_GATE_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

fn normalize_gate_iterations(iterations: Option<u32>) -> u32 {
    iterations
        .unwrap_or(DEFAULT_PBKDF2_ITERS)
        .clamp(MIN_PBKDF2_ITERS, MAX_PBKDF2_ITERS)
}

fn normalize_hint(hint: Option<&str>) -> Option<String> {
    hint.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn derive_gate_verifier(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut pw_copy = password.as_bytes().to_vec();
    let mut derived_key = pbkdf2_hmac_sha256(&pw_copy, salt, iterations, 32);
    zeroize_bytes(&mut pw_copy);
    let verifier = hmac_sha256(&derived_key, GATE_VERIFIER_DOMAIN);
    zeroize_bytes(&mut derived_key);
    verifier
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn resolve_gate_path(project_dir: &Path) -> Result<PathBuf> {
    let gate_path = safe_join(project_dir, PROJECT_GATE_FILE)?;
    if let Ok(meta) = fs::symlink_metadata(&gate_path) {
        if meta.file_type().is_symlink() {
            return Err(HeyHoError::SecurityViolation(
                "project gate config '.heyho-gate.json' must not be a symlink".into(),
            ));
        }
        if meta.is_dir() {
            return Err(HeyHoError::InvalidFormat(
                "project gate config path '.heyho-gate.json' is a directory".into(),
            ));
        }
    }
    Ok(gate_path)
}

fn gate_file_exists(gate_path: &Path) -> Result<bool> {
    match fs::symlink_metadata(gate_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HeyHoError::SecurityViolation(
                    "project gate config '.heyho-gate.json' must not be a symlink".into(),
                ));
            }
            if !meta.is_file() {
                return Err(HeyHoError::InvalidFormat(
                    "project gate config path '.heyho-gate.json' is not a regular file".into(),
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(HeyHoError::Io(e)),
    }
}

fn load_gate_config(gate_path: &Path) -> Result<ProjectGateConfig> {
    let raw = fs::read_to_string(gate_path)?;
    let parsed = parse_json(&raw)?;
    ProjectGateConfig::from_json(&parsed)
}

fn write_gate_config(gate_path: &Path, config: &ProjectGateConfig) -> Result<()> {
    let mut content = config.to_json().to_pretty_string();
    content.push('\n');
    atomic_write_private(gate_path, &content)
}

#[cfg(unix)]
fn atomic_write_private(path: &Path, content: &str) -> Result<()> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "gate".to_string());

    let mut chosen: Option<(PathBuf, File)> = None;
    for attempt in 0u32..8 {
        let rand_suffix = csprng_bytes::<6>()
            .map(|b| bytes_to_hex(&b))
            .unwrap_or_else(|_| format!("{:x}", current_epoch_secs()));
        let candidate = parent.join(format!(
            ".{file_name}.heyho.tmp.{pid}.{attempt}.{rand_suffix}"
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(file) => {
                chosen = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(HeyHoError::Io(e)),
        }
    }

    let (tmp_path, mut tmp_file) = chosen.ok_or_else(|| {
        HeyHoError::Other("failed to allocate private temporary file for project gate".into())
    })?;

    let res = (|| -> Result<()> {
        tmp_file.set_permissions(fs::Permissions::from_mode(0o600))?;
        tmp_file.write_all(content.as_bytes())?;
        tmp_file.sync_all()?;
        drop(tmp_file);
        fs::rename(&tmp_path, path)?;
        if let Ok(d) = File::open(parent) {
            let _ = d.sync_all();
        }
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(not(unix))]
fn atomic_write_private(path: &Path, content: &str) -> Result<()> {
    atomic_write(path, content)
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if bytes.is_empty() || bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Strict Rootless & Unprivileged Runtime Guard (Zero `unsafe`)
// ---------------------------------------------------------------------------

/// Enforces strict rootless, unprivileged user-space execution with zero `unsafe` code.
///
/// - **Linux**: parses `/proc/self/status` `Uid:` fields (rejects if real, effective, saved,
///   or filesystem UID is `0`) and rejects `SUDO_UID`, `SUDO_USER`, `DOAS_USER`, `PKEXEC_UID`.
/// - **Other Unix (e.g. macOS)**: rejects elevation env markers (`SUDO_UID`, `SUDO_USER`,
///   `DOAS_USER`, `PKEXEC_UID`, `EUID=0`, `USER=root`) and verifies effective UID via `id -u`.
/// - **Windows**: rejects `SYSTEM` / service-account / elevation environment markers and
///   admin-only system directories (`\Windows\System32`, `\Windows\SysWOW64`, `systemprofile`).
pub fn enforce_rootless_unprivileged() -> Result<()> {
    let proc_status = if cfg!(target_os = "linux") {
        fs::read_to_string("/proc/self/status").ok()
    } else {
        None
    };

    let keys = [
        "SUDO_UID",
        "SUDO_USER",
        "DOAS_USER",
        "PKEXEC_UID",
        "EUID",
        "UID",
        "USER",
        "LOGNAME",
        "USERNAME",
        "USERPROFILE",
        "HEYHO_ELEVATED",
        "RUNAS_ADMIN",
    ];
    let owned_env: Vec<(&str, String)> = keys
        .iter()
        .filter_map(|&k| std::env::var(k).ok().map(|v| (k, v)))
        .collect();
    let env_refs: Vec<(&str, &str)> = owned_env.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let cwd = std::env::current_dir().ok();

    validate_rootless_environment(
        proc_status.as_deref(),
        &env_refs,
        cwd.as_deref(),
        cfg!(windows),
    )?;

    // On non-Linux Unix (e.g. macOS) where `/proc/self/status` does not exist, verify EUID via `id -u`.
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if let Ok(output) = std::process::Command::new("id").arg("-u").output() {
            if output.status.success() {
                if let Ok(uid_text) = std::str::from_utf8(&output.stdout) {
                    if uid_text.trim() == "0" {
                        return Err(HeyHoError::SecurityViolation(
                            "rootless policy violation: refusing to run as root (effective UID 0)"
                                .into(),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

/// Pure, deterministic rootless/unprivileged environment evaluator (100% safe Rust, zero `unsafe`).
///
/// Exposed publicly so callers and unit tests can validate Linux `/proc/self/status`,
/// Unix sudo/doas markers, and Windows elevated/system contexts without mutating process globals.
pub fn validate_rootless_environment(
    proc_self_status: Option<&str>,
    env_vars: &[(&str, &str)],
    cwd: Option<&Path>,
    is_windows: bool,
) -> Result<()> {
    if is_windows {
        for &(k, v) in env_vars {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                continue;
            }
            if k.eq_ignore_ascii_case("USERNAME") {
                let upper = trimmed.to_ascii_uppercase();
                if matches!(
                    upper.as_str(),
                    "SYSTEM"
                        | "NT AUTHORITY\\SYSTEM"
                        | "LOCAL SERVICE"
                        | "NETWORK SERVICE"
                        | "TRUSTEDINSTALLER"
                ) {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "rootless policy violation: refusing privileged Windows system account '{trimmed}'"
                    )));
                }
            }
            if k.eq_ignore_ascii_case("HEYHO_ELEVATED") || k.eq_ignore_ascii_case("RUNAS_ADMIN") {
                let lower = trimmed.to_ascii_lowercase();
                if matches!(lower.as_str(), "1" | "true" | "yes") {
                    return Err(HeyHoError::SecurityViolation(format!(
                        "rootless policy violation: Windows elevation marker '{k}={trimmed}' detected"
                    )));
                }
            }
            if k.eq_ignore_ascii_case("USERPROFILE") {
                let norm = trimmed.replace('/', "\\").to_ascii_lowercase();
                if norm.contains("\\system32\\config\\systemprofile")
                    || norm.contains("\\syswow64\\config\\systemprofile")
                {
                    return Err(HeyHoError::SecurityViolation(
                        "rootless policy violation: refusing Windows SYSTEM profile directory"
                            .into(),
                    ));
                }
            }
        }
        if let Some(dir) = cwd {
            let norm = dir
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            if is_windows_admin_system_dir(&norm) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "rootless policy violation: refusing execution inside admin-only Windows system directory '{}'",
                    dir.display()
                )));
            }
        }
        return Ok(());
    }

    // Unix / Linux rootless guard: parse `/proc/self/status` `Uid:` (real, effective, saved-set,
    // filesystem UIDs) in pure safe Rust; if ANY of the 4 kernel UID slots is 0, refuse immediately.
    if let Some(status_text) = proc_self_status {
        if let Some(uids) = parse_proc_status_uids(status_text) {
            if uids.contains(&0) {
                return Err(HeyHoError::SecurityViolation(format!(
                    "rootless policy violation: refusing root execution (/proc/self/status Uid={uids:?})"
                )));
            }
        }
    }

    for &(k, v) in env_vars {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        match k {
            "SUDO_UID" | "SUDO_USER" | "DOAS_USER" | "PKEXEC_UID" => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "rootless policy violation: privilege-escalation environment variable '{k}' is set"
                )));
            }
            "EUID" | "UID" if trimmed == "0" => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "rootless policy violation: refusing root execution ({k}=0)"
                )));
            }
            "USER" | "LOGNAME" if trimmed.eq_ignore_ascii_case("root") => {
                return Err(HeyHoError::SecurityViolation(format!(
                    "rootless policy violation: refusing root account ({k}={trimmed})"
                )));
            }
            _ => {}
        }
    }

    Ok(())
}

fn parse_proc_status_uids(status_text: &str) -> Option<Vec<u32>> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let parsed: Vec<u32> = rest
                .split_whitespace()
                .filter_map(|tok| tok.parse::<u32>().ok())
                .collect();
            if !parsed.is_empty() {
                return Some(parsed);
            }
        }
    }
    None
}

fn is_windows_admin_system_dir(norm_lower: &str) -> bool {
    let trimmed = norm_lower.trim_end_matches('\\');
    trimmed.ends_with("\\windows\\system32")
        || trimmed.contains("\\windows\\system32\\")
        || trimmed.ends_with("\\windows\\syswow64")
        || trimmed.contains("\\windows\\syswow64\\")
        || trimmed == "c:\\program files"
        || trimmed.starts_with("c:\\program files\\")
        || trimmed == "c:\\program files (x86)"
        || trimmed.starts_with("c:\\program files (x86)\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_sha256_matches_rfc4231_case2() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn pbkdf2_hmac_sha256_matches_standard_vector() {
        // Password = "password", Salt = "salt", c = 2, dkLen = 32
        let dk = pbkdf2_hmac_sha256(b"password", b"salt", 2, 32);
        assert_eq!(
            bytes_to_hex(&dk),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
    }

    #[test]
    fn os_csprng_produces_distinct_non_zero_entropy() {
        let a: [u8; 32] = random_bytes().unwrap();
        let b: [u8; 32] = random_bytes().unwrap();
        assert_ne!(a, [0u8; 32]);
        assert_ne!(b, [0u8; 32]);
        assert_ne!(a, b);
    }

    #[test]
    fn vault_header_rejects_overflow_ciphertext_length() {
        let mut crafted = vec![0u8; 86];
        crafted[0..8].copy_from_slice(VAULT_MAGIC);
        crafted[8..10].copy_from_slice(&VAULT_VERSION.to_be_bytes());
        crafted[10..14].copy_from_slice(&4_000u32.to_be_bytes());
        crafted[46..54].copy_from_slice(&(u64::MAX - 10).to_be_bytes());
        let err = parse_vault_header(&crafted).unwrap_err();
        assert!(matches!(
            err,
            HeyHoError::IntegrityError(_) | HeyHoError::InvalidFormat(_)
        ));
    }

    #[test]
    fn vault_600k_encrypt_decrypt_rejects_wrong_pass_and_one_bit_tamper() {
        assert_eq!(DEFAULT_PBKDF2_ITERS, 600_000);
        let secret = b"Confidential manuscript and cohort metadata.";
        #[cfg(not(debug_assertions))]
        let sealed = encrypt_vault_bytes(secret, "Correct-Horse-Battery-2026!").unwrap();
        #[cfg(debug_assertions)]
        let sealed =
            encrypt_vault_bytes_with_iters(secret, "Correct-Horse-Battery-2026!", 4_000).unwrap();

        let hdr = parse_vault_header(&sealed).unwrap();
        #[cfg(not(debug_assertions))]
        assert_eq!(hdr.iterations, 600_000);
        #[cfg(debug_assertions)]
        assert_eq!(hdr.iterations, 4_000);

        let opened = decrypt_vault_bytes(&sealed, "Correct-Horse-Battery-2026!").unwrap();
        assert_eq!(opened, secret);

        assert!(matches!(
            decrypt_vault_bytes(&sealed, "wrong-pass"),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Flip 1 bit in header, ciphertext, and MAC tag — every single one MUST fail
        for flip_idx in [10usize, 20, 40, 56, sealed.len() - 1] {
            let mut tampered = sealed.clone();
            tampered[flip_idx] ^= 0x01;
            assert!(
                decrypt_vault_bytes(&tampered, "Correct-Horse-Battery-2026!").is_err(),
                "1-bit tamper at byte {flip_idx} was not rejected"
            );
        }
    }

    #[test]
    fn privacy_scanner_detects_all_categories_with_100_percent_redaction() {
        // Valid Luhn SA ID: 9001015009086 (90-01-01, male, citizen 0, Luhn sum = 40 mod 10 == 0)
        assert!(is_valid_sa_id_number("9001015009086"));
        assert!(!is_valid_sa_id_number("9001015009087")); // invalid Luhn
        assert!(!is_valid_sa_id_number("9013015009086")); // invalid month 13
        assert!(!is_valid_sa_id_number("9902295009081")); // non-leap Feb 29

        let sa_id = "9001015009086";
        let pat = "PAT-0991";
        let subj = "SUBJ_00412";
        let mrn = "MRN-882104";
        let sample_id = "SAMPLE_0077";
        let custom_id = "COHORT-99123";
        let home_path = "/home/alice/private/cohort.tsv";
        let api_key = "ghp_1234567890abcdefghijklmnopQRSTUV";
        let pem = "-----BEGIN RSA PRIVATE KEY-----";
        let cc = "4532-0151-1283-0366"; // Valid Visa Luhn test card
        let seed =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";

        // Regression test for vault.rs:641 PEM early-return leak: SA ID BEFORE PEM on same line MUST ALSO be redacted!
        let sample = format!(
            "Subject {sa_id} identifiers {pat}, {subj}, {mrn}, {sample_id}, {custom_id}\n\
             File located at {home_path}\n\
             Token={api_key}\n\
             LeakCheck {sa_id} and {api_key} before {pem}\n\
             Card: {cc}\n\
             Wallet: {seed}\n\
             Clean text with normal word PATH and 123456789012.\n"
        );

        let scanner = PrivacyPreflightScanner::with_custom_prefixes(vec!["COHORT".into()]);
        let report = scanner.scan_text(&sample, Some("draft.tex"));
        assert!(!report.passed);
        assert!(report.findings.len() >= 12);

        let json_str = report.to_json().to_compact_string();
        for secret in [
            sa_id, pat, subj, mrn, sample_id, custom_id, home_path, api_key, pem, cc, seed,
        ] {
            assert!(
                !json_str.contains(secret),
                "raw secret '{secret}' leaked into redacted report!"
            );
        }
        assert!(json_str.contains("[REDACTED:SA_ID_NUMBER]"));
        assert!(json_str.contains("[REDACTED:CLINICAL_OR_RESEARCH_ID]"));
        assert!(json_str.contains("[REDACTED:PERSONAL_PATH]"));
        assert!(json_str.contains("[REDACTED:API_KEY_OR_SECRET]"));
        assert!(json_str.contains("[REDACTED:PEM_PRIVATE_KEY]"));
        assert!(json_str.contains("[REDACTED:CREDIT_CARD_NUMBER]"));
        assert!(json_str.contains("[REDACTED:CRYPTO_SEED_PHRASE]"));
    }

    #[test]
    fn phishing_scanner_detects_all_scam_and_deceptive_link_vectors() {
        let doc = "\
Check [https://trusted.org](https://scam.xyz/login) now!
Also visit https://xn--pypal-4ve.com/verify and https://p\u{0430}ypal.com/auth
Login at https://bank.com@evil.tld/reset
Download from http://198.51.100.42/invoice.exe or http://[2001:db8::1]/panel
Click [bonus](javascript:alert(1)) or [doc](vbscript:msgbox(1))
Payload [html](data:text/html,<script>alert(1)</script>)
Local [share](file:///etc/passwd) or ms-msdt:/id and search-ms:query=passwords
Safe benign link: [https://docs.rs/std](https://docs.rs/std/fs) and [Wits](https://www.wits.ac.za)
";

        let findings = scan_phishing_and_scam_links(doc);
        let cats: HashSet<PhishingCategory> = findings.iter().map(|f| f.category).collect();

        assert!(cats.contains(&PhishingCategory::MismatchedLinkTarget));
        assert!(cats.contains(&PhishingCategory::PunycodeOrHomograph));
        assert!(cats.contains(&PhishingCategory::CredentialStuffedUrl));
        assert!(cats.contains(&PhishingCategory::IpLiteralUrl));
        assert!(cats.contains(&PhishingCategory::DangerousScheme));

        // Verify both Punycode and mixed Latin+Cyrillic homograph were caught
        assert!(findings
            .iter()
            .any(|f| f.category == PhishingCategory::PunycodeOrHomograph
                && f.matched.contains("xn--")));
        assert!(findings
            .iter()
            .any(|f| f.category == PhishingCategory::PunycodeOrHomograph
                && f.explanation.contains("Cyrillic")));

        // Verify all 6 dangerous schemes were caught
        for scheme in [
            "javascript:",
            "vbscript:",
            "data:text/html",
            "file://",
            "ms-msdt:",
            "search-ms:",
        ] {
            assert!(
                findings
                    .iter()
                    .any(|f| f.category == PhishingCategory::DangerousScheme
                        && f.matched.to_ascii_lowercase().contains(scheme)),
                "missing dangerous scheme finding for {scheme}"
            );
        }

        // Verify the benign line (line 8) triggered ZERO findings
        assert!(!findings.iter().any(|f| f.line == 8));
    }

    fn temp_gate_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let rand = csprng_bytes::<4>()
            .map(|b| bytes_to_hex(&b))
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "heyho_gate_{tag}_{}_{}_{}",
            std::process::id(),
            nanos,
            rand
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn project_gate_enable_status_verify_change_disable_lifecycle() {
        let dir = temp_gate_dir("lifecycle");
        let pw1 = "Tr0ub4dor&3-Alpha!";
        let pw2 = "Correct-Horse-Battery-Staple-2026!";

        // Fresh project: disabled
        assert!(!ProjectPasswordGate::is_enabled(&dir));
        let st0 = ProjectPasswordGate::status(&dir).unwrap();
        assert!(!st0.enabled);
        assert_eq!(st0.iterations, 0);
        assert_eq!(
            ProjectPasswordGate::verify(&dir, pw1).unwrap(),
            GateVerifyOutcome::NotEnabled
        );
        assert!(matches!(
            ProjectPasswordGate::disable(&dir, pw1),
            Err(HeyHoError::NotFound(_))
        ));
        assert!(matches!(
            ProjectPasswordGate::change_password(&dir, pw1, pw2, None, Some(2_000)),
            Err(HeyHoError::NotFound(_))
        ));

        // Enable gate
        let st1 = ProjectPasswordGate::enable(
            &dir,
            pw1,
            Some("Favourite thesis draft"),
            true,
            Some(2_000),
        )
        .unwrap();
        assert!(st1.enabled);
        assert_eq!(st1.version, 1);
        assert_eq!(st1.kdf, "pbkdf2-hmac-sha256");
        assert_eq!(st1.iterations, 2_000);
        assert_eq!(st1.hint.as_deref(), Some("Favourite thesis draft"));
        assert!(st1.encrypt_at_rest);
        assert_eq!(st1.failed_attempts, 0);
        assert!(!st1.locked_out);
        assert_eq!(st1.lockout_remaining_secs, 0);
        assert_eq!(st1.locked_until_epoch, 0);
        assert!(st1.created_epoch > 0);
        assert!(ProjectPasswordGate::is_enabled(&dir));

        // Re-enabling without disabling/changing must be refused
        assert!(matches!(
            ProjectPasswordGate::enable(&dir, pw2, None, false, Some(2_000)),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Verify .heyho-gate.json contains ONLY the exact 10 keys and ZERO plaintext or raw derived key
        let gate_path = dir.join(PROJECT_GATE_FILE);
        let raw_json = fs::read_to_string(&gate_path).unwrap();
        assert!(
            !raw_json.contains(pw1),
            "plaintext password leaked into .heyho-gate.json"
        );
        let parsed = parse_json(&raw_json).unwrap();
        let obj = parsed.as_object().unwrap();
        let expected_keys: HashSet<&str> = [
            "version",
            "kdf",
            "iterations",
            "salt_hex",
            "verifier_hex",
            "hint",
            "encrypt_at_rest",
            "failed_attempts",
            "locked_until_epoch",
            "created_epoch",
        ]
        .into_iter()
        .collect();
        let actual_keys: HashSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(actual_keys, expected_keys);

        let cfg1 = ProjectGateConfig::from_json(&parsed).unwrap();
        let salt1 = hex_to_bytes(&cfg1.salt_hex).unwrap();
        let raw_dk1 = pbkdf2_hmac_sha256(pw1.as_bytes(), &salt1, cfg1.iterations, 32);
        let raw_dk1_hex = bytes_to_hex(&raw_dk1);
        assert!(
            !raw_json.contains(&raw_dk1_hex),
            "raw PBKDF2 derived key must NEVER be persisted in .heyho-gate.json"
        );

        // Status JSON never exposes salt_hex or verifier_hex
        let status_json = ProjectPasswordGate::status(&dir)
            .unwrap()
            .to_json()
            .to_compact_string();
        assert!(!status_json.contains(&cfg1.salt_hex));
        assert!(!status_json.contains(&cfg1.verifier_hex));

        // Verify correct password unlocks
        assert_eq!(
            ProjectPasswordGate::verify(&dir, pw1).unwrap(),
            GateVerifyOutcome::Unlocked
        );

        // Change password rejects wrong current password & short new password
        assert!(matches!(
            ProjectPasswordGate::change_password(&dir, "WrongPass999", pw2, None, Some(2_000)),
            Err(HeyHoError::IntegrityError(_))
        ));
        assert!(matches!(
            ProjectPasswordGate::change_password(&dir, pw1, "short7!", None, Some(2_000)),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Change password succeeds, rotates salt, preserves encrypt_at_rest & created_epoch, resets failures
        let st2 =
            ProjectPasswordGate::change_password(&dir, pw1, pw2, Some("Updated hint"), Some(2_500))
                .unwrap();
        assert!(st2.enabled);
        assert_eq!(st2.iterations, 2_500);
        assert_eq!(st2.hint.as_deref(), Some("Updated hint"));
        assert!(st2.encrypt_at_rest);
        assert_eq!(st2.created_epoch, st1.created_epoch);
        assert_eq!(st2.failed_attempts, 0);

        let raw_json2 = fs::read_to_string(&gate_path).unwrap();
        assert!(!raw_json2.contains(pw1));
        assert!(!raw_json2.contains(pw2));
        let cfg2 = ProjectGateConfig::from_json(&parse_json(&raw_json2).unwrap()).unwrap();
        assert_ne!(cfg2.salt_hex, cfg1.salt_hex);
        assert_ne!(cfg2.verifier_hex, cfg1.verifier_hex);

        // Old password now fails; new password unlocks
        assert!(matches!(
            ProjectPasswordGate::verify(&dir, pw1).unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 1,
                lockout_remaining_secs: 0
            }
        ));
        assert_eq!(
            ProjectPasswordGate::verify(&dir, pw2).unwrap(),
            GateVerifyOutcome::Unlocked
        );
        assert_eq!(
            ProjectPasswordGate::status(&dir).unwrap().failed_attempts,
            0
        );

        // Disable rejects wrong password and leaves gate active
        assert!(matches!(
            ProjectPasswordGate::disable(&dir, pw1),
            Err(HeyHoError::IntegrityError(_))
        ));
        assert!(ProjectPasswordGate::is_enabled(&dir));

        // Disable succeeds with current password and removes .heyho-gate.json
        ProjectPasswordGate::disable(&dir, pw2).unwrap();
        assert!(!ProjectPasswordGate::is_enabled(&dir));
        assert!(!gate_path.exists());
        assert!(!ProjectPasswordGate::status(&dir).unwrap().enabled);
        assert_eq!(
            ProjectPasswordGate::verify(&dir, pw2).unwrap(),
            GateVerifyOutcome::NotEnabled
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_gate_short_password_rejected_with_helpful_error() {
        let dir = temp_gate_dir("short_pw");
        for bad in ["", "a", "1234567", "αβγδεζη"] {
            let err = ProjectPasswordGate::enable(&dir, bad, None, false, Some(1_000)).unwrap_err();
            assert!(matches!(err, HeyHoError::SecurityViolation(_)));
            assert_eq!(err.code(), "HH-E007");
            let msg = err.to_string();
            assert!(
                msg.contains("8") && msg.to_ascii_lowercase().contains("passphrase"),
                "expected helpful minimum-length error message, got: {msg}"
            );
            assert!(!ProjectPasswordGate::is_enabled(&dir));
        }

        // Exact 8-character ASCII and 8-character multi-byte UTF-8 passwords succeed
        let ok_ascii = ProjectPasswordGate::enable(&dir, "12345678", None, false, Some(1_000));
        assert!(ok_ascii.is_ok());
        ProjectPasswordGate::disable(&dir, "12345678").unwrap();

        let ok_utf8 = ProjectPasswordGate::enable(&dir, "αβγδεζηθ", None, false, Some(1_000));
        assert!(ok_utf8.is_ok());
        assert_eq!(
            ProjectPasswordGate::verify(&dir, "αβγδεζηθ").unwrap(),
            GateVerifyOutcome::Unlocked
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_gate_exponential_backoff_lockout_and_reset() {
        assert_eq!(backoff_secs_for_attempt(0), 0);
        assert_eq!(backoff_secs_for_attempt(1), 0);
        assert_eq!(backoff_secs_for_attempt(2), 0);
        assert_eq!(backoff_secs_for_attempt(3), 0);
        assert_eq!(backoff_secs_for_attempt(4), 5);
        assert_eq!(backoff_secs_for_attempt(5), 15);
        assert_eq!(backoff_secs_for_attempt(6), 60);
        assert_eq!(backoff_secs_for_attempt(7), 300);
        assert_eq!(backoff_secs_for_attempt(99), 300);

        let dir = temp_gate_dir("backoff");
        let pw = "Strong-Passphrase-9876!";
        ProjectPasswordGate::enable(&dir, pw, None, false, Some(1_000)).unwrap();

        let mut t = 1_700_000_000u64;
        // Attempts 1–3: 0s lockout
        for attempt in 1..=3u32 {
            assert_eq!(
                ProjectPasswordGate::verify_at(&dir, "WrongPass123", t).unwrap(),
                GateVerifyOutcome::WrongPassword {
                    failed_attempts: attempt,
                    lockout_remaining_secs: 0,
                }
            );
        }

        // Attempt 4: 5s lockout
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, "WrongPass123", t).unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 4,
                lockout_remaining_secs: 5,
            }
        );

        // During lockout (+2s): even the CORRECT password is refused without resetting attempts
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, pw, t + 2).unwrap(),
            GateVerifyOutcome::LockedOut { remaining_secs: 3 }
        );
        let st_locked = ProjectPasswordGate::status_at(&dir, t + 2).unwrap();
        assert!(st_locked.locked_out);
        assert_eq!(st_locked.lockout_remaining_secs, 3);
        assert_eq!(st_locked.failed_attempts, 4);

        // Attempt 5 after 5s expiry: 15s lockout
        t += 5;
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, "WrongPass123", t).unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 5,
                lockout_remaining_secs: 15,
            }
        );

        // Attempt 6 after 15s expiry: 60s lockout
        t += 15;
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, "WrongPass123", t).unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 6,
                lockout_remaining_secs: 60,
            }
        );

        // Attempt 7 after 60s expiry: 300s lockout
        t += 60;
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, "WrongPass123", t).unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 7,
                lockout_remaining_secs: 300,
            }
        );

        // Attempt 8 after 300s expiry: capped at 300s
        t += 300;
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, "WrongPass123", t).unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 8,
                lockout_remaining_secs: 300,
            }
        );

        // Valid unlock after lockout expiry resets failed_attempts & locked_until_epoch atomically
        t += 300;
        assert_eq!(
            ProjectPasswordGate::verify_at(&dir, pw, t).unwrap(),
            GateVerifyOutcome::Unlocked
        );
        let st_reset = ProjectPasswordGate::status_at(&dir, t).unwrap();
        assert_eq!(st_reset.failed_attempts, 0);
        assert!(!st_reset.locked_out);
        assert_eq!(st_reset.locked_until_epoch, 0);

        // Public wall-clock verify() triggers live lockout on 4th failure and blocks disable/change
        for attempt in 1..=3u32 {
            assert_eq!(
                ProjectPasswordGate::verify(&dir, "WrongPass123").unwrap(),
                GateVerifyOutcome::WrongPassword {
                    failed_attempts: attempt,
                    lockout_remaining_secs: 0,
                }
            );
        }
        assert_eq!(
            ProjectPasswordGate::verify(&dir, "WrongPass123").unwrap(),
            GateVerifyOutcome::WrongPassword {
                failed_attempts: 4,
                lockout_remaining_secs: 5,
            }
        );
        match ProjectPasswordGate::verify(&dir, pw).unwrap() {
            GateVerifyOutcome::LockedOut { remaining_secs } => {
                assert!((1..=5).contains(&remaining_secs));
            }
            other => panic!("expected live LockedOut outcome, got {other:?}"),
        }
        assert!(matches!(
            ProjectPasswordGate::disable(&dir, pw),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            ProjectPasswordGate::change_password(
                &dir,
                pw,
                "Another-Strong-Pass!",
                None,
                Some(1_000)
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_gate_iterations_clamping_and_tamper_rejection() {
        assert_eq!(normalize_gate_iterations(None), DEFAULT_PBKDF2_ITERS);
        assert_eq!(normalize_gate_iterations(None), 600_000);
        assert_eq!(normalize_gate_iterations(Some(1)), MIN_PBKDF2_ITERS);
        assert_eq!(
            normalize_gate_iterations(Some(99_999_999)),
            MAX_PBKDF2_ITERS
        );

        let dir = temp_gate_dir("clamp_tamper");
        let st =
            ProjectPasswordGate::enable(&dir, "ValidPass1234!", None, false, Some(10)).unwrap();
        assert_eq!(st.iterations, MIN_PBKDF2_ITERS);

        // Tamper iterations below MIN_PBKDF2_ITERS -> fail closed with SecurityViolation
        let gate_path = dir.join(PROJECT_GATE_FILE);
        let raw = fs::read_to_string(&gate_path).unwrap();
        let downgraded = raw.replace("1000", "1");
        fs::write(&gate_path, downgraded).unwrap();
        assert!(ProjectPasswordGate::is_enabled(&dir));
        assert!(matches!(
            ProjectPasswordGate::verify(&dir, "ValidPass1234!"),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // Corrupt JSON -> fail closed with InvalidFormat
        fs::write(&gate_path, "{corrupted").unwrap();
        assert!(ProjectPasswordGate::is_enabled(&dir));
        assert!(matches!(
            ProjectPasswordGate::status(&dir),
            Err(HeyHoError::InvalidFormat(_))
        ));

        #[cfg(unix)]
        {
            // Symlinked .heyho-gate.json -> fail closed with SecurityViolation
            let decoy = dir.join("decoy.json");
            fs::write(&decoy, "{}").unwrap();
            fs::remove_file(&gate_path).unwrap();
            std::os::unix::fs::symlink(&decoy, &gate_path).unwrap();
            assert!(ProjectPasswordGate::is_enabled(&dir));
            assert!(matches!(
                ProjectPasswordGate::verify(&dir, "ValidPass1234!"),
                Err(HeyHoError::SecurityViolation(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn project_gate_enforces_unix_0600_permissions_across_writes() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_gate_dir("unix_0600");
        let pw1 = "Unix-Mode-Check-1!";
        let pw2 = "Unix-Mode-Check-2!";
        let gate_path = dir.join(PROJECT_GATE_FILE);

        ProjectPasswordGate::enable(&dir, pw1, Some("mode test"), false, Some(1_000)).unwrap();
        assert_eq!(
            fs::metadata(&gate_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // After failed attempt atomic rewrite -> still 0600
        let _ = ProjectPasswordGate::verify(&dir, "WrongPass123").unwrap();
        assert_eq!(
            fs::metadata(&gate_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // After unlock reset atomic rewrite -> still 0600
        assert_eq!(
            ProjectPasswordGate::verify(&dir, pw1).unwrap(),
            GateVerifyOutcome::Unlocked
        );
        assert_eq!(
            fs::metadata(&gate_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // After change_password atomic rewrite -> still 0600 and zero leftover temp files
        ProjectPasswordGate::change_password(&dir, pw1, pw2, None, Some(1_000)).unwrap();
        assert_eq!(
            fs::metadata(&gate_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec![PROJECT_GATE_FILE]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn project_gate_seal_and_unseal_project_vault_roundtrip() {
        let src_dir = temp_gate_dir("vault_src");
        let out_dir = temp_gate_dir("vault_dst");
        let vault_file = out_dir.join("project.hhvault");
        let restored_dir = out_dir.join("restored");
        let pw = "Vault-Sealing-Pass-2026!";

        fs::create_dir_all(src_dir.join("chapters")).unwrap();
        fs::write(
            src_dir.join("chapters/ch1.md"),
            "# Chapter 1\nConfidential draft.\n",
        )
        .unwrap();
        fs::write(src_dir.join("notes.txt"), "Research notes.\n").unwrap();

        ProjectPasswordGate::enable(&src_dir, pw, Some("vault test"), true, Some(2_000)).unwrap();

        // Wrong password refused when sealing gated project
        assert!(matches!(
            ProjectPasswordGate::seal_project_vault(&src_dir, "WrongPass123", &vault_file),
            Err(HeyHoError::IntegrityError(_))
        ));
        assert!(!vault_file.exists());

        // Right password seals project into .hhvault
        let sealed_count =
            ProjectPasswordGate::seal_project_vault(&src_dir, pw, &vault_file).unwrap();
        assert!(sealed_count >= 3); // ch1.md, notes.txt, .heyho-gate.json
        assert!(vault_file.exists());

        // Wrong password refused on unseal
        assert!(matches!(
            ProjectPasswordGate::unseal_project_vault(&vault_file, &restored_dir, "WrongPass123"),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Right password restores all files and preserves gate verification + Unix 0600 mode
        let restored_count =
            ProjectPasswordGate::unseal_project_vault(&vault_file, &restored_dir, pw).unwrap();
        assert_eq!(restored_count, sealed_count);
        assert_eq!(
            fs::read_to_string(restored_dir.join("chapters/ch1.md")).unwrap(),
            "# Chapter 1\nConfidential draft.\n"
        );
        assert_eq!(
            fs::read_to_string(restored_dir.join("notes.txt")).unwrap(),
            "Research notes.\n"
        );
        assert!(ProjectPasswordGate::is_enabled(&restored_dir));
        assert_eq!(
            ProjectPasswordGate::verify(&restored_dir, pw).unwrap(),
            GateVerifyOutcome::Unlocked
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let restored_gate = restored_dir.join(PROJECT_GATE_FILE);
            assert_eq!(
                fs::metadata(&restored_gate).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn fips_180_4_sha256_official_test_vectors() {
        use crate::sha256::sha256_hex;

        // FIPS 180-4 / NIST CAVP ShortMsg vectors
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 448-bit (56-byte) two-block vector
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 896-bit (112-byte) multi-block vector
        assert_eq!(
            sha256_hex(
                b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
            ),
            "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
        );
    }

    #[test]
    fn rfc4231_hmac_sha256_official_test_vectors() {
        // Test Case 1: Key = 0x0b * 20, Data = "Hi There"
        assert_eq!(
            hmac_sha256_hex(&[0x0bu8; 20], b"Hi There"),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        assert_eq!(
            hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test Case 3: Key = 0xaa * 20, Data = 0xdd * 50
        assert_eq!(
            hmac_sha256_hex(&[0xaau8; 20], &[0xddu8; 50]),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Test Case 4: Key = 0x01..=0x19 (25 bytes), Data = 0xcd * 50
        let key4: Vec<u8> = (1u8..=25u8).collect();
        assert_eq!(
            hmac_sha256_hex(&key4, &[0xcdu8; 50]),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        // Test Case 6: Key = 0xaa * 131 (> 64-byte block size)
        assert_eq!(
            hmac_sha256_hex(
                &[0xaau8; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        // Test Case 7: Key = 0xaa * 131, Data = 152 bytes (> block size key & data)
        assert_eq!(
            hmac_sha256_hex(
                &[0xaau8; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            ),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn rfc6070_pbkdf2_hmac_sha256_official_test_vectors() {
        // c = 1, dkLen = 32
        assert_eq!(
            bytes_to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
        // c = 2, dkLen = 32
        assert_eq!(
            bytes_to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2, 32)),
            "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        );
        // c = 4096, dkLen = 32
        assert_eq!(
            bytes_to_hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32)),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        // Multi-block output (dkLen = 40 > 32), c = 4096
        assert_eq!(
            bytes_to_hex(&pbkdf2_hmac_sha256(
                b"passwordPASSWORDpassword",
                b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
                4096,
                40
            )),
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"
        );
        // Embedded NUL bytes in password & salt, c = 4096, dkLen = 16
        assert_eq!(
            bytes_to_hex(&pbkdf2_hmac_sha256(b"pass\0word", b"sa\0lt", 4096, 16)),
            "89b69d0516f829893c696226650a8687"
        );
    }

    #[test]
    fn rfc5869_hkdf_sha256_official_test_vectors() {
        // RFC 5869 Appendix A.1 — Test Case 1 (Basic SHA-256)
        let ikm1 = [0x0bu8; 22];
        let salt1 = hex_to_bytes("000102030405060708090a0b0c").unwrap();
        let info1 = hex_to_bytes("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk1 = hkdf_extract(&salt1, &ikm1);
        assert_eq!(
            bytes_to_hex(&prk1),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm1 = hkdf_expand(&prk1, &info1, 42).unwrap();
        assert_eq!(
            bytes_to_hex(&okm1),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        assert_eq!(hkdf_sha256(&salt1, &ikm1, &info1, 42).unwrap(), okm1);

        // RFC 5869 Appendix A.2 — Test Case 2 (Longer inputs/outputs, L = 82)
        let ikm2: Vec<u8> = (0x00u8..=0x4fu8).collect();
        let salt2: Vec<u8> = (0x60u8..=0xafu8).collect();
        let info2: Vec<u8> = (0xb0u8..=0xffu8).collect();
        let prk2 = hkdf_extract(&salt2, &ikm2);
        assert_eq!(
            bytes_to_hex(&prk2),
            "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
        );
        let okm2 = hkdf_expand(&prk2, &info2, 82).unwrap();
        assert_eq!(
            bytes_to_hex(&okm2),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
        assert_eq!(hkdf_sha256(&salt2, &ikm2, &info2, 82).unwrap(), okm2);

        // RFC 5869 Appendix A.3 — Test Case 3 (Zero-length salt & info)
        let ikm3 = [0x0bu8; 22];
        let prk3 = hkdf_extract(&[], &ikm3);
        assert_eq!(
            bytes_to_hex(&prk3),
            "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
        );
        let okm3 = hkdf_expand(&prk3, &[], 42).unwrap();
        assert_eq!(
            bytes_to_hex(&okm3),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
        assert_eq!(hkdf_sha256(&[], &ikm3, &[], 42).unwrap(), okm3);

        // Edge bounds: L = 0 returns empty Vec; L > 8160 is rejected
        assert!(hkdf_expand(&prk1, &info1, 0).unwrap().is_empty());
        assert!(matches!(
            hkdf_expand(&prk1, &info1, HKDF_MAX_OUTPUT_LEN + 1),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn ciphergate_v2_hkdf_vault_roundtrip_v1_compat_and_downgrade_rejection() {
        let plaintext = b"CipherGate v2 RFC 5869 HKDF domain-separated manuscript payload.";
        let pass = "CipherGate-V2-Strong-Passphrase!";

        // Verify v2 domain-separated subkeys are strictly distinct
        let (k_enc, k_mac) =
            derive_ciphergate_v2_subkeys(b"master-key-material-32bytes!!!!!", b"0123456789abcdef")
                .unwrap();
        assert_ne!(k_enc, k_mac);

        // v1 vault remains 100% decryptable
        let v1_bytes = encrypt_vault_bytes_with_iters(plaintext, pass, 2_000).unwrap();
        let v1_hdr = parse_vault_header(&v1_bytes).unwrap();
        assert_eq!(v1_hdr.version, VAULT_VERSION);
        assert_eq!(decrypt_vault_bytes(&v1_bytes, pass).unwrap(), plaintext);

        // v2 vault encrypts with version 2 + HKDF subkeys and decrypts cleanly
        let v2_bytes = encrypt_vault_bytes_v2_with_iters(plaintext, pass, 2_000).unwrap();
        let v2_hdr = parse_vault_header(&v2_bytes).unwrap();
        assert_eq!(v2_hdr.version, VAULT_VERSION_V2);
        assert_eq!(v2_hdr.iterations, 2_000);
        assert_eq!(decrypt_vault_bytes(&v2_bytes, pass).unwrap(), plaintext);

        // Wrong passphrase must fail
        assert!(matches!(
            decrypt_vault_bytes(&v2_bytes, "wrong-passphrase"),
            Err(HeyHoError::IntegrityError(_))
        ));

        // Version downgrade tamper (header version 2 -> 1) MUST fail HMAC authentication
        let mut downgraded = v2_bytes.clone();
        downgraded[8..10].copy_from_slice(&VAULT_VERSION.to_be_bytes());
        assert!(matches!(
            decrypt_vault_bytes(&downgraded, pass),
            Err(HeyHoError::IntegrityError(_))
        ));

        // 1-bit tamper in header, ciphertext, or MAC MUST fail
        for idx in [9usize, 15, 35, 55, v2_bytes.len() - 1] {
            let mut tampered = v2_bytes.clone();
            tampered[idx] ^= 0x01;
            assert!(
                decrypt_vault_bytes(&tampered, pass).is_err(),
                "v2 1-bit tamper at byte {idx} was not rejected"
            );
        }

        // File-level v2 seal + unseal round-trip
        let src_dir = temp_gate_dir("v2_file_src");
        let out_dir = temp_gate_dir("v2_file_dst");
        let vault_path = out_dir.join("v2.hhvault");
        let restored = out_dir.join("restored");
        fs::write(
            src_dir.join("draft.md"),
            "# CipherGate v2\nHKDF verified.\n",
        )
        .unwrap();

        let n = seal_path_to_vault_v2(&src_dir, &vault_path, pass, 2_000).unwrap();
        assert_eq!(n, 1);
        let raw_hdr = parse_vault_header(&fs::read(&vault_path).unwrap()).unwrap();
        assert_eq!(raw_hdr.version, VAULT_VERSION_V2);
        let m = unseal_vault_to_dir(&vault_path, &restored, pass).unwrap();
        assert_eq!(m, 1);
        assert_eq!(
            fs::read_to_string(restored.join("draft.md")).unwrap(),
            "# CipherGate v2\nHKDF verified.\n"
        );
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn enforce_rootless_unprivileged_rejects_elevated_and_allows_normal_user() {
        // Live unprivileged test runner must be allowed (unless explicitly executed under root/sudo)
        assert!(
            enforce_rootless_unprivileged().is_ok(),
            "normal unprivileged test execution should pass enforce_rootless_unprivileged()"
        );

        // Linux normal non-zero UID passes
        let normal_status =
            "Name:\they-ho\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n";
        assert!(validate_rootless_environment(
            Some(normal_status),
            &[("USER", "alice")],
            Some(Path::new("/home/alice/project")),
            false,
        )
        .is_ok());

        // Linux root effective UID == 0 rejected
        let root_euid_status = "Name:\they-ho\nUid:\t1000\t0\t0\t0\n";
        assert!(matches!(
            validate_rootless_environment(
                Some(root_euid_status),
                &[("USER", "alice")],
                None,
                false
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // SUDO_UID / DOAS_USER / PKEXEC_UID rejected
        for marker in [
            ("SUDO_UID", "1000"),
            ("DOAS_USER", "alice"),
            ("PKEXEC_UID", "1000"),
        ] {
            assert!(
                matches!(
                    validate_rootless_environment(Some(normal_status), &[marker], None, false),
                    Err(HeyHoError::SecurityViolation(_))
                ),
                "expected {} to be rejected",
                marker.0
            );
        }

        // Windows normal unprivileged user passes
        assert!(validate_rootless_environment(
            None,
            &[("USERNAME", "alice"), ("USERPROFILE", "C:\\Users\\alice")],
            Some(Path::new("C:\\Users\\alice\\Documents\\thesis")),
            true,
        )
        .is_ok());

        // Windows SYSTEM / elevated marker / admin-only system directory rejected
        assert!(matches!(
            validate_rootless_environment(None, &[("USERNAME", "SYSTEM")], None, true),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_rootless_environment(None, &[("RUNAS_ADMIN", "1")], None, true),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            validate_rootless_environment(
                None,
                &[("USERNAME", "alice")],
                Some(Path::new("C:\\Windows\\System32")),
                true,
            ),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }

    #[test]
    fn vault_v2_aead_hhvault2_roundtrip_v1_compat_and_exhaustive_single_bit_tamper() {
        let plaintext = b"CipherGate HHVAULT2 RFC 8439 ChaCha20-Poly1305 AEAD payload covering multiple 64-byte ChaCha20 blocks for exhaustive tamper testing!";
        let pass = "HHVAULT2-Strong-AEAD-Passphrase-2026!";
        let ext_aad = b"project=thesis-2027;classification=confidential";

        // 1. Iterations below 10,000 floor are rejected fail-closed
        assert!(matches!(
            encrypt_vault_v2_aead_with_iters(plaintext, pass, ext_aad, 9_999),
            Err(HeyHoError::SecurityViolation(_))
        ));
        assert!(matches!(
            encrypt_vault_v2_aead_with_iters(plaintext, "", ext_aad, 10_000),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 2. Fresh salt + nonce produce distinct ciphertexts for identical plaintext/passphrase
        let a = encrypt_vault_v2_aead_with_iters(plaintext, pass, ext_aad, 10_000).unwrap();
        let b = encrypt_vault_v2_aead_with_iters(plaintext, pass, ext_aad, 10_000).unwrap();
        assert_ne!(a, b);
        assert_eq!(&a[0..8], VAULT_V2_MAGIC);
        assert_eq!(
            a.len(),
            VAULT_V2_HEADER_SIZE + plaintext.len() + VAULT_V2_AEAD_TAG_SIZE
        );

        // 3. Read-only envelope inspection works transparently for HHVAULT2 AND HHVAULT1
        let info_v2 = inspect_vault_envelope(&a).unwrap();
        assert_eq!(info_v2.magic(), "HHVAULT2");
        assert_eq!(info_v2.cipher_name(), "chacha20-poly1305");
        assert_eq!(info_v2.iterations(), 10_000);
        assert_eq!(info_v2.ciphertext_len(), plaintext.len());

        let legacy_v1 = encrypt_vault_bytes_with_iters(plaintext, pass, 2_000).unwrap();
        let info_v1 = inspect_vault_envelope(&legacy_v1).unwrap();
        assert_eq!(info_v1.magic(), "HHVAULT1");
        assert_eq!(decrypt_vault_bytes(&legacy_v1, pass).unwrap(), plaintext);
        // Legacy HHVAULT1 rejects non-empty external AAD fail-closed
        assert!(decrypt_vault_bytes_with_aad(&legacy_v1, pass, b"aad").is_err());

        // 4. Transparent decrypt succeeds with matching passphrase & AAD
        assert_eq!(
            decrypt_vault_bytes_with_aad(&a, pass, ext_aad).unwrap(),
            plaintext
        );
        // Empty-AAD HHVAULT2 also decrypts transparently through decrypt_vault_bytes
        let no_aad = encrypt_vault_v2_aead_with_iters(plaintext, pass, &[], 10_000).unwrap();
        assert_eq!(decrypt_vault_bytes(&no_aad, pass).unwrap(), plaintext);

        // 5. Wrong passphrase & wrong/missing external AAD MUST fail
        assert!(decrypt_vault_bytes_with_aad(&a, "wrong-pass", ext_aad).is_err());
        assert!(decrypt_vault_bytes_with_aad(&a, pass, &[]).is_err());
        for &aad_idx in &[0usize, ext_aad.len() / 2, ext_aad.len() - 1] {
            let mut bad_aad = ext_aad.to_vec();
            bad_aad[aad_idx] ^= 0x01;
            assert!(
                decrypt_vault_bytes_with_aad(&a, pass, &bad_aad).is_err(),
                "external AAD bit flip at byte {aad_idx} was NOT rejected"
            );
        }

        // 6. Exhaustive single-bit tamper rejection across EVERY region of the HHVAULT2 envelope:
        //    - Header metadata (bytes 0..20): every single byte (magic, version, cipher, kdf, flags, iterations, reserved)
        //    - Salt (bytes 20..36): start, interior, and end bytes
        //    - Nonce (bytes 36..48): start, interior, and end bytes
        //    - Ciphertext (bytes 48..48+L): start, multi-block boundaries (64B), and end bytes
        //    - Poly1305 tag: ALL 16 authentication tag bytes individually flipped!
        let tag_start = a.len() - VAULT_V2_AEAD_TAG_SIZE;
        let mut region_indices: Vec<usize> = (0..20).collect(); // every header metadata byte
        region_indices.extend_from_slice(&[
            20,
            27,
            35, // salt region
            36,
            41,
            47, // nonce region
            VAULT_V2_HEADER_SIZE,
            VAULT_V2_HEADER_SIZE + 63,
            VAULT_V2_HEADER_SIZE + 64,
            tag_start - 1, // ciphertext across 64-byte ChaCha20 block boundary
        ]);
        // ALL 16 Poly1305 authentication tag bytes
        region_indices.extend(tag_start..a.len());
        for byte_idx in region_indices {
            let mut tampered = a.clone();
            tampered[byte_idx] ^= 0x01;
            assert!(
                decrypt_vault_bytes_with_aad(&tampered, pass, ext_aad).is_err(),
                "HHVAULT2 1-bit tamper at envelope byte {byte_idx} (len={}) was NOT rejected",
                a.len()
            );
        }

        // 7. Truncation and trailing-byte extension MUST fail
        assert!(decrypt_vault_bytes_with_aad(&a[..a.len() - 1], pass, ext_aad).is_err());
        let mut extended = a.clone();
        extended.push(0x00);
        assert!(decrypt_vault_bytes_with_aad(&extended, pass, ext_aad).is_err());

        // 8. File-level seal_path_to_vault_v2_aead -> unseal_vault_to_dir_with_aad round-trip
        let src_dir = temp_gate_dir("hhvault2_src");
        let out_dir = temp_gate_dir("hhvault2_dst");
        let vault_path = out_dir.join("aead_v2.hhvault");
        let restored = out_dir.join("restored");
        fs::write(
            src_dir.join("chapter.md"),
            "# Vault v2 AEAD\nRFC 8439 verified.\n",
        )
        .unwrap();

        let sealed_n =
            seal_path_to_vault_v2_aead(&src_dir, &vault_path, pass, ext_aad, 10_000).unwrap();
        assert_eq!(sealed_n, 1);
        let raw_info = inspect_vault_envelope(&fs::read(&vault_path).unwrap()).unwrap();
        assert_eq!(raw_info.magic(), "HHVAULT2");
        assert!(unseal_vault_to_dir_with_aad(&vault_path, &restored, pass, &[]).is_err());
        let restored_n =
            unseal_vault_to_dir_with_aad(&vault_path, &restored, pass, ext_aad).unwrap();
        assert_eq!(restored_n, 1);
        assert_eq!(
            fs::read_to_string(restored.join("chapter.md")).unwrap(),
            "# Vault v2 AEAD\nRFC 8439 verified.\n"
        );
        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn rt4_hhvault2_blocks_truncated_headers_extreme_kdf_dos_aad_tamper_and_counter_overflow() {
        let pass = "RT4-ChaCha20-Poly1305-Audit!";
        let aad = b"tenant=research|doc=manuscript";
        let env =
            encrypt_vault_v2_aead_with_iters(b"confidential-payload", pass, aad, 10_000).unwrap();

        // 1. Every truncated envelope length 0..64 MUST fail closed immediately
        for len in 0..(VAULT_V2_HEADER_SIZE + VAULT_V2_AEAD_TAG_SIZE) {
            let truncated = &env[..len.min(env.len())];
            assert!(
                parse_vault_v2_aead_header(truncated).is_err(),
                "truncated HHVAULT2 len={len} should fail header parse"
            );
            assert!(
                decrypt_vault_bytes_with_aad(truncated, pass, aad).is_err(),
                "truncated HHVAULT2 len={len} should fail decrypt"
            );
        }

        // 2. Extreme KDF iterations DoS (u32::MAX, MAX+1, 0, MIN-1) MUST fail closed BEFORE PBKDF2 (<25 ms!)
        for evil_iters in [
            u32::MAX,
            MAX_PBKDF2_ITERS + 1,
            0,
            MIN_VAULT_V2_PBKDF2_ITERS - 1,
        ] {
            let mut crafted = env.clone();
            crafted[12..16].copy_from_slice(&evil_iters.to_be_bytes());
            let t0 = std::time::Instant::now();
            let res = decrypt_vault_bytes_with_aad(&crafted, pass, aad);
            let elapsed_ms = t0.elapsed().as_millis();
            assert!(
                matches!(res, Err(HeyHoError::SecurityViolation(_))),
                "evil iters={evil_iters} must return SecurityViolation"
            );
            let kdf_guard_ms: u128 = if cfg!(debug_assertions) { 250 } else { 50 };
            assert!(
                elapsed_ms < kdf_guard_ms,
                "evil iters={evil_iters} took {elapsed_ms} ms (must fail before KDF loop!)"
            );

            assert!(matches!(
                encrypt_vault_v2_aead_with_iters(b"x", pass, aad, evil_iters),
                Err(HeyHoError::SecurityViolation(_))
            ));
        }

        // 3. Non-zero flags or reserved bytes rejected fail-closed
        let mut bad_flags = env.clone();
        bad_flags[11] = 0x01;
        assert!(matches!(
            decrypt_vault_bytes_with_aad(&bad_flags, pass, aad),
            Err(HeyHoError::SecurityViolation(_))
        ));
        let mut bad_reserved = env.clone();
        bad_reserved[19] = 0x01;
        assert!(matches!(
            decrypt_vault_bytes_with_aad(&bad_reserved, pass, aad),
            Err(HeyHoError::SecurityViolation(_))
        ));

        // 4. Wrong AAD, empty AAD, or 1-bit flip in AAD / ciphertext / tag fails closed
        assert!(matches!(
            decrypt_vault_bytes_with_aad(&env, pass, b"wrong-aad"),
            Err(HeyHoError::IntegrityError(_))
        ));
        assert!(matches!(
            decrypt_vault_bytes_with_aad(&env, pass, &[]),
            Err(HeyHoError::IntegrityError(_))
        ));
        let mut flip_tag = env.clone();
        let last = flip_tag.len() - 1;
        flip_tag[last] ^= 0x80;
        assert!(matches!(
            decrypt_vault_bytes_with_aad(&flip_tag, pass, aad),
            Err(HeyHoError::IntegrityError(_))
        ));

        // 5. ChaCha20 32-bit block counter overflow guard
        let key = [0x5Au8; 32];
        let nonce = [0xA5u8; 12];
        assert!(matches!(
            crate::chacha20_poly1305::chacha20_xor(&key, u32::MAX, &nonce, &[0u8; 65]),
            Err(HeyHoError::SecurityViolation(_))
        ));
    }
}
