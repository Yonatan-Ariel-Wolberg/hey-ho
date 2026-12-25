# `hey-ho` Cryptographic & Security Specification (`CipherGate` / `ProofSeal` / `RelaySync`)

**Status:** Production Baseline (Pure Rust `std`, Zero External Dependencies)  
**License:** `MIT OR Apache-2.0`  
**Core Modules:** `CipherGate` (`crates/heyho-core/src/vault.rs`, `sha256.rs`), `ProofSeal` (`provenance.rs`), `RelaySync` & `ChronoDiff` (`collab.rs`, `lan_i18n.rs`), `SafeLedger` (`versioning.rs`, `fs_safe.rs`, `lock.rs`), `ShieldScan` (`vault.rs`), `RigCheck` (`heyho-cli/src/main.rs`).

---

## 1. Design Philosophy & Scope

`hey-ho` is an offline-first, zero-cloud publishing and writing suite engineered for academic, clinical, legal, and high-integrity documentation workflows. Every cryptographic primitive in `heyho-core` is implemented directly in pure Rust `std` with **zero external `crates.io` dependencies**, guaranteeing deterministic offline builds, full source auditability, and minimal supply-chain surface.

### Explicit Scope Note — Complement to OS Full-Disk Encryption

`CipherGate` provides **application-level authenticated encryption at rest** (`.hhvault` project vaults and encrypted `.hhreview` bundles) and **tamper-evident cryptographic provenance** (`ProofSeal`). It is explicitly designed to **complement—not replace—operating-system Full-Disk Encryption (FDE)** such as:

- **Linux:** LUKS / `dm-crypt`
- **Windows:** BitLocker
- **macOS:** FileVault

Application-level encryption protects portable archives, USB/LAN transfers, backups, and shared project folders against offline disclosure and tampering. OS FDE, hardware memory protections, screen locks, and encrypted swap/hibernation remain essential defences against physical device theft, memory scraping, or privileged OS/kernel compromise on an unlocked workstation.

---

## 2. Cryptographic Architecture (`CipherGate`)

### 2.1 Primitives Summary

| Primitive | Standard / RFC | Implementation | Security Parameters & Hardening |
|---|---|---|---|
| **SHA-256** | FIPS 180-4 | `crates/heyho-core/src/sha256.rs` | 256-bit digest; streaming & one-shot; non-regular file rejection (`sha256_file`); volatile state & buffer zeroization in `Drop`. |
| **HMAC-SHA256** | RFC 2104 / RFC 4231 | `crates/heyho-core/src/vault.rs` | Precomputed inner/outer SHA-256 block states; key-block/ipad/opad volatile zeroization. |
| **PBKDF2-HMAC-SHA256** | RFC 2898 / RFC 6070 | `crates/heyho-core/src/vault.rs` | `DEFAULT_PBKDF2_ITERS = 600_000` (OWASP 2023+ recommendation); header clamping `1_000..=2_000_000` prevents crafted-header CPU DoS; per-block volatile zeroization. |
| **HKDF-SHA256** | RFC 5869 | `crates/heyho-core/src/vault.rs` | `hkdf_extract`, `hkdf_expand`, `hkdf_sha256`; enforces `L <= 255 * 32` (`8160` bytes); zero-length salt expands to 32 zero octets per §2.2; intermediate PRK and chaining blocks zeroized. |
| **Stream Cipher** | HMAC-SHA256 PRF-CTR | `sha256_ctr_xor` | Keystream block `i` = `HMAC-SHA256(enc_key, "HHCTR1" \|\| nonce_16 \|\| be64(i))`; per-block keystream zeroized immediately after XOR. |
| **AEAD Construction** | Encrypt-then-MAC | `encrypt_vault_bytes*` / `decrypt_vault_bytes` | `tag = HMAC-SHA256(mac_key, header_54 \|\| ciphertext)`; verified via constant-time `ct_eq` strictly *before* any decryption occurs. |
| **Constant-Time Compare** | Timing Side-Channel Guard | `ct_eq` | Fixed-length XOR accumulator wrapped in `std::hint::black_box` to inhibit compiler short-circuiting. |
| **Memory Zeroization** | Key Scrubbing | `zeroize_bytes` | `std::ptr::write_volatile` byte scrub + `std::sync::atomic::compiler_fence(Ordering::SeqCst)`. |
| **OS CSPRNG** | Cryptographic Randomness | `random_bytes` / `csprng_bytes` | Strictly `/dev/urandom` on Unix and Win32 CNG `BCryptGenRandom(BCRYPT_USE_SYSTEM_PREFERRED_RNG)` on Windows. **Zero weak fallbacks** (never falls back to timestamps, PIDs, or stack addresses; fails closed with `HH-E007`). |

### 2.2 `.hhvault` Authenticated Envelope Format (v1 & v2)

Every `.hhvault` file has a 54-byte authenticated big-endian header, variable-length ciphertext, and 32-byte trailing HMAC-SHA256 authentication tag (minimum valid envelope length: `86` bytes):

```text
+------------------+------------+------------+-----------+-----------+--------------+------------+-----------+
| Magic (8 bytes)  | Ver (u16)  | Iters(u32) | Salt (16) | Nonce(16) | CT Len (u64) | Ciphertext | MAC (32)  |
|   b"HHVAULT1"    |  1 or 2    | 1k .. 2M   | OS CSPRNG | OS CSPRNG |  checked len |   N bytes  | HMAC-256  |
+------------------+------------+------------+-----------+-----------+--------------+------------+-----------+
|<--------------------------------------- 54-byte Authenticated Header ------------------------------------>|
```

#### Key Schedule & Domain Separation

1. **Master Key Derivation (v1 & v2):**
   ```text
   master = PBKDF2-HMAC-SHA256(passphrase_utf8, salt_16, iterations, dkLen = 32)
   ```
2. **Subkey Derivation:**
   - **Version 1 (Legacy — 100% Backwards-Compatible Read Support):**
     ```text
     enc_key = HMAC-SHA256(master, "HHVAULT-ENC-V1")
     mac_key = HMAC-SHA256(master, "HHVAULT-MAC-V1")
     ```
   - **Version 2 (CipherGate v2 — RFC 5869 HKDF-SHA256 Domain Separation):**
     ```text
     prk     = HKDF-Extract(salt = salt_16, IKM = master)
     enc_key = HKDF-Expand(prk, info = "heyho-ciphergate-v2-enc", L = 32)
     mac_key = HKDF-Expand(prk, info = "heyho-ciphergate-v2-mac", L = 32)
     ```
3. **Downgrade Resistance:** Because the 2-byte `version` field is both included in the authenticated 54-byte header covered by `HMAC-SHA256(mac_key, header || ciphertext)` *and* selects an independent subkey derivation schedule, altering `version` from `2` to `1` (or `1` to `2`) deterministically fails constant-time MAC verification.
4. **Encryption & Authentication:**
   - Plaintext is encrypted via `sha256_ctr_xor(enc_key, nonce_16, plaintext)`.
   - Authentication tag is computed over `header || ciphertext` using `mac_key` (Encrypt-then-MAC).
   - Decryption validates framing & integer-overflow bounds (`checked_add`), verifies `ct_eq(expected_tag, tag)` first, and returns `Err(HeyHoError::IntegrityError)` without exposing unauthenticated plaintext on any 1-bit tamper.
   - `master`, `prk`, `enc_key`, and `mac_key` are scrubbed via `zeroize_bytes` before returning.

### 2.3 `ProjectPasswordGate` & Brute-Force Protection

- Persists `.heyho-gate.json` atomically via `create_new` temporary files with strict Unix `0600` permissions (never follows symlinks).
- **Zero Plaintext / Zero Raw Derived Key Storage:** Computes `dk = PBKDF2-HMAC-SHA256(passphrase, salt, 600_000, 32)` and persists only `verifier = HMAC-SHA256(dk, "HEYHO-PROJECT-GATE-V1")`.
- **Exponential Brute-Force Backoff:** Failed attempts 1–3 incur 0s delay; attempt 4 locks for 5s, 5 for 15s, 6 for 60s, and 7+ for 300s. During an active lockout, even the correct passphrase is refused without resetting the counter.

### 2.4 Strict Rootless Execution Policy

`enforce_rootless_unprivileged()` (100% safe Rust, zero `unsafe`) rejects elevated execution at runtime:
- **Linux:** Inspects `/proc/self/status` `Uid:` fields (rejecting real, effective, saved, or filesystem UID `0`) and rejects privilege-escalation environment markers (`SUDO_UID`, `SUDO_USER`, `DOAS_USER`, `PKEXEC_UID`).
- **macOS / Other Unix:** Rejects elevation env markers (`SUDO_UID`, `SUDO_USER`, `DOAS_USER`, `PKEXEC_UID`, `EUID=0`, `USER=root`) and verifies effective UID via `id -u`.
- **Windows:** Rejects `SYSTEM` / service-account identities, elevation env markers (`HEYHO_ELEVATED`, `RUNAS_ADMIN`), `systemprofile` paths, and admin-only system directories (`\Windows\System32`, `\Windows\SysWOW64`, `Program Files`).

---

## 3. Tamper-Evident Provenance (`ProofSeal`) & Zero-Cloud Collaboration (`RelaySync`)

### 3.1 `ProofSeal` Build Ledger (`crates/heyho-core/src/provenance.rs`)
- Every build receipt hashes all fields using unambiguous **length-prefixed canonical SHA-256** (`be64(len) || bytes`), chaining `prev_receipt_sha256 -> receipt_sha256` from the 64-zero genesis digest.
- Any 1-byte modification to receipt metadata, hash links, sequence numbers, or on-disk input/output artifacts is detected deterministically.

### 3.2 `.hhreview` Review Bundles (`crates/heyho-core/src/collab.rs`)
- Packages structured `ReviewComment` and `ReviewChange` payloads bound to `base_document_sha256` and a length-prefixed `ProofSeal` SHA-256 manifest digest (`proofseal_sha256`).
- Supports optional HMAC-SHA256 review signing (`HHREVIEW-SIG-V1:<proofseal_sha256>`) verified via `ct_eq`.
- Supports optional `CipherGate` v2 encryption (`HHREVENC` magic + CipherGate v2 envelope wrapping a hardened ZIP containing `review.json` + `proofseal.sha256`).

### 3.3 `RelaySync` Local-LAN 6-Digit PIN Pairing Handshake (`crates/heyho-core/src/collab.rs`)
- **Unbiased CSPRNG PIN:** 6-digit PIN (`000000`–`999999`) sampled from OS CSPRNG via rejection sampling (`val < 4_294_000_000`) to eliminate modulo bias; zeroized on `Drop`.
- **Never Transmits Raw PIN:** Joining peers derive a challenge MAC key via `HKDF-SHA256(salt = session_id:challenge_nonce, IKM = pin, info = "heyho-omnisync-pin-challenge-v1")` and transmit an HMAC-SHA256 response bound to `session_id`, `challenge_nonce`, `peer_id`, canonical `peer_ip`, fresh 128-bit `peer_nonce`, and `timestamp_epoch`.
- **Strict Air-Gap IP Allowlist:** Permits *only* loopback (`127.0.0.0/8`, `::1`), RFC 1918 private LAN (`10/8`, `172.16/12`, `192.168/16`), and IPv6 ULA (`fc00::/7`). Explicitly blocks all public/cloud IPs, DNS hostnames, and IPv4 link-local (`169.254.0.0/16` cloud instance metadata SSRF).
- **Replay, Brute-Force & TTL Defences:** Enforces strict TTL expiration (`<= 600s`, default `120s`), tracks consumed `peer_nonce_hex` values to block replays, caps failed attempts at `MAX_PAIRING_ATTEMPTS = 5`, and derives a fresh 256-bit HKDF session key (`heyho-omnisync-lan-session-v1`) on success.

---

## 4. Published NIST & RFC Test-Vector Verification Table

All cryptographic primitives are verified continuously in `cargo test -p heyho-core --offline` and cross-checked differentially against Python OpenSSL (`hashlib` / `hmac`) in `.github/workflows/ci-cross-os.yml`.

| Standard | Test Case | Input Summary | Verified Expected Digest (Hex) | Rust Unit Test |
|---|---|---|---|---|
| **FIPS 180-4** (SHA-256) | Empty (`0` bits) | `""` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `fips_180_4_sha256_official_test_vectors` |
| **FIPS 180-4** (SHA-256) | Short (`24` bits) | `"abc"` | `ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad` | `fips_180_4_sha256_official_test_vectors` |
| **FIPS 180-4** (SHA-256) | 448-bit (2 blocks) | `"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"` | `248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1` | `fips_180_4_sha256_official_test_vectors` |
| **FIPS 180-4** (SHA-256) | 896-bit (multi-block) | `"abcdefghbcdefghicdefghij...nopqrstu"` (112 B) | `cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1` | `fips_180_4_sha256_official_test_vectors` |
| **RFC 4231** (HMAC-SHA256) | Test Case 1 | `K = 0x0b * 20`, `D = "Hi There"` | `b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7` | `rfc4231_hmac_sha256_official_test_vectors` |
| **RFC 4231** (HMAC-SHA256) | Test Case 2 | `K = "Jefe"`, `D = "what do ya want for nothing?"` | `5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843` | `rfc4231_hmac_sha256_official_test_vectors` |
| **RFC 4231** (HMAC-SHA256) | Test Case 3 | `K = 0xaa * 20`, `D = 0xdd * 50` | `773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe` | `rfc4231_hmac_sha256_official_test_vectors` |
| **RFC 4231** (HMAC-SHA256) | Test Case 4 | `K = 0x01..0x19` (25 B), `D = 0xcd * 50` | `82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b` | `rfc4231_hmac_sha256_official_test_vectors` |
| **RFC 4231** (HMAC-SHA256) | Test Case 6 | `K = 0xaa * 131` (> block), `D = 54 B` | `60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54` | `rfc4231_hmac_sha256_official_test_vectors` |
| **RFC 4231** (HMAC-SHA256) | Test Case 7 | `K = 0xaa * 131` (> block), `D = 152 B` | `9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2` | `rfc4231_hmac_sha256_official_test_vectors` |
| **RFC 6070** (PBKDF2-SHA256) | `c = 1`, `dkLen = 32` | `P = "password"`, `S = "salt"` | `120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b` | `rfc6070_pbkdf2_hmac_sha256_official_test_vectors` |
| **RFC 6070** (PBKDF2-SHA256) | `c = 2`, `dkLen = 32` | `P = "password"`, `S = "salt"` | `ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43` | `rfc6070_pbkdf2_hmac_sha256_official_test_vectors` |
| **RFC 6070** (PBKDF2-SHA256) | `c = 4096`, `dkLen = 32` | `P = "password"`, `S = "salt"` | `c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a` | `rfc6070_pbkdf2_hmac_sha256_official_test_vectors` |
| **RFC 6070** (PBKDF2-SHA256) | Multi-block (`dkLen = 40`) | `P = "passwordPASSWORDpassword"`, `c = 4096` | `348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9` | `rfc6070_pbkdf2_hmac_sha256_official_test_vectors` |
| **RFC 6070** (PBKDF2-SHA256) | Embedded NUL (`dkLen = 16`) | `P = "pass\0word"`, `S = "sa\0lt"`, `c = 4096` | `89b69d0516f829893c696226650a8687` | `rfc6070_pbkdf2_hmac_sha256_official_test_vectors` |
| **RFC 5869** (HKDF-SHA256) | Test Case 1 (`L = 42`) | `IKM = 0x0b * 22`, 13 B salt, 10 B info | PRK `07770936...7c2b3e5`; OKM `3cb25f25...b887185865` | `rfc5869_hkdf_sha256_official_test_vectors` |
| **RFC 5869** (HKDF-SHA256) | Test Case 2 (`L = 82`) | 80 B IKM, 80 B salt, 80 B info | PRK `06a6b88c...c15fc244`; OKM `b11e398d...f3434f1d87` | `rfc5869_hkdf_sha256_official_test_vectors` |
| **RFC 5869** (HKDF-SHA256) | Test Case 3 (`L = 42`) | `IKM = 0x0b * 22`, empty salt, empty info | PRK `19ef24a3...293ccb04`; OKM `8da4e775...4b61a96c8` | `rfc5869_hkdf_sha256_official_test_vectors` |

---

## 5. Threat Model & Honest Security Boundaries

### 5.1 Threats Mitigated

1. **Offline Confidentiality Breach:** Protects `.hhvault` and encrypted `.hhreview` archives stored on removable media, shared drives, or backups via 600,000-iteration PBKDF2-HMAC-SHA256, HKDF domain separation, and unique 128-bit salts and nonces.
2. **Active Ciphertext / Header Tampering & Downgrade:** Encrypt-then-MAC over full header + ciphertext with constant-time tag verification rejects every 1-bit flip, truncation, trailing byte, and v2-to-v1 version downgrade before any decryption.
3. **Interactive Passphrase Brute-Force:** `ProjectPasswordGate` enforces exponential lockout (`0/0/0/5/15/60/300s`) and `LanPairingSession` hard-locks after 5 failed attempts.
4. **Cloud Exfiltration & Metadata SSRF:** `RelaySync` LAN pairing and sync strictly reject public IPs, DNS hostnames, and `169.254.0.0/16` link-local metadata endpoints.
5. **Archive & Path-Traversal Attacks:** `SafeLedger` `safe_join` and hardened `ZipReader` block Zip-Slip (`..`, absolute paths, Windows prefixes, symlinks) and Zip-Bombs (ratio and uncompressed-size ceilings).
6. **Accidental Secret / Identifier Leakage:** `ShieldScan` (`PrivacyPreflightScanner`) scans text and OOXML archives read-only with 100% redaction of matched tokens.

### 5.2 Explicit Non-Goals & Residual Risks

- **Compromised Host OS / Active Root Attacker:** If an attacker already holds kernel or active user-session memory access while a vault is unlocked, application-layer cryptography cannot protect live plaintext in RAM.
- **Swap / Hibernation / Temp-File Persistence Outside FDE:** Users handling regulated clinical or confidential material should enable OS FDE (LUKS, BitLocker, FileVault) with encrypted swap.
- **Weak User Passphrases:** 600,000 PBKDF2 iterations raise offline guessing cost substantially but cannot protect dictionary words; passphrases of >= 4 random words / >= 16 characters are strongly recommended.
- **Asymmetric PKI & Forward-Secret Group Messaging:** `CipherGate` and `RelaySync` use symmetric authenticated primitives + local out-of-band PIN pairing; they do not implement X.509 certificate authorities or post-quantum asymmetric key encapsulation.
- **Isolated `unsafe` Audit Footprint:** All higher-level modules (`collab.rs`, `provenance.rs`, `heyho-cli`, etc.) carry `#![forbid(unsafe_code)]`. Exactly three narrow `unsafe` operations exist in `heyho-core`: volatile byte/word zeroization (`std::ptr::write_volatile` in `sha256.rs` and `vault.rs`) and Windows CNG OS CSPRNG FFI (`BCryptGenRandom` in `vault.rs`). Every other line of `hey-ho` is safe Rust.

---

## 6. Third-Party Cryptographic Audit Readiness Checklist

- [x] **Zero external dependencies:** All cryptographic primitives compile from audited `std`-only Rust source with zero transitive crates.
- [x] **Published NIST & RFC test vectors:** Automated unit tests cover FIPS 180-4 SHA-256, RFC 4231 HMAC-SHA256 (TC 1, 2, 3, 4, 6, 7), RFC 6070 PBKDF2-HMAC-SHA256 (`c=1, 2, 4096`, multi-block, embedded NUL), and RFC 5869 HKDF-SHA256 (TC 1, 2, 3).
- [x] **Cross-implementation differential testing:** CI workflow (`.github/workflows/ci-cross-os.yml`) cross-validates both primitive vectors and bidirectional `.hhvault` v1 & v2 envelopes against Python OpenSSL (`hashlib` / `hmac`).
- [x] **Encrypt-then-MAC & constant-time verification:** MAC covers magic, version, iterations, salt, nonce, ciphertext length, and ciphertext; verified with `ct_eq` before decryption.
- [x] **Domain separation & downgrade protection:** CipherGate v2 uses RFC 5869 HKDF-SHA256 (`heyho-ciphergate-v2-enc`, `heyho-ciphergate-v2-mac`) bound to authenticated header version.
- [x] **OS CSPRNG strictness:** `/dev/urandom` on Unix and `BCryptGenRandom` on Windows; zero non-cryptographic fallbacks.
- [x] **Key-material scrubbing:** Intermediate SHA-256 state, HMAC key blocks, PBKDF2 master keys, HKDF PRKs/OKMs, CTR keystream blocks, and LAN pairing PINs are zeroized via `write_volatile` + `SeqCst` compiler fence.
- [x] **Negative & adversarial test coverage:** 1-bit tamper tests across header/ciphertext/MAC, length-overflow header tests, version-downgrade rejection, replay-nonce rejection, expired-TTL rejection, public-IP/metadata-SSRF rejection, and rootless privilege rejection.
- [ ] **External independent review (recommended prior to formal clinical accreditation):** Engage an independent cryptography reviewer to inspect constant-time assembly codegen on target x86_64/ARM64 compilers and verify threat-model alignment with institutional governance policies.
