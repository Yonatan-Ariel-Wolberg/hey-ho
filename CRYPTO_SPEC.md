# Hey-Ho Formal Cryptographic Specification & Threat Model

**Document ID:** `HH-CRYPTO-SPEC-2.0`  
**Vault Formats Covered:** CipherGate Vault v2 AEAD (`HHVAULT2`), CipherGate Vault v1/v2-HKDF Encrypt-then-MAC (`HHVAULT1`), and `ProjectPasswordGate` (`.heyho-gate.json`)  
**Implementation Modules (`0 external crates.io deps`, Rust `std` only):**
- `crates/heyho-core/src/chacha20_poly1305.rs` (`#![forbid(unsafe_code)]`, pure-Rust IETF RFC 8439 ChaCha20-Poly1305 AEAD, constant-time radix-$2^{26}$ Poly1305, zeroize-on-drop `SecretKey`)
- `crates/heyho-core/src/vault.rs` (`HHVAULT2` AEAD + 100% backward-compatible `HHVAULT1` reader/writer, PBKDF2-HMAC-SHA256, RFC 5869 HKDF-SHA256, OS CSPRNG, volatile `zeroize_bytes`, constant-time `ct_eq`, `ProjectPasswordGate`, `enforce_rootless_unprivileged`)
- `crates/heyho-core/src/sha256.rs` (Pure-Rust NIST FIPS 180-4 SHA-256 with volatile state zeroization)
- `crates/heyho-core/src/collab.rs` (`RelaySync` encrypted `.hhreview` bundles delegating to CipherGate)

**License:** `MIT OR Apache-2.0` (Commercial-Safe, 100% Rootless Open Source)

---

## 1. Security Goals & Threat Model

`hey-ho` is a pure-Rust, zero-dependency, offline-first publishing and analysis studio. **CipherGate** provides authenticated confidentiality and integrity for manuscripts, datasets, review bundles, and project archives stored at rest (`.hhvault`) or transported across untrusted storage and synchronization folders.

### 1.1 Adversary Capabilities In Scope
1. **Passive Storage / Transit Compromise:** An adversary obtaining a `.hhvault` archive from a lost drive, backup snapshot, or cloud sync directory cannot recover plaintext or archive filenames without knowing the passphrase.
2. **Active Ciphertext, Header, and Metadata Tampering (IND-CCA2 / INT-CTXT):** Any single-bit modification across the magic header, format version, cipher identifier, KDF identifier, flags/reserved bytes, PBKDF2 iteration count, salt, nonce, external Associated Authenticated Data (AAD), ciphertext, or authentication tag is rejected fail-closed before a single byte of decrypted plaintext is returned or written to disk.
3. **Algorithm & Iteration Downgrade Attacks:** All `HHVAULT2` header fields — including `version`, `cipher_id`, `kdf_id`, `flags`, `iterations`, `reserved`, `salt`, and `nonce` — are cryptographically bound into BOTH the RFC 5869 HKDF-SHA256 domain-separation context (`info`) AND the Poly1305 AEAD AAD transcript. Legacy `HHVAULT1` envelopes authenticate their entire 54-byte header under Encrypt-then-MAC HMAC-SHA256. Downgrading `HHVAULT2` to `HHVAULT1`, mutating `version`, or reducing `iterations` fails authentication deterministically.
4. **Offline Dictionary & Brute-Force Resistance:** High-work-factor OWASP 2023+ password stretching (`PBKDF2-HMAC-SHA256` at **600,000 iterations** by default) combined with a fresh 128-bit OS CSPRNG salt per archive defeats precomputed rainbow tables and multi-target attacks.
5. **Malicious-Header CPU DoS Protection:** Iteration counts outside validated envelopes (`10,000..=2,000,000` for `HHVAULT2`; `1,000..=2,000,000` for legacy `HHVAULT1`) and non-zero `flags`/`reserved` header fields are rejected prior to KDF execution.
6. **Archive Extraction Hardening:** Decrypted ZIP payloads pass through `ZipReader` CRC-32, Zip-Slip (`safe_join` rejecting `..`, absolute paths, NUL bytes, symlinks), and Zip-Bomb checks before atomic extraction via `atomic_write_bytes`.
7. **Zero Plaintext Credential Persistence & Rootless Execution:** `ProjectPasswordGate` (`.heyho-gate.json`, Unix `0600`) stores only salted PBKDF2-HMAC-SHA256 verifiers with exponential-backoff lockout (`2^(fails - 3)` s, capped at 300 s). `enforce_rootless_unprivileged()` blocks accidental execution as UID 0, `sudo`, `doas`, `pkexec`, or Windows `SYSTEM`/elevated sessions.

### 1.2 Threats Explicitly Out of Scope
1. **Compromised Endpoint / Privileged Kernel Adversary:** No user-space cryptographic library can protect secrets from a compromised OS kernel, root/Administrator attacker, hardware keylogger, DMA capture, or cold-boot RAM dump while a project is unlocked.
2. **Weak / Reused Passphrases:** PBKDF2-HMAC-SHA256 (600,000 iterations) linearly slows offline cracking but is not memory-hard against dedicated ASIC/GPU farms attacking short dictionary passwords. Users must choose high-entropy passphrases (§7).
3. **Hostile Microarchitectural Side Channels:** While `ct_eq` uses `std::hint::black_box` XOR accumulation and `Poly1305` uses branch-free radix-$2^{26}$ constant-time reduction over $\mathbb{F}_{2^{130}-5}$, Rust compiler codegen on arbitrary CPU targets is not formally verified constant-time at the machine-instruction level against privileged co-resident cache/power side-channel adversaries.
4. **File-Size & Filesystem Metadata Leakage:** Authenticated encryption conceals plaintext content and internal archive entry names, not outer `.hhvault` byte length or filesystem timestamps.

---

## 2. Wire Format Specifications

All multi-byte envelope header fields use **network big-endian** byte order. All IETF RFC 8439 internal ChaCha20 state words, Poly1305 clamped limbs, tags, and length footers use **little-endian** byte order per RFC 8439.

### 2.1 Vault v2 AEAD (`HHVAULT2`) — RFC 8439 ChaCha20-Poly1305 Wire Format

Fixed **48-byte binary header** followed by ciphertext and 16-byte Poly1305 tag (minimum valid size: `64` bytes for empty plaintext):

| Offset (bytes) | Size | Field | Type | Specification / Validation Invariant |
|---:|---:|---|---|---|
| `0..7` | 8 B | `magic` | ASCII | Exact bytes `b"HHVAULT2"` |
| `8` | 1 B | `version` | `u8` | Exact value `2` (`VAULT_V2_FORMAT_VERSION`) |
| `9` | 1 B | `cipher_id` | `u8` | Exact value `1` (`VAULT_V2_CIPHER_CHACHA20_POLY1305` = RFC 8439 ChaCha20-Poly1305) |
| `10` | 1 B | `kdf_id` | `u8` | Exact value `1` (`VAULT_V2_KDF_PBKDF2_SHA256` = PBKDF2-HMAC-SHA256 + HKDF-SHA256) |
| `11` | 1 B | `flags` | `u8` | Reserved, MUST equal `0x00` (non-zero rejected fail-closed) |
| `12..15` | 4 B | `iterations` | `u32` BE | PBKDF2-HMAC-SHA256 iterations (`600,000` default; valid `10,000..=2,000,000`) |
| `16..19` | 4 B | `reserved` | `u32` BE | Reserved, MUST equal `0x00000000` (non-zero rejected fail-closed) |
| `20..35` | 16 B | `salt` | raw bytes | Fresh 128-bit OS CSPRNG salt (`random_bytes::<16>()`) |
| `36..47` | 12 B | `nonce` | raw bytes | Fresh 96-bit OS CSPRNG nonce (`random_bytes::<12>()`) |
| `48..(48+L-1)` | $L$ B | `ciphertext` | raw bytes | ChaCha20 ciphertext (exact length $L$ of plaintext; counter starts at `1`) |
| `(48+L)..(63+L)` | 16 B | `tag` | raw bytes | 128-bit RFC 8439 Poly1305 AEAD tag |

#### Vault v2 Associated Authenticated Data (AAD) Construction
To bind both the complete 48-byte binary header AND optional caller-supplied external AAD (`external_aad`, default `&[]`) without canonicalization ambiguity:

$$\text{AAD}_{\text{full}} = \text{header}_{48\text{B}} \;\|\; \text{uint32\_be}(\lvert \text{external\_aad} \rvert) \;\|\; \text{external\_aad}$$

#### RFC 8439 AEAD Execution Sequence
1. Derive 32-byte domain-separated AEAD key $K_{\text{AEAD}}$ (§3) held inside zeroize-on-drop `SecretKey`.
2. Derive 32-byte Poly1305 one-time key $\text{OTK} = \text{chacha20\_block}(K_{\text{AEAD}}, \text{counter}=0, \text{nonce})[0..32]$ (RFC 8439 §2.6).
3. Enforce explicit 32-bit block-counter overflow guard: `1 + ceil(len / 64) - 1 <= u32::MAX` (maximum plaintext $(2^{32} - 1) \times 64 \approx 256\text{ GiB}$).
4. Stream-encrypt/decrypt starting at block counter `1`: `ciphertext = chacha20_xor(K_AEAD, 1, nonce, plaintext)` (RFC 8439 §2.4).
5. Stream-authenticate `AAD_full || pad16(AAD_full) || ciphertext || pad16(ciphertext) || uint64_le(|AAD_full|) || uint64_le(|ciphertext|)` via constant-time 5 × 26-bit limb Poly1305 over $\mathbb{F}_{2^{130}-5}$ with clamped $r$ (RFC 8439 §§2.5, 2.8).
6. On decryption, **verify before decrypt**: compute expected tag and compare via constant-time `ct_eq` BEFORE running `chacha20_xor`. Any mismatch returns `HeyHoError::IntegrityError` with zero plaintext released.

### 2.2 Backward-Compatible Vault v1 & v2-HKDF (`HHVAULT1`) — Encrypt-then-MAC Wire Format

Retained 100% readable/decryptable via `decrypt_vault_bytes`, `inspect_vault_envelope`, and `hey-ho vault unseal` / `inspect`:

Fixed **54-byte binary header** followed by ciphertext and 32-byte HMAC-SHA256 tag (minimum valid size: `86` bytes):

| Offset (bytes) | Size | Field | Type | Description |
|---:|---:|---|---|---|
| `0..7` | 8 B | `magic` | ASCII | Exact bytes `b"HHVAULT1"` |
| `8..9` | 2 B | `version` | `u16` BE | `1` = HMAC-SHA256 subkeys (`HHVAULT-ENC-V1` / `HHVAULT-MAC-V1`); `2` = RFC 5869 HKDF-SHA256 subkeys (`heyho-ciphergate-v2-enc` / `heyho-ciphergate-v2-mac`) |
| `10..13` | 4 B | `iterations` | `u32` BE | PBKDF2-HMAC-SHA256 iterations (`600,000` default; valid `1,000..=2,000,000`) |
| `14..29` | 16 B | `salt` | raw bytes | 128-bit OS CSPRNG salt |
| `30..45` | 16 B | `nonce` | raw bytes | 128-bit OS CSPRNG nonce |
| `46..53` | 8 B | `ct_len` | `u64` BE | Exact ciphertext byte length $L$ |
| `54..(54+L-1)` | $L$ B | `ciphertext` | raw bytes | HMAC-SHA256 PRF-CTR stream (`"HHCTR1" || nonce || uint64_be(block_idx)`) |
| `(54+L)..(85+L)` | 32 B | `tag` | raw bytes | `HMAC-SHA256(mac_key, header_54B || ciphertext)` verified via `ct_eq` before decryption |

External AAD is explicitly rejected fail-closed (`SecurityViolation`) if supplied against an `HHVAULT1` envelope.

---

## 3. Key Derivation (KDF) & Domain Separation

1. **Password Stretching — PBKDF2-HMAC-SHA256 (RFC 2898 / RFC 8018 / NIST SP 800-132):**
   - Production default: **`600,000` iterations** (OWASP 2023+ guidance for PBKDF2-HMAC-SHA256), `dk_len = 32` bytes (256 bits).
   - Validated bounds for `HHVAULT2`: `10,000 <= iterations <= 2,000,000` (allows fast deterministic unit tests at `10,000` while rejecting weak/downgraded headers `< 10,000` and DoS headers `> 2,000,000`).
   - Precomputes inner/outer SHA-256 HMAC block states per call and zeroizes every intermediate `u` and `t` block.
2. **RFC 5869 HKDF-SHA256 Domain Separation (`HHVAULT2`):**
   - The raw 32-byte PBKDF2 `master` key is never passed directly into ChaCha20-Poly1305:
     $$K_{\text{AEAD}} = \text{HKDF-SHA256}\!\left(\text{salt}=\text{salt}_{16\text{B}},\; \text{IKM}=\text{master},\; \text{info}=\texttt{"HHVAULT2-AEAD-KEY-v2|"} \,\|\, [\text{version}, \text{cipher\_id}, \text{kdf\_id}],\; L=32\right)$$
   - `master`, HKDF `PRK`, and intermediate chaining digests `T(i)` are zeroized immediately via `zeroize_bytes`.
3. **Domain Separation (`HHVAULT1` v2-HKDF):**
   - Extracts a single PRK from `(salt, master)` and expands disjoint 32-byte `enc_key` (`heyho-ciphergate-v2-enc`) and `mac_key` (`heyho-ciphergate-v2-mac`) subkeys.

---

## 4. CSPRNG & Nonce Uniqueness Bounds

### 4.1 Platform OS CSPRNG (`random_bytes` / `csprng_bytes`)
- **Linux / macOS / Unix:** Reads strictly from `/dev/urandom` via `File::open("/dev/urandom")` + `read_exact` (on macOS, `/dev/urandom` is backed by the kernel Fortuna/CSPRNG shared with `getentropy(2)`; on Linux 5.6+, `/dev/urandom` is backed by the kernel ChaCha20 CRNG).
- **Windows:** Calls Win32 CNG `BCryptGenRandom(NULL, buf, len, BCRYPT_USE_SYSTEM_PREFERRED_RNG)` directly via `bcrypt`.
- **Fail-Closed Entropy Invariant:** Never falls back to timestamps, PIDs, thread IDs, or non-cryptographic PRNGs; returns `Err(HeyHoError::SecurityViolation)` if OS entropy fails.

### 4.2 Nonce Uniqueness Proof for `HHVAULT2`
RFC 8439 ChaCha20-Poly1305 loses confidentiality (XOR of plaintexts) and Poly1305 authenticity (one-time key reuse) if any `(key, nonce)` pair is ever repeated.

In `HHVAULT2`:
1. Every encryption generates BOTH a fresh 128-bit random salt $S \xleftarrow{\$} \{0,1\}^{128}$ AND a fresh 96-bit random nonce $N \xleftarrow{\$} \{0,1\}^{96}$ directly from the OS CSPRNG.
2. Because $S$ feeds PBKDF2-HMAC-SHA256 and HKDF-Extract, every vault write derives an independent single-use 256-bit key $K_i$.
3. Repeating `(K_i, N_i)` under a fixed passphrase requires colliding across $128 + 96 = 224$ independent random bits (or a 256-bit key collision coinciding with a 96-bit nonce collision). After $q$ independent encryptions, the birthday collision probability is strictly bounded by:
   $$\Pr[\exists\, i < j : (S_i, N_i) = (S_j, N_j)] \le \frac{q(q - 1)}{2 \cdot 2^{224}} < \frac{q^2}{2^{225}}$$
   Even at $q = 2^{64}$ vault seals ($\approx 1.8 \times 10^{19}$ operations), collision probability stays $< 2^{-97}$, eliminating cross-machine nonce-counter synchronization risk while comfortably respecting RFC 8439 single-use nonce bounds.
4. Within a single encryption, block counter `0` is exclusively used for Poly1305 OTK generation and counter `1..=u32::MAX` for plaintext XOR, with explicit overflow refusal above $(2^{32}-1)\times 64$ bytes.

---

## 5. Key Lifecycle & Memory Hygiene

- **Zeroize-on-Drop (`SecretKey`, `SecretBuf`, `Poly1305`):** Derived AEAD keys, ChaCha20 keystream blocks, Poly1305 one-time keys, and Poly1305 accumulator/clamp limbs are cleared automatically in `Drop` implementations, even when unwinding or returning early on `?`.
- **Volatile Zeroization (`zeroize_bytes`):** Uses `std::ptr::write_volatile` followed by `std::sync::atomic::compiler_fence(Ordering::SeqCst)` inside `vault.rs` (keeping `chacha20_poly1305.rs` strictly `#![forbid(unsafe_code)]`) so LLVM dead-store elimination cannot elide secret clearing.
- **Redacted Debug Output:** `SecretKey` implements `fmt::Debug` as `SecretKey([REDACTED])`, preventing accidental secret leakage in logs or panic backtraces.
- **Atomic File Persistence:** `.hhvault` outputs are written via `atomic_write_bytes` (write temp + sync + atomic rename) and `.heyho-gate.json` enforces Unix `0600` permissions on every write.
- **OS Paging Caveat:** User-space Rust processes do not invoke privileged `mlockall`; OS swap/hibernation files can still capture transient heap/stack pages unless OS full-disk encryption with encrypted swap is enabled (§7).

---

## 6. Official Known-Answer Test (KAT) & Tamper Verification Coverage

Every build and CI run executes the full offline KAT and tamper-rejection test suite across Linux, macOS, and Windows:

| Standard / RFC | Primitive | Verified Official Vectors & Invariants |
|---|---|---|
| **NIST FIPS 180-4 / CAVP** | SHA-256 | Empty `""`, `"abc"`, 448-bit (56 B), 896-bit (112 B) multi-block |
| **IETF RFC 4231** | HMAC-SHA256 | Official Test Cases 1, 2, 3, 4, 6, 7 (short keys, exact keys, >64 B block keys) |
| **IETF RFC 6070 / NIST SP 800-132** | PBKDF2-HMAC-SHA256 | `c=1`, `c=2`, `c=4096`, multi-block `dkLen=40`, embedded NUL-byte password & salt |
| **IETF RFC 5869** | HKDF-SHA256 | Official Appendix A.1 (TC1), A.2 (TC2, `L=82`), A.3 (TC3, empty salt/info) + `L > 8160` rejection |
| **IETF RFC 8439 §2.1.1** | ChaCha20 Quarter Round | Official 4-word state test vector |
| **IETF RFC 8439 §2.3.2** | ChaCha20 Block Function | Official 64-byte serialized block (`counter=1`) |
| **IETF RFC 8439 §2.4.2** | ChaCha20 Stream Cipher | Official 114-byte *"Ladies and Gentlemen of the class of '99..."* sunscreen vector |
| **IETF RFC 8439 §2.5.2** | Poly1305 One-Time MAC | Official *"Cryptographic Forum Research Group"* tag `a8061dc1305136c6c22b8baf0c0127a9` + streaming split invariance |
| **IETF RFC 8439 §2.6.2** | Poly1305 Key Generation | Official 32-byte OTK vector `8ad5a08b...fdd1a646` |
| **IETF RFC 8439 §2.8.2** | `AEAD_CHACHA20_POLY1305` | Official sunscreen AEAD vector (`aad=50515253c0c1c2c3c4c5c6c7`, tag `1ae10b594f09e26a7e902ecbd0600691`) |
| **Exhaustive 1-Bit Tamper Suite** | `HHVAULT2` AEAD | Flips bits across **every single byte** of header (magic, version, cipher, kdf, flags, iterations, reserved, 16 B salt, 12 B nonce), every external AAD byte, every ciphertext byte, and **all 128 bits** of all 16 Poly1305 tag bytes + truncation/extension — asserting **100% rejection** |
| **Cross-Implementation Differential Check** | Rust `heyho-core` ↔ Python OpenSSL/RFC 8439 | Bidirectional live verification sealing & unsealing both `HHVAULT1` and `HHVAULT2` byte-for-byte in CI |

---

## 7. Honest External-Audit Disclosure & OS Full-Disk Encryption Pairing

> **Honest External-Audit Disclosure:** `hey-ho`'s CipherGate cryptography is a clean-room, zero-dependency pure-Rust implementation of standardized algorithms (NIST FIPS 180-4, RFC 4231, RFC 5869, RFC 6070, RFC 8439) validated internally against official NIST/IETF KAT vectors, exhaustive single-bit tamper tests, bidirectional cross-implementation checks, and `#![forbid(unsafe_code)]` static enforcement on `chacha20_poly1305.rs`. **It has NOT undergone an independent third-party cryptographic security audit.**
>
> CipherGate `.hhvault` envelopes are designed as **defense-in-depth application-layer encryption** and MUST be paired with audited operating-system **Full-Disk Encryption (FDE)** for clinical, genomic, legal, institutional, or otherwise regulated workloads.

### Recommended OS Full-Disk Encryption Pairing
- **Linux:** Enable **LUKS2 / `dm-crypt`** (`aes-xts-plain64`, 512-bit key, Argon2id PBKDF) with encrypted swap (`crypttab`) so unlocked working copies, temporary files, and swapped memory remain encrypted at rest.
- **Windows 10 / 11:** Enable **BitLocker Drive Encryption** (`XTS-AES-256` with TPM 2.0 + pre-boot PIN) and protect/disable unencrypted hibernation or crash-dump files on shared workstations.
- **macOS (Apple Silicon / Intel):** Enable **FileVault** (`XTS-AES-128/256` backed by Apple Silicon Secure Enclave) in *System Settings → Privacy & Security → FileVault*.
- **Passphrase Guidance:** Use a unique high-entropy passphrase ($\ge 5$–$6$ random Diceware words or $\ge 16$ random mixed characters) stored in an audited offline password manager (e.g., KeePassXC).
