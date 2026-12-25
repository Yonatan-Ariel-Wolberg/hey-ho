# Hey-Ho Security, Rootless Execution & Troubleshooting Guide

This guide covers `hey-ho`'s **strictly rootless security model**, all **8 user-space install/uninstall scripts & RigCheck wizards**, zero-cloud air-gap guarantees, `SafeLedger` crash recovery, the complete **`HH-E001`–`HH-E012`** diagnostic error code catalog, and actionable troubleshooting playbooks.

For cryptographic envelope byte layouts, key schedules (`CipherGate` v1/v2), `ProofSeal` hash chaining, `RelaySync` LAN pairing handshakes, and published NIST/RFC test vectors, see [`CRYPTO_SECURITY_SPEC.md`](CRYPTO_SECURITY_SPEC.md).

---

## 1. Strict Rootless Security Policy (`enforce_rootless_unprivileged()`)

`hey-ho` enforces **least-privilege user-space execution** both at installation time and on every CLI, HTTP Studio server, and optional Tauri desktop launch via `heyho_core::vault::enforce_rootless_unprivileged()` (100% safe Rust, zero `unsafe`):

| Platform | Runtime Checks Performed | Rejected Privileged Indicators |
| --- | --- | --- |
| **Linux** | Reads `/proc/self/status` `Uid:` line (real, effective, saved, and filesystem UIDs) + process environment | Any UID `0`; environment variables `SUDO_UID`, `SUDO_USER`, `DOAS_USER`, `PKEXEC_UID` |
| **macOS / Other Unix** | Checks privilege-escalation env markers + verifies effective UID via `id -u` | Effective UID `0`, `EUID=0`, `USER=root`, `SUDO_UID`, `SUDO_USER`, `DOAS_USER`, `PKEXEC_UID` |
| **Windows 10 / 11** | Inspects user/service identity, profile path, working path, and elevation markers | `SYSTEM` / service-account identities, `HEYHO_ELEVATED`, `RUNAS_ADMIN`, `systemprofile` paths, admin-only directories (`\Windows\System32`, `\Windows\SysWOW64`, `Program Files`) |

When triggered, `hey-ho` refuses to start and emits a structured security error (`HH-E005`). **Never run `hey-ho` with elevated/administrative privileges** — every feature (including `serve`, `thesis`, `pdf`, `ai-skills`, `gate`, `vault`, and `doctor --fix`) operates strictly inside normal user-owned directories.

---

## 2. All 8 Rootless Installers, Uninstallers & RigCheck Wizards

Every distribution script validates prefixes against control characters (`0x00–0x1F`, `0x7F`), newlines, double quotes, and unsafe root/system paths; previews all operations under `--dry-run` / `-DryRun`; and **strictly preserves all user manuscripts, projects, and vaults** on uninstall.

| Script | Platform | Default Prefix | Key Flags & Safety Controls |
| --- | --- | --- | --- |
| `install.sh` | Linux / macOS | `~/.local` | `--prefix`, `--local <dir>` (air-gapped), `--source`, `--no-path`, `--desktop-entry`, `--dry-run`, `-y`/`--yes`. Writes `install-manifest.json`, bundled `~/.local/bin/hey-ho-uninstall`, and reversible `# >>> hey-ho initialize >>>` RC block. |
| `install-wizard.sh` | Linux / macOS | `~/.local` | Interactive 6-step RigCheck wizard: checks OS/arch, disk space & Rust toolchain; optional `--password-gate` / `--no-password-gate`, `--no-desktop`, `--no-path`, `--local <dir>`, `--dry-run`, `--non-interactive`. |
| `uninstall.sh` | Linux / macOS | `~/.local` | `--prefix`, `--purge-config` (optional `~/.config/hey-ho` & `~/.cache/hey-ho`), `--dry-run`, `-y`/`--yes`. Strips **only** the marked Hey-Ho RC block; rejects `/` or unsafe prefixes. |
| `uninstall-wizard.sh` | Linux / macOS | `~/.local` | Interactive RigCheck uninstall wizard: previews every binary, manifest, launcher & RC block before removal; defaults to `--keep-config`; `--dry-run`, `--purge-config`, `--non-interactive`. |
| `install.ps1` | Windows 10/11 | `%LOCALAPPDATA%\Programs\hey-ho` | `-Prefix`, `-LocalRepo`, `-FromSource`, `-NoPath`, `-StartMenuShortcut`, `-DryRun`. Updates **HKCU** User PATH only, broadcasts `WM_SETTINGCHANGE`, and registers `HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HeyHo` (Windows Settings → Installed Apps) with zero UAC. |
| `install-wizard.ps1` | Windows 10/11 | `%LOCALAPPDATA%\Programs\hey-ho` | Interactive 6-step Windows RigCheck wizard (`-LocalRepo`, `-NoPath`, `-NoDesktop`, `-PasswordGateDefaults`, `-DryRun`, `-NonInteractive`). |
| `uninstall.ps1` | Windows 10/11 | `%LOCALAPPDATA%\Programs\hey-ho` | `-Prefix`, `-PurgeConfig`, `-DryRun`, `-Yes`. Removes HKCU registry & PATH entry only; uses **injection-proof UTF-8 Base64 `-EncodedCommand`** deferred PowerShell cleanup (zero `cmd.exe /c`). |
| `uninstall-wizard.ps1` | Windows 10/11 | `%LOCALAPPDATA%\Programs\hey-ho` | Interactive 4-step Windows uninstall preview (`-DryRun`, `-PurgeConfig`, `-Yes`). Explicitly blocks removing `%USERPROFILE%`, `%LOCALAPPDATA%`, `%APPDATA%`, or `%SystemRoot%`. |

---

## 3. Zero-Cloud, Air-Gap & Privacy Defences

1. **Zero External Dependencies & Zero External CDNs:** All 4 core crates compile from Rust `std` only (`0` external crates). `crates/heyho-cli/assets/studio.html` is self-contained HTML5/CSS3/JS with zero CDN links and zero remote fonts.
2. **Loopback-Only HTTP Server (`hey-ho serve`):** Binds exclusively to `127.0.0.1` with CB-01 (`Host` + `Origin` + 192-bit CSPRNG `X-HeyHo-Token` verified via `ct_eq`) and CB-10 (`32` concurrent connection cap, `5s` timeout, `16 MiB` body cap, `64 KiB` header cap).
3. **`RelaySync` Air-Gap IP Allowlist:** Permits *only* loopback (`127.0.0.0/8`, `::1`), RFC 1918 private LAN (`10/8`, `172.16/12`, `192.168/16`), and IPv6 ULA (`fc00::/7`). Rejects all public IPs, DNS hostnames, and `169.254.0.0/16` link-local cloud metadata SSRF targets (`HH-E006`).
4. **`LocalMuse` Offline AI Sandbox:** Enforces loopback-only endpoints (`127.0.0.1` / `[::1]` / `localhost`), refuses HTTPS/cloud endpoints and models exceeding `14B` parameters, caps system prompts at `<= 450` tokens, jails custom skills to `<project>/ai_skills/*.md` (`<= 64 KiB`, `<= 128` files, zero symlinks), and disables shell execution, external network access, and outside-project filesystem access in every mode.
5. **`CipherGate` & `ProofSeal`:** Protects workspaces at rest via 600,000-iteration PBKDF2-HMAC-SHA256 `.heyho-gate.json` (exponential lockout: `0/0/0/5/15/60/300s`) and Encrypt-then-MAC `.hhvault` v2 (RFC 5869 HKDF-SHA256 subkeys). Remember: `CipherGate` complements—and does not replace—OS Full-Disk Encryption (LUKS, BitLocker, FileVault). See [`CRYPTO_SECURITY_SPEC.md`](CRYPTO_SECURITY_SPEC.md).
6. **`ShieldScan` & `PageLens` Privacy Hygiene:** `hey-ho privacy <path>` scans prose, tables, and OOXML archives read-only for sensitive genomic archive accessions, cohort participant IDs, national ID numbers, personal filesystem paths, and API credentials while **100% redacting every matched value** in reports. `hey-ho pdf scrub` strips `/Info`, XMP `/Metadata`, `/PieceInfo`, and `/ID` before external or blind peer-review submission.
7. **`QueryForge` & `Typeset Studio` Read-Only Guarantees:** SQLite databases open strictly via `?mode=ro&immutable=1` with mutating SQL rejected; `Typeset Studio` never mutates source LaTeX trees and invokes `pdflatex` with `-no-shell-escape` inside a disposable temporary directory.

---

## 4. `SafeLedger` Crash-Safety & Atomic Recovery Lifecycle

Every write flows through `SafeLedger` (`fs_safe.rs`, `lock.rs`, `versioning.rs`):

1. **Single-File Writes:** `create_new` same-directory temp file (`*.heyho.tmp.*`) → write → `File::sync_all()` → atomic `fs::rename` → POSIX parent-directory `fsync`.
2. **Archive Exports (`.docx`, `.odt`, `.pptx`, `.xlsx`, `.epub`):** `write_verified_archive_file()` parses every XML/RELS/XHTML/OPF/SVG entry inside the in-memory ZIP *before* replacing the target file.
3. **Multi-File Transactions (`WalTransaction`):** Records pre-image snapshots into `.heyho/journal.wal.json` (`state = "IN_PROGRESS"`), applies writes, and marks `"COMMITTED"`. On abrupt power loss or process termination, `hey-ho doctor --root <dir> --fix` deterministically restores pre-images, deletes half-created targets, sweeps orphaned `*.heyho.tmp.*` files, and reclaims stale `.heyho.lock` files whose owning PID is no longer alive.

---

## 5. Complete Diagnostic Error Code Reference (`HH-E001`–`HH-E012`)

Verified verbatim from `crates/heyho-core/src/error.rs`:

| Code | Variant | HTTP | Meaning | Built-In Remediation Hint |
| --- | --- | ---: | --- | --- |
| **`HH-E001`** | `Io(NotFound)` | `404` | Target file or directory not found | Verify that the target file or directory path exists and is spelled correctly. |
| **`HH-E002`** | `Io(PermissionDenied)` | `403` | Filesystem read/write permission denied | Check filesystem read/write permissions and close any other program holding the file open. |
| **`HH-E003`** | `Io(AlreadyExists)` | `409` | Destination file/directory already exists | A file or directory already exists at the destination; choose a new path or remove the existing target. |
| **`HH-E004`** | `Io(Other)` / Timeout | `500` / `408` | General I/O error or 5s socket timeout | Check available disk space, local drive health, and file permissions, then retry the operation. |
| **`HH-E005`** | `SecurityViolation` (Path/Archive/Rootless/HTTP) | `403` | Traversal, symlink escape, Zip-Slip/Bomb, rootless refusal, encrypted PDF, or CB-01 header violation | Use relative paths inside the workspace without `..`, escaping symlinks, reserved OS device names, or oversized archive ratios. |
| **`HH-E006`** | `SecurityViolation` (Air-Gap/LAN) | `403` | Non-loopback/public IP, metadata SSRF, cloud URL, or replay rejected | Use only loopback (`127.0.0.1` / `::1`) or private RFC1918 LAN addresses with fresh, monotonic sync envelopes. |
| **`HH-E007`** | `SecurityViolation` (Crypto/Gate/ShieldScan) | `403` / `423` | CSPRNG failure, passphrase policy, CipherGate locked, or phishing/privacy hit | Verify OS cryptographic entropy and passphrase requirements, and remove any sensitive or deceptive content before retrying. |
| **`HH-E008`** | `LockHeld` | `409` | `.heyho.lock` held by another active process | Close any other Hey-Ho process using this project, or let stale lock recovery reclaim an abandoned lock from a crashed process. |
| **`HH-E009`** | `InvalidFormat` | `422` / `400` | Malformed CLI args, JSON, XML, ZIP, DEFLATE, PDF, or `NaN`/`Inf` numeric input | Validate the input file syntax (JSON, XML, ZIP, DEFLATE, or project metadata) and verify the file is not truncated or corrupted. |
| **`HH-E010`** | `IntegrityError` | `422` | SHA-256, CRC-32, HMAC tag, ProofSeal chain, or vault MAC mismatch | Double-check your passphrase or restore from a verified backup; the SHA-256 checksum, HMAC tag, or manifest did not match. |
| **`HH-E011`** | `NotFound` | `404` | Binder item ID, archive entry, template ID, or path missing | Confirm that the requested binder item ID, archive entry, or document path exists in the current project. |
| **`HH-E012`** | `Other` / Busy / Panic | `500` / `503` | Operational failure, `MAX_CONCURRENT_CONNECTIONS` busy, or panic hook | Review the error details above, confirm local workspace integrity and required tools, and try again. |

---

## 6. Operational Troubleshooting Playbooks

### 6.1 Crash Recovery: Incomplete WAL or Stale `.heyho.lock` (`HH-E008` / `HH-E012`)
```bash
# 1. Inspect workspace health read-only first
hey-ho doctor --root ./my-project

# 2. Roll back incomplete .heyho/journal.wal.json, sweep orphaned *.heyho.tmp.*, and clear dead-PID locks
hey-ho doctor --root ./my-project --fix
```

### 6.2 Refused Start Under Root / Elevated Shell (`HH-E005`)
`hey-ho` detected UID `0`, `SUDO_UID`/`DOAS_USER`/`PKEXEC_UID`, or a Windows Administrator/SYSTEM shell. Exit the elevated session and re-run as your normal unprivileged user account.

### 6.3 Studio Server Returns `423 Locked` or `429 Too Many Requests` (`CipherGate`)
- **Cause:** `.heyho-gate.json` is active on `--root`, so API routes require unlocking first (or 4+ wrong passwords triggered exponential backoff: `5s` → `15s` → `60s` → `300s`).
- **Fix:** Wait for `lockout_remaining_secs` to reach `0` (attempts during lockout are refused even with the right passphrase), then unlock in the Studio UI or check status via `hey-ho gate status --root ./my-project`.

### 6.4 Studio Server Returns `403 Forbidden` on `POST` Requests
- **Cause:** Missing or mismatched `Host`, `Origin`, or `X-HeyHo-Token` header (CB-01 CSRF / DNS-rebinding protection), or client payload attempted to pass a `root` override or access a dot-path.
- **Fix:** Always connect via `http://127.0.0.1:<port>/` directly, send the exact `window.__HEYHO_TOKEN__` value in `X-HeyHo-Token`, and use workspace-relative paths without leading dots or `..`.

### 6.5 `LocalMuse` Cannot Reach Ollama / `mistral.rs` or Rejects Model
- **Offline fallback works immediately:** Pass `--backend offline` to use the 66-skill Deterministic Zero-LLM engine with zero external server required.
- **Using `mistral.rs` (preferred Turbo-Eco `q8_0`):** Launch `mistralrs-server --port 1234 --isq q8_0` bound to `127.0.0.1` only.
- **Using Ollama (loopback only):** Launch with `OLLAMA_HOST=127.0.0.1:11434 OLLAMA_FLASH_ATTENTION=1 OLLAMA_KV_CACHE_TYPE=q8_0 OLLAMA_KEEP_ALIVE=3m ollama serve` and choose an approved `<= 14B` local model (`smollm2:1.7b`, `phi4-mini`, `mistral:7b-instruct`). Cloud URLs and `> 14B` models are intentionally rejected for 16 GB laptop stability and air-gap safety.

### 6.6 `Typeset Studio` PDF Build Missing `pdflatex` or `biber`
- Run `hey-ho doctor --guide` to see zero-sudo user-space TinyTeX installation commands (`~/.TinyTeX` on Unix, `%APPDATA%\TinyTeX` on Windows).
- Or bypass TeX completely using `hey-ho thesis <src> --out-dir <out> --docx --split-docx` or `hey-ho pdf native <in.md> -o <out.pdf>` (Zero-TeX native `%PDF-1.4`).

### 6.7 `PageLens` or `PolyMorph` Rejects an Encrypted `.pdf` or `.doc` (`HH-E005`)
- Both `pdf_toolkit.rs` (`/Encrypt` dictionary) and `ole2.rs` (encrypted Word FIB) **fail closed** rather than silently producing truncated or corrupted output. Decrypt the source document locally first, then re-run `hey-ho pdf` or `hey-ho convert`.

### 6.8 `VectorPlot` Optical Legibility or `dpi-check` Fails Preflight
- Inspect the JSON output (`--json`) to see which rendered `<text>` size (pt), stroke width (pt), or Effective DPI fell below the target medium's floor (e.g., `< 24 pt` body / `< 2.0 pt` stroke on `iso_a0_poster`, or `< 300 DPI` on `a4_thesis`). Increase source typography/stroke sizes or supply a higher-resolution raster image before final export.

### 6.9 Windows PowerShell Blocks Local Script Execution (Without Admin)
If PowerShell blocks `.\install-wizard.ps1` due to default user script policy, run with a single-process user-scope bypass (requires zero Admin privileges):
```powershell
powershell -ExecutionPolicy Bypass -File .\install-wizard.ps1 -LocalRepo . -DryRun
```
