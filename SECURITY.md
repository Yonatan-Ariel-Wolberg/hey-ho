# Security Policy

## Architectural Security Controls

`hey-ho` is engineered for air-gapped, clinical, academic, and enterprise writing workflows:

1. **Zero Cloud Telemetry & Strict Loopback Binding**:
   - `hey-ho serve` binds exclusively to `127.0.0.1` (never `0.0.0.0`).
   - The optional local Ollama client enforces a strict loopback-only endpoint guard (`127.0.0.1` / `::1`) and rejects external hostnames, non-loopback IP addresses, and cloud vendor endpoints.
2. **Path-Traversal & Symlink Escape Prevention**:
   - All workspace and archive paths pass through `heyho_core::fs_safe::safe_join`, which blocks absolute paths, `..` traversal components, null bytes, Windows drive prefixes, and symlink escapes outside the project root.
3. **Hardened ZIP Reader (Zip-Slip & Zip-Bomb Protection)**:
   - Every archive read validates normalized relative paths (blocking Zip-Slip), verifies IEEE 802.3 CRC-32 checksums, and enforces strict entry count, per-entry uncompressed size, total uncompressed size, and compression-ratio ceilings during streaming decompression.
4. **Crash-Safe Atomic Persistence & Exclusive Locking**:
   - Writes use same-directory `create_new` temp files, `File::sync_all()`, atomic `fs::rename`, and POSIX parent-directory `fsync`.
   - Active project directories are guarded by `.heyho.lock` created atomically via `OpenOptions::create_new(true)`.
5. **Read-Only Database Queries**:
   - The local SQLite adapter rejects mutating SQL keywords and opens databases strictly in read-only URI mode (`?mode=ro&immutable=1`).
6. **Strict XML & SVG XSS Escaping**:
   - All user strings entering `.docx`, `.odt`, `.pptx`, `.xlsx`, `.epub`, HTML, Mermaid SVGs, and publication charts are escaped through `heyho_core::xml::xml_escape`.
7. **Zero-Dependency Supply-Chain Minimalism**:
   - All 4 core Rust crates compile strictly against Rust `std` with zero external crates.io dependencies.

## Reporting a Vulnerability

Please open a private security advisory on the repository or contact the maintainers directly with a minimal reproduction case. Do not publish unpatched exploits publicly.
