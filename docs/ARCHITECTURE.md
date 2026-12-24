# Hey-Ho Architecture Guide

This document describes the internal engineering architecture of **`hey-ho` (`v0.1.0`)**: its zero-dependency pure-Rust `std` workspace, intermediate representation, format compilers, offline compute/AI engines, crash-safe `SafeLedger` persistence, hardened loopback HTTP Studio server, and optional Tauri v2 desktop shell.

For formal cryptographic proofs, envelope layouts, and NIST/RFC test vectors, see [`CRYPTO_SECURITY_SPEC.md`](CRYPTO_SECURITY_SPEC.md). For runtime privilege checks and error remediation, see [`SECURITY_ROOTLESS_AND_TROUBLESHOOTING.md`](SECURITY_ROOTLESS_AND_TROUBLESHOOTING.md).

---

## 1. Zero-Dependency Workspace Topology

`hey-ho` enforces a strict four-crate layered dependency DAG compiled exclusively against Rust `std` (MSRV **`1.75`**, Edition **`2021`**, **`0`** external `crates.io` dependencies). The optional Tauri v2 desktop wrapper (`src-tauri/`) is intentionally excluded from root `Cargo.toml` so headless servers, HPC clusters, and air-gapped laptops compile and test offline with zero network access and zero WebKitGTK/GTK3 system packages.

```text
                       ┌───────────────────────────────────────────────┐
                       │               heyho-cli (binary)              │
                       │  44 CLI subcommands · 127.0.0.1 Studio server │
                       │  embedded studio.html (zero external CDNs)    │
                       └───────────┬───────────────────────┬───────────┘
                                   │                       │
                ┌──────────────────▼───────┐     ┌─────────▼────────────────┐
                │      heyho-formats       │     │      heyho-engines       │
                │  PolyMorph · Folio Canvas│     │  LocalMuse · VectorPlot  │
                │  Typeset Studio · OMML   │     │  FlowSketch · StatLens   │
                │  PageLens · PressForge   │     │  DataLoom · GridCalc     │
                │  SlideCraft · SceneScript│     │  LabBench · QueryForge   │
                │  FormCast (50 templates) │     │  TabulaPress · MetricBoard│
                │  #![forbid(unsafe_code)] │     │  CiteVault · StyleGuard  │
                └──────────────┬───────────┘     │  ChronoDiff · Typography │
                               │                 │  #![forbid(unsafe_code)] │
                               │                 └─────────┬────────────────┘
                               └──────────────┬────────────┘
                                              ▼
                       ┌───────────────────────────────────────────────┐
                       │                  heyho-core                   │
                       │  SafeLedger (fs_safe, lock, versioning/WAL)   │
                       │  CipherGate (vault, sha256) · ProofSeal       │
                       │  ShieldScan · OmniSync (collab, lan_i18n)     │
                       │  QuillBinder · BM25 · ZIP/DEFLATE/CRC32/JSON  │
                       │  CastBook · FractalPlan · ArcBoard · ProsePulse│
                       │  NexusGraph · MemoDeck · TrackBoard           │
                       └───────────────────────────────────────────────┘

        [Optional, excluded from default workspace]
        src-tauri/ (`heyho-desktop`) -> heyho-core + heyho-formats + heyho-engines + Tauri v2
```

### Live Crate Metrics & Release Profile

| Crate | Source Files | Lines of Rust | Offline Unit Tests | External `crates.io` Deps | `#![forbid(unsafe_code)]` |
| --- | ---: | ---: | ---: | ---: | --- |
| `crates/heyho-core` | 23 | 21,620 | 80 | 0 | All high-level modules (`collab.rs`, `provenance.rs`, etc.); 3 narrow audited `unsafe` ops (`write_volatile` zeroization in `sha256.rs`/`vault.rs` and Windows `BCryptGenRandom` FFI in `vault.rs`) |
| `crates/heyho-formats` | 22 | 33,422 | 67 | 0 | Crate-wide `#![forbid(unsafe_code)]` |
| `crates/heyho-engines` | 24 | 40,808 | 86 | 0 | Crate-wide `#![forbid(unsafe_code)]` |
| `crates/heyho-cli` | 2 | 7,566 | 13 | 0 | Crate-wide `#![forbid(unsafe_code)]` |
| **Workspace Total** | **71** | **103,416** | **246 / 246 PASS** | **0** | **0 compiler warnings (`RUSTFLAGS="-D warnings"`)** |
| `src-tauri` *(optional)* | 1 | 303 | — | `tauri` v2, `serde`, `serde_json` (`MIT OR Apache-2.0`) | Crate-wide `#![forbid(unsafe_code)]` |

Root `[profile.release]` compiles with `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, and `strip = "symbols"`, yielding a single static-std executable of **`5.31 MiB`** (`5,572,176` bytes) containing the entire CLI, all 37 module engines, and the embedded `studio.html` frontend.

---

## 2. Core Layer (`heyho-core`)

`heyho-core` provides deterministic, dependency-free primitives implemented directly from open specifications:

- **Archive & Encoding Primitives (`crc32.rs`, `deflate.rs`, `zip.rs`, `json.rs`, `xml.rs`):**
  - IEEE 802.3 CRC-32 (256-entry lookup table), RFC 1951 DEFLATE encoder (32 KiB sliding window) & bounded INFLATE decoder (Kraft-validated Huffman trees, `hdist` `1..=32`), PKWARE ZIP64-aware reader/writer enforcing Zip-Slip (`..`, absolute paths, Windows prefixes, symlinks), duplicate-entry, and Zip-Bomb (entry count, uncompressed size, compression ratio) ceilings.
  - RFC 8259 O(N) JSON parser with nesting-depth guard; XML 1.0 escaping/unescaping, well-formedness validator, and quote-aware attribute extractor.
- **Crash-Safe Storage — `SafeLedger` (`fs_safe.rs`, `lock.rs`, `versioning.rs`):**
  - `atomic_write` / `atomic_write_bytes`: creates a same-directory `create_new` temporary file, writes all bytes, calls `File::sync_all()`, atomically `fs::rename`s into place, and calls POSIX parent-directory `fsync`.
  - `safe_join`: normalizes paths and rejects absolute roots, `..` traversal, NUL bytes, Windows reserved device names, and symlink escapes outside canonical workspace roots.
  - `ProjectLock` (`.heyho.lock`): atomic non-zero-byte publication with cryptographic owner-nonce verification on `Drop` and cross-OS dead-PID stale lock detection/reclamation.
  - `WalTransaction` + `recover_incomplete_wal` (`.heyho/journal.wal.json`): stages multi-file writes/deletes with pre-image snapshots before committing, rolling back incomplete `IN_PROGRESS` transactions and sweeping orphaned `.heyho.tmp.*` files deterministically.
- **Cryptography, Provenance & Privacy (`sha256.rs`, `vault.rs`, `provenance.rs`, `collab.rs`, `lan_i18n.rs`):**
  - `CipherGate`: FIPS 180-4 SHA-256, RFC 2104/4231 HMAC-SHA256, RFC 2898/6070 PBKDF2-HMAC-SHA256 (`600,000` default iterations), RFC 5869 HKDF-SHA256 v2 domain-separated subkeys (`heyho-ciphergate-v2-enc` / `heyho-ciphergate-v2-mac`), Encrypt-then-MAC SHA-256 PRF-CTR `.hhvault`, constant-time `ct_eq`, `write_volatile` scrubbing, strict OS CSPRNG (`/dev/urandom` / `BCryptGenRandom`), and `ProjectPasswordGate` (`.heyho-gate.json` with `0/0/0/5/15/60/300s` exponential lockout).
  - `enforce_rootless_unprivileged()`: runtime refusal of UID 0, `SUDO_*`/`DOAS_*`/`PKEXEC_*`, and Windows Administrator/SYSTEM contexts.
  - `ShieldScan`: `scan_phishing_and_scam_links` + `PrivacyPreflightScanner` (100% redaction of matched tokens).
  - `ProofSeal`: length-prefixed canonical SHA-256 hash-chained build receipts starting from the 64-zero genesis digest.
  - `OmniSync`: 3-way labeled merge, signed/encrypted `.hhreview` bundles, and 6-digit unbiased CSPRNG LAN pairing strictly limited to loopback / RFC 1918 / IPv6 ULA (`169.254.0.0/16` metadata SSRF blocked).
- **Project, Narrative & PKM Models (`binder.rs`, `search.rs`, `ywriter.rs`, `snowflake.rs`, `planning.rs`, `knowledge_graph.rs`, `flashcards.rs`, `kanban.rs`):**
  - `QuillBinder` (`.heyho` multi-file Draft/Research/Trash tree + Scrivenings composite + Okapi BM25 search), `CastBook` (`.yw7` XML), `FractalPlan` (10-step snowflake), `ArcBoard` (multi-track timeline + paradox detector + SVG), `ProsePulse` (readability/pacing/streaks), `NexusGraph` (`[[wikilinks]]`, Zettelkasten UIDs, backlinks, SVG graph), `MemoDeck` (SM-2 flashcards + `.tsv`/`.apkg`), and `TrackBoard` (Kanban + WIP + Gantt SVG).

---

## 3. Document Interchange & Publishing Layer (`heyho-formats`)

### 3.1 Intermediate Representation & `PolyMorph` Pipeline

Every format flows through the canonical AST in `crates/heyho-formats/src/ir.rs` (`Document`, `Block`, `Inline`, `Table`, `TableCellSpan`, `VerticalMerge`, `SectionDirective`, `SectionOrientation`, `PageNumberFormat`, `TocFieldKind`, `Slide`, `Spreadsheet`).

```text
  19 Auto-Detected Inputs (universal_import.rs)
  .md/.markdown · .txt · .tex/.ltx · .zip (LaTeX/MD) · .docx/.dotx
  .doc/.dot (MS-CFB OLE2 binary) · .odt/.ott · .scriv · .pptx/.potx
  .xlsx · .csv · .tsv · .epub · .html/.htm · .rtf · .ipynb · .bib · .ris · .pdf
                                    │
                                    ▼
             Normalized Markdown + CriticMarkup + Section Directives
                                    │
                                    ▼
                        Format-Independent IR (ir.rs)
                                    │
        ┌──────────────┬────────────┴────────────┬────────────────┐
        ▼              ▼                         ▼                ▼
  Folio Canvas   Typeset Studio            PageLens/PressForge   SlideCraft/GridCalc/QuillBinder
  .docx (OOXML)  .tex (Booktabs/pdflscape) .pdf (Zero-TeX 1.4)   .pptx / Beamer / HTML
  .odt (ODF 1.2) full + split .docx        .epub (EPUB 3.0/3.3)  .xlsx (live <f> formulas)
  .html (HTML5)  isolated pdflatex/biber   .scriv (RTF bundle)   .md (CriticMarkup resolved)
```

- **Verify-Before-Overwrite (`write_verified_archive_file`):** Before any `.docx`, `.odt`, `.pptx`, `.xlsx`, or `.epub` replaces an existing file on disk, `validate_xml_archive_bytes()` decompresses the archive in memory via hardened `ZipReader` and parses every `.xml`, `.rels`, `.xhtml`, `.opf`, and `.svg` part through `validate_well_formed_xml()`. Malformed output can never clobber a valid manuscript.
- **Legacy Binary `.doc`/`.dot` Reader (`ole2.rs`):** Pure-Rust `[MS-CFB]` v3/v4 Compound File Binary & `[MS-DOC]` FIB/`PlcPcd` piece-table extractor supporting CP1252 and UTF-16LE streams with fail-closed rejection of encrypted Word binaries.
- **Native OOXML `.docx` (`docx.rs`) & Parity Auditor (`audit.rs`):** Generates ECMA-376 packages with Booktabs rules, explicit DXA `<w:tblW>`/`<w:tblGrid>`, `<w:tblHeader/>`, `<w:cantSplit/>`, Portrait ↔ Landscape `<w:sectPr>` breaks, Roman/Arabic `<w:pgNumType>` + `<w:titlePg/>`, jailed local PNG/JPEG/SVG embedding via `<asvg:svgBlip>` (with SVG XSS sanitization), `TC \f T` / `TC \f F` List-of-Tables/Figures fields, Track Changes (`<w:ins>`/`<w:del>`), and `word/comments.xml`.

### 3.2 Bidirectional Multiline `<m:eqArr>` OMML Engine (`omml.rs`)

`omml.rs` translates LaTeX mathematics bidirectionally with Office Math Markup Language (`<m:oMath>` / `<m:oMathPara>`) without external tools:

- **Supported Constructs:** Fractions (`\frac`), roots (`\sqrt`, `\sqrt[n]`), sub/superscripts & pre-scripts (`<m:sSub>`, `<m:sSup>`, `<m:sSubSup>`, `<m:sPre>`), n-ary operators (`\sum`, `\int`, `\prod`), binomials (`\binom`), `\boxed` (`<m:borderBox>`), `\overset`/`\underset`/`\stackrel` (`<m:limUpp>`/`<m:limLow>`), matrices (`pmatrix`, `bmatrix`, `Bmatrix`, `vmatrix`, `Vmatrix`, `smallmatrix`, `cases`), and `\left...\middle|...\right`.
- **Native Multiline `<m:eqArr>`:** Converts `align`, `align*`, `aligned`, `alignat`, `alignat*`, `alignedat`, `gather`, `gather*`, `gathered`, `split`, `multline`, `multline*`, `flalign`, `flalign*`, `eqnarray`, `eqnarray*`, `subequations`, and bare top-level `\\` into `<m:eqArr>` blocks with `<m:aln/>` anchors at `&` alignment columns, tracking per-row or block equation numbering (`\tag`, `\tag*`, `\nonumber`, `\notag`).
- **Reverse Extraction & Hardening:** `omml_to_latex()` extracts inline `<m:oMath>`, display `<m:oMathPara>`, and `<m:eqArr>` back to LaTeX for lossless `.docx` ↔ `.md`/`.tex` round-trips, bounded by `MAX_MATH_DEPTH = 64` to eliminate stack overflows and UTF-8 boundary panics.

### 3.3 Strictly Read-Only `Typeset Studio` (`overleaf.rs`)

- Loads multi-file LaTeX directories, `.zip` bundles, or single `.tex` files **strictly read-only** (explicitly refusing `--out-dir` equal to the source directory).
- Recursively resolves `\input`/`\include` through `safe_join` / `validate_zip_entry_name` with hard DoS ceilings: `MAX_INCLUDE_DEPTH = 32`, `MAX_INCLUDE_FILES = 256`, `MAX_TOTAL_LATEX_BYTES = 16 MiB`, and anti-billion-laughs macro guards (`MAX_MACRO_DEPTH = 16`, `MAX_MACRO_EXPANSIONS = 5,000`, `MAX_EXPANDED_BYTES = 8 MiB`).
- Partitions manuscripts into `00_Front_Matter` (Roman `i..N` + `<w:titlePg/>`), `01_Chapter_1`..`0N_Chapter_N` (Arabic `1..N`), `09_Consolidated_References`, and `10_Appendix_A`.., emitting full and per-chapter split `.docx` or compiling PDF inside a disposable staging directory via `pdflatex -interaction=nonstopmode -no-shell-escape` + `biber` (180s per-pass timeout).

### 3.4 `PageLens` Pure-Rust PDF Toolkit & Zero-TeX Native PDF 1.4 (`pdf_toolkit.rs`, `pdf_native.rs`)

- **PDF Toolkit (`pdf_toolkit.rs`):** Full ISO 32000-1 `%PDF-1.4` object/cross-reference parser and serializer with exact 20-byte `xref` entries, `startxref`, and `%%EOF`. Preserves uncompressed and `/FlateDecode` content streams byte-for-byte during `merge`, `split`, `rotate`/reorder/delete, `/Text` sticky notes & `/Highlight` `/QuadPoints` annotations, `stamp` overlays (diagonal watermarks, headers, footers, `"Page X of Y"`), and `/Info` metadata editing or full `/Info` + `/Metadata` (XMP) + `/PieceInfo` + `/ID` blind-review `scrub`. Enforces `MAX_PDF_INPUT_BYTES = 100 MiB`, `MAX_PARSE_DEPTH = 64`, `MAX_OBJECT_COUNT = 500,000`, and fails closed (`HH-E005`/`SecurityViolation`) on `/Encrypt` PDFs.
- **Zero-TeX Native `%PDF-1.4` Writer (`pdf_native.rs`):** Compiles Markdown IR directly into multi-page A4 Portrait/Landscape PDFs with Adobe AFM metrics for Standard Type-1 fonts (`/Helvetica`, `/Helvetica-Bold`, `/Helvetica-Oblique`, `/Courier`), H1–H4 headings, wrapped paragraphs, bullet/ordered lists, 10 pt code blocks, Booktabs tables with repeating headers across page breaks, Roman/Arabic `/PageLabels`, and clickable `/Outlines` bookmarks — requiring zero `pdflatex` installation.

---

## 4. Analytical, Visual & AI Engines Layer (`heyho-engines`)

### 4.1 `LocalMuse` 16 GB RAM Turbo-Eco AI Architecture (`ai_skills.rs`, `ai_runtime.rs`, `ollama.rs`)

```text
  User Prompt + Document/Project Context
                  │
                  ▼
  ┌────────────────────────────────────────────────────────┐
  │  Always-On Auto-Skill Router (ai_skills.rs)            │
  │  - 66 built-in skills (11 suites A-K)                  │
  │  - + <=128 custom jailed <project>/ai_skills/*.md      │
  │    (safe_join, symlink-free, <=64 KiB each)            │
  │  - Compact combined system prompt <= 450 tokens        │
  └───────────────────────────┬────────────────────────────┘
                              │
        ┌─────────────────────┼─────────────────────┐
        ▼                     ▼                     ▼
  1. mistral.rs         2. Ollama Loopback    3. Deterministic Zero-LLM
  http://127.0.0.1:1234 http://127.0.0.1:11434 100% pure-Rust analyzers
  (--isq q8_0)          (q8_0, keep_alive=3m) (StyleGuard/ShieldScan/etc.)
```

- **Turbo-Eco 16 GB RAM Runtime (`TurboEcoProfile`):**
  - `kv_cache_type = "q8_0"` (~50% KV-cache RAM savings with negligible accuracy drift), `flash_attention = true`, `max_loaded_models = 1`, `num_parallel = 1`, `keep_alive = "3m"` (auto-unloads RAM after 3 min idle).
  - `safe_physical_thread_count(logical_cores)` clamps CPU threads to `2..=6` (`logical_cores / 2`) to prevent hyperthread thrashing and thermal lag.
  - Adaptive `num_ctx`: `4,096` (Selection, `<= 6,000` bytes), `8,192` (Chapter, `<= 22,000` bytes), `16,384` (Multi-Chapter when available RAM `>= 6 GB`, else `8,192`).
  - Curated 16 GB RAM-safe open-weight tiers (`SAFE_LOCAL_TIERS`, capped at `<= 14B` parameters): `smollm2:1.7b` (~2 GB), `phi4-mini` (~4 GB), `mistral:7b-instruct` (~6 GB).
- **Zero-Special-Access Security Posture (`LocalMuseCapabilities`):**
  - `strict_read_only()`: read-only in-memory text input only.
  - `project_jailed_interactive()`: cross-module reads and scoped edits strictly inside `<project_root>` via `safe_join` with mandatory pre-edit snapshot undo.
  - In **both** modes: `shell_execution_allowed = false`, `outside_project_fs_allowed = false`, `internet_access_allowed = false`, `loopback_only = true`, `root_privileges_required = false`.
- **Numeric Grounding Auditor & Tracked Changes:** Verifies every numerical claim in AI-revised prose against authoritative evidence before emitting CriticMarkup `{--old--}{++new++}` patches.

### 4.2 Multi-Scale Vector Engine (`vector_scale.rs`, `smartart.rs`, `charts.rs`, `dashboard.rs`, `mermaid.rs`)

- **7 Physical Media (`PHYSICAL_MEDIUM_SPECS`):** Exact ISO conversions (`25.4 mm/in`, `72 pt/in`, `96 px/in`) scaling SVGs with physical `width="<W>mm" height="<H>mm"`, `preserveAspectRatio="xMidYMid meet"`, `shape-rendering="geometricPrecision"`, optional `3.0 mm` bleed + crop marks, optical PostScript-point typography/stroke-floor auditing, and pure-Rust PNG/JPEG/BMP/GIF Effective-DPI header preflight.
- **Zero-CDN Vector Rendering:** `FlowSketch` (9 SmartArt layouts across 4 palettes + 7 native diagram types + 6 Mermaid diagram families with Light/Dark/Sepia themes), `VectorPlot` (10 standalone chart types + 11 multi-panel A/B/C/D chart kinds + 7 MIT-licensed scientific stencils), and `MetricBoard` (self-contained HTML KPI dashboards).

### 4.3 Compute, Statistics, ETL, Typography & Citations

- **`StatLens` (`stats.rs`, `math_prog.rs`):** Rejects `NaN`/`Inf` strictly; provides exact Lanczos `ln_gamma`, Lentz incomplete beta/gamma, parametric/non-parametric tests, OLS/IRLS logistic regression, exact Clopper-Pearson/Wilson/cluster-bootstrap CIs, BH/Holm FDR, Kaplan-Meier/log-rank, ROC/PR/Brier/ECE, Two-Phase Simplex LP (Bland's rule), Nelder-Mead, Golden-Section, Newton/Brent, LU/Jacobi linear algebra, adaptive Simpson quadrature, and RK4 ODE integration.
- **`DataLoom` (`etl.rs`) & `QueryForge` (`data.rs`):** Strongly typed columnar `DataTable`, 12 composable ETL steps with per-step SHA-256 lineage, and read-only SQLite execution (`?mode=ro&immutable=1` + mutating-SQL rejection).
- **`LabBench` (`ai_runtime.rs`, `calc_notebook.rs`):** Stateful `.ipynb` v4.5 notebook running 100% NativeRust standalone evaluation plus optional policy-gated local Python (`bdb` step debugger) and R bridges.
- **`Typography` (`typography.rs`):** 535 symbols across 15 categories (including Hebrew Letters & Punctuation `32`, Hebrew Niqqud `76`, Hebrew Rashi Script `27`), 26 SIL OFL / system-alias fonts (including `Noto Rashi Hebrew`, `Noto Serif Hebrew`, `Frank Ruhl Libre`), 19 standard sizes (`8–72 pt`, custom `4.0–144.0 pt`), and 40 syntax-highlighting languages.

---

## 5. CLI, Embedded HTTP Studio Server & Optional Tauri v2 Shell

### 5.1 Embedded Loopback Studio Server (`crates/heyho-cli/src/server.rs`)

- **Strict Loopback Binding:** Always binds `TcpListener::bind(("127.0.0.1", port))` (never `0.0.0.0`) after verifying `enforce_rootless_unprivileged()`.
- **CB-01 Browser Isolation:** Validates `Host` (`127.0.0.1:<port>` / `localhost:<port>`) against DNS rebinding, validates `Origin` against CSRF, injects a fresh 192-bit OS CSPRNG `window.__HEYHO_TOKEN__` into `studio.html` on `GET /`, and verifies `X-HeyHo-Token` via constant-time `ct_eq` on every `POST`/`PUT`/`DELETE`. Rejects any client-supplied `root` override and blocks `.git`, `.heyho-gate.json`, `.heyho.lock`, `.heyho-wal`, and hidden dot-paths.
- **CB-10 DoS & Slowloris Resilience:** Enforces `MAX_CONCURRENT_CONNECTIONS = 32` via `Arc<AtomicUsize>` + RAII `ConnectionGuard` (`503 Service Unavailable`), `SOCKET_IO_TIMEOUT = 5s` (`408 Request Timeout`), `MAX_HEADER_BYTES = 64 KiB` (`431`), `MAX_BODY_BYTES = 16 MiB` (`413`), and rejects unframed chunked transfers (`411`).
- **CipherGate Barrier:** When `.heyho-gate.json` is enabled and the server session is locked, every endpoint except `GET /`, `GET /index.html`, `GET /api/health`, `GET /api/gate/status`, and `POST /api/gate/unlock` returns `423 Locked`.

### 5.2 Optional Tauri v2 Desktop Shell (`src-tauri/`)

- Wraps `heyho-core`, `heyho-formats`, `heyho-engines`, and `crates/heyho-cli/assets/studio.html` over OS-native WebViews (WKWebView / WebView2 / WebKitGTK).
- Calls `enforce_rootless_unprivileged()` at startup, exposes 20 native `#[tauri::command]` IPC handlers, and enforces a strict offline CSP (`default-src 'self' 'unsafe-inline' blob: data:; connect-src 'self' http://127.0.0.1:*; img-src 'self' data: blob:;`).

---

## 6. Cross-OS Verification & Supply-Chain Governance

- **CI Matrix (`.github/workflows/ci-cross-os.yml` & `ci.yml`):** Tests `ubuntu-latest`, `macos-14`, and `windows-latest` with `RUSTFLAGS="-D warnings"`, offline builds (`cargo test --workspace --offline`, `cargo build --release --offline --bin hey-ho`), native verification scripts (`scripts/verify_macos.sh`, `scripts/verify_windows.ps1`), and cross-implementation Python OpenSSL vs Rust `CipherGate` differential tests.
- **License Gate (`deny.toml`):** Mechanically rejects copyleft (`GPL-*`, `AGPL-*`, `LGPL-*`, `SSPL-*`), yanked crates, and unknown registries.
