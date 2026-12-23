# Third-Party Notices & License Compliance

`hey-ho` is dual-licensed under the **MIT License** (`LICENSE-MIT`) or the **Apache License, Version 2.0** (`LICENSE-APACHE`), at your option.

## Core Workspace Crates (Zero External Dependencies)

All four core crates in this Cargo workspace are implemented in **100% pure Rust using only the Rust Standard Library (`std`)** with **zero external crates.io dependencies**:

- `crates/heyho-core` (`MIT OR Apache-2.0`) — 0 external crate dependencies
- `crates/heyho-formats` (`MIT OR Apache-2.0`) — depends only on `heyho-core`
- `crates/heyho-engines` (`MIT OR Apache-2.0`) — depends only on `heyho-core`
- `crates/heyho-cli` (`MIT OR Apache-2.0`) — depends only on `heyho-core`, `heyho-formats`, `heyho-engines`

The embedded Studio web interface (`crates/heyho-cli/assets/studio.html`) is self-contained vanilla HTML5, CSS3, and ECMAScript with zero third-party JavaScript bundles, zero external web fonts, and zero CDN requests.

### Standards & Public-Domain / Open Specifications Implemented From Scratch

- **FIPS 180-4** (SHA-256)
- **IEEE 802.3** (CRC-32) & **RFC 1951** (DEFLATE) & **PKWARE APPNOTE** (ZIP)
- **RFC 8259** (JSON)
- **ECMA-376 / ISO/IEC 29500** (OOXML `.docx`, `.pptx`, `.xlsx`, plus DrawingML `<asvg:svgBlip>`)
- **OASIS OpenDocument Format 1.2** (`.odt`)
- **W3C EPUB 3.0** (`.epub`)
- **Okapi BM25** information retrieval scoring
- **Okabe-Ito** colorblind-safe publication palette

## Optional Desktop Shell (`src-tauri/`)

The optional native desktop shell in `src-tauri/` (excluded from the default offline Cargo workspace) uses:

- **Tauri v2** (`tauri`, `tauri-build`) — Dual-licensed `MIT OR Apache-2.0`
- **Serde** (`serde`, `serde_json`) — Dual-licensed `MIT OR Apache-2.0`

System platform WebViews (WKWebView on macOS, WebView2 on Windows, WebKitGTK on Linux) are dynamically provided by the host operating system.

## Strict Zero-Copyleft Policy

`hey-ho` prohibits copyleft dependencies (`GPL-*`, `AGPL-*`, `LGPL-*`, `SSPL-*`). This policy is mechanically enforced by `deny.toml` and `.github/workflows/ci.yml`.
