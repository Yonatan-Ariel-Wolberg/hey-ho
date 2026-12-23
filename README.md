# Hey-Ho (`hey-ho`)

**Hey-Ho** is a 100% commercially-safe, permissive open-source (`MIT OR Apache-2.0`), offline-first multi-format writing, publishing, diagramming, and auditing suite written in pure Rust.

All four core crates (`heyho-core`, `heyho-formats`, `heyho-engines`, `heyho-cli`) compile **100% offline with zero external crates.io dependencies**, using exclusively the Rust standard library (`std`).

## Architecture

```
hey-ho/
├── Cargo.toml                  # 4-crate pure-Rust std-only workspace
├── crates/
│   ├── heyho-core/             # Atomic I/O, .heyho.lock, SHA-256, snapshots, journal,
│   │                           # safe_join, multi-file Binder, Okapi BM25 search,
│   │                           # hardened ZIP (STORED + DEFLATE, Zip-Slip/Zip-Bomb guards)
│   ├── heyho-formats/          # Markdown <-> LaTeX (pdflscape + CriticMarkup),
│   │                           # native OOXML .docx (Booktabs, Landscape, svgBlip, Track Changes, Comments),
│   │                           # ODF 1.2 .odt, OOXML .pptx, OOXML .xlsx (live formulas + freeze panes),
│   │                           # Scrivener 3 .scriv (RTF <-> MD), EPUB 3, HTML5, OpenXML Parity Auditor
│   ├── heyho-engines/          # Offline Mermaid -> SVG (6 diagram families, Light/Dark/Sepia),
│   │                           # Publication SVG Charts (10 types, Okabe-Ito, multi-panel A/B/C/D),
│   │                           # BibTeX/RIS/CSL-JSON (APA7/Nature/Vancouver/IEEE/Chicago + Mendeley cleaner),
│   │                           # Read-only SQLite/CSV adapter, loopback-only Ollama client, Writing Linter
│   └── heyho-cli/              # `hey-ho` binary + 127.0.0.1 embedded Studio UI server
└── src-tauri/                  # Optional MIT/Apache-2.0 Tauri v2 native desktop shell
```

## Clean, Graceful Install & Uninstall (Windows / Linux / macOS)

Hey-Ho installs **100% in user-space** — it **never requests `sudo` or Windows UAC Admin privileges**, never modifies OS system folders, records an exact `install-manifest.json`, bundles an offline uninstaller, and **never deletes your documents or projects** on uninstall.

### Linux & macOS
```bash
# Preview install without modifying a single file
curl -fsSL https://yonatan-ariel-wolberg.github.io/hey-ho/install.sh | bash -s -- --dry-run

# Graceful user-space install into ~/.local/bin (reversible PATH block, zero sudo)
curl -fsSL https://yonatan-ariel-wolberg.github.io/hey-ho/install.sh | bash

# Air-gapped / offline install from a local clone
./install.sh --local . --desktop-entry

# Graceful uninstall (offline — strips only Hey-Ho's marked PATH block & binary)
hey-ho-uninstall --dry-run   # preview first
hey-ho-uninstall             # remove cleanly (add --purge-config to also remove ~/.config/hey-ho)
# Or directly via the binary or web script:
hey-ho uninstall --yes
curl -fsSL https://yonatan-ariel-wolberg.github.io/hey-ho/uninstall.sh | bash
```

### Windows 10 / 11 (PowerShell — Zero Admin / Per-User HKCU)
```powershell
# Preview install without modifying files or registry
irm https://yonatan-ariel-wolberg.github.io/hey-ho/install.ps1 -OutFile install.ps1; .\install.ps1 -DryRun

# Graceful per-user install into %LOCALAPPDATA%\Programs\hey-ho
# (automatically registers Settings -> Apps -> Installed Apps -> Hey-Ho -> Uninstall)
irm https://yonatan-ariel-wolberg.github.io/hey-ho/install.ps1 | iex

# Graceful uninstall (Option A: Windows Settings -> Apps -> Installed Apps -> Hey-Ho -> Uninstall)
# Graceful uninstall (Option B: PowerShell)
irm https://yonatan-ariel-wolberg.github.io/hey-ho/uninstall.ps1 | iex
# Or preview / purge config offline using the bundled local script:
& "$env:LOCALAPPDATA\Programs\hey-ho\uninstall.ps1" -DryRun
& "$env:LOCALAPPDATA\Programs\hey-ho\uninstall.ps1" -Yes -PurgeConfig
```

## Quick Start (100% Offline)

```bash
# Run full test suite (zero network access required)
cargo test --workspace

# Build optimized release binary
cargo build --release --bin hey-ho

# Initialize a multi-file Binder project
./target/release/hey-ho init ./my-book --title "My Book"

# Build publication outputs from Markdown
./target/release/hey-ho build manuscript.md --fmt docx  -o manuscript.docx
./target/release/hey-ho build manuscript.md --fmt odt   -o manuscript.odt
./target/release/hey-ho build manuscript.md --fmt pptx  -o slides.pptx
./target/release/hey-ho build manuscript.md --fmt xlsx  -o tables.xlsx
./target/release/hey-ho build manuscript.md --fmt latex -o manuscript.tex
./target/release/hey-ho build manuscript.md --fmt epub  -o book.epub
./target/release/hey-ho build manuscript.md --fmt scriv -o project.scriv
./target/release/hey-ho build manuscript.md --fmt html  -o manuscript.html

# Compile Mermaid diagrams offline to clean SVG
./target/release/hey-ho mermaid diagram.mmd -o diagram.svg --theme sepia

# Audit an exported .docx for OOXML integrity, LaTeX leaks, and parity
./target/release/hey-ho audit manuscript.docx --ref manuscript.md

# Full-text Okapi BM25 search across a Binder project
./target/release/hey-ho search ./my-book "consensus variant"

# Launch the local air-gapped Studio UI (strictly bound to 127.0.0.1)
./target/release/hey-ho serve --port 0
```

## CLI Subcommands

| Command | Description |
| --- | --- |
| `hey-ho init <dir> [--title T]` | Create a new `.heyho` multi-file Binder project (`draft/`, `research/`, `trash/`, `project.json`) |
| `hey-ho build <in> --fmt <fmt> -o <out>` | Export to `docx`, `odt`, `pptx`, `xlsx`, `latex`, `epub`, `scriv`, `html`, or `md` |
| `hey-ho mermaid <in.mmd> -o <out.svg>` | Compile Mermaid (`flowchart`, `sequenceDiagram`, `stateDiagram-v2`, `classDiagram`, `erDiagram`, `pie`) offline to SVG |
| `hey-ho audit <file.docx> [--ref src.md]` | Run OpenXML structural, LaTeX-leak, Booktabs, and parity verification |
| `hey-ho search <project> <query>` | Okapi BM25 full-text search across a Binder project |
| `hey-ho lint <file.md> [--locale gb\|us]` | Flesch/FK readability, passive voice, sentence walls, spelling lock, terminology audit |
| `hey-ho bibtex <file.bib> [--style S]` | Format citations (`apa7`, `nature`, `vancouver`, `ieee`, `chicago`), clean Mendeley exports, detect duplicates |
| `hey-ho backup <project> -o <out.hhbackup.zip>` | Create a SHA-256 tamper-evident backup archive |
| `hey-ho verify-backup <archive.hhbackup.zip>` | Verify archive integrity against embedded SHA-256 manifest |
| `hey-ho install-status [--json]` | Inspect user-space install location, manifest, and offline uninstaller |
| `hey-ho uninstall [--dry-run] [--yes]` | Gracefully remove Hey-Ho binary, marked PATH block, and metadata (preserves documents) |
| `hey-ho serve [--port 0]` | Start the strictly `127.0.0.1`-bound embedded Studio UI & native Rust REST API |

## Security & Air-Gap Guarantees

- **Zero external crates** in core workspace (`std`-only).
- **Zero copyleft** (`MIT OR Apache-2.0` enforced via `deny.toml` and CI).
- **Loopback-only networking**: HTTP server binds strictly to `127.0.0.1`; optional Ollama client rejects all non-loopback hosts and enforces 16 GB RAM-safe local model tiers (`smollm2:1.7b`, `phi4-mini`, `mistral:7b-instruct`).
- **Crash-safe atomic persistence**: same-directory `create_new` temp file + `sync_all` + atomic `rename` + parent-directory `fsync` + exclusive `.heyho.lock`.
- **Hardened archive & filesystem I/O**: `safe_join` symlink/traversal containment + Zip-Slip & Zip-Bomb limits + CRC-32 checks.

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
