# Hey-Ho (`hey-ho`)

[![CI](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/actions/workflows/ci.yml/badge.svg)](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/actions/workflows/ci.yml)
[![Cross-OS Verification](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/actions/workflows/ci-cross-os.yml/badge.svg)](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/actions/workflows/ci-cross-os.yml)
[![CodeQL Advanced](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/actions/workflows/codeql.yml/badge.svg)](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/actions/workflows/codeql.yml)
[![Latest Release](https://img.shields.io/github/v/release/Yonatan-Ariel-Wolberg/hey-ho?sort=semver)](https://github.com/Yonatan-Ariel-Wolberg/hey-ho/releases/latest)

**Hey-Ho** is a proprietary (**Copyright © 2026 Yonatan Ariel Wolberg — All Rights Reserved**), offline-first, strictly rootless multi-format writing, publishing, computation, diagramming, and auditing suite written in pure Rust.

All four core workspace crates (**`heyho-core`**, **`heyho-formats`**, **`heyho-engines`**, **`heyho-cli`**) compile **100% offline with zero external `crates.io` dependencies** — built exclusively on the Rust Standard Library (`std`).

---

## Verified Release Baseline

| Metric | Live Verified Value |
| --- | --- |
| **Version & License** | `v1.0.3` · **Proprietary — All Rights Reserved** (`Copyright © 2026 Yonatan Ariel Wolberg`; `deny.toml` enforces zero copyleft deps) |
| **Core External Crates** | **`0`** external `crates.io` dependencies across all 4 core crates (`std`-only, `#![forbid(unsafe_code)]`) |
| **Release Binary Size** | Stripped LTO single-binary CLI + embedded Studio server + standalone Tauri v2 desktop builds |
| **Offline Test Suite** | **`356 / 356 PASS`**, **`0`** compiler warnings (`99` core · `98` formats · `132` engines · `27` cli) |
| **Proprietary Modules** | **`37`** integrated modules across 6 categories (32 unified suite + 5 `hey-ho` exclusives) |
| **CLI & Local API** | **`44`** CLI subcommands · **`53`** loopback HTTP `/api/*` route groups · **`20`** optional Tauri v2 IPC commands |
| **Offline AI (`LocalMuse`)** | **`66`** always-on auto-routed skills across **`11`** suites (Suites A–K) + jailed `<project>/ai_skills/*.md` |
| **Templates (`FormCast`)** | **`50`** commercially-safe templates across **`6`** categories + CSV/TSV/JSON Mail Merge |
| **Typography & Symbols** | **`535`** symbols across **`15`** categories (incl. Hebrew `32`, Niqqud `76`, Rashi `27`) + **`26`** SIL OFL / alias fonts (incl. `Noto Rashi Hebrew`) + **`40`** code syntax languages |
| **Visuals (`FlowSketch` / `VectorPlot`)** | **20+** scientific chart families + 3D, offline Geo, Datashader/Hexbin, Force Networks, GRCh38 Circos, Polar, Ternary, Broken Axes, PGFPlots & Zero-CDN HTML5 with universal 4-pillar pipeline (`symlog`/`logit`/`datetime`, overlays, `inset_zoom`, geometric hatches, ARIA, `transparent: true`) · **`9`** SmartArt layouts · **`7`** physical media presets (Business Card → ISO A0 Poster) |
| **Overleaf ↔ Word Parity (`Typeset Studio`)** | Exact Overleaf A4 geometry (`\geometry`) & `\onehalfspacing`, recursive `\@input` `.aux` labels, `\captionsetup`-safe Booktabs/landscape tables + provenance footnotes, zero-reset Microsoft Word LOF/LOT via live bookmark-anchored `PAGEREF`, and canonical 13-part doctoral splits (front matter, chapters, consolidated references, appendices) |
| **Network & Privilege Posture** | **Zero cloud telemetry · Zero external CDNs · Strictly `127.0.0.1` loopback · Strictly rootless (`enforce_rootless_unprivileged()`)** |

---

## Workspace Architecture

```text
hey-ho/
├── Cargo.toml                           # 4-crate pure-Rust std-only workspace (Proprietary — All Rights Reserved)
├── crates/
│   ├── heyho-core/     (23 files · 80 tests)  # SafeLedger atomic I/O & WAL, .heyho.lock, CipherGate
│   │                                          # (600k PBKDF2 + RFC 5869 HKDF-SHA256 v2), ProofSeal,
│   │                                          # ShieldScan, RelaySync, QuillBinder, BM25, CastBook,
│   │                                          # FractalPlan, ArcBoard, ProsePulse, NexusGraph, MemoDeck, TrackBoard
│   ├── heyho-formats/  (22 files · 67 tests)  # PolyMorph 19-in/10-out interchange, Folio Canvas (.docx/.odt/.rtf/.doc),
│   │                                          # Typeset Studio (read-only multi-file .tex/.zip), bidirectional
│   │                                          # multiline <m:eqArr> OMML, PageLens PDF Toolkit + Zero-TeX PDF 1.4,
│   │                                          # PressForge EPUB 3 & print covers, SlideCraft, SceneScript, FormCast (50)
│   ├── heyho-engines/  (24 files · 86 tests)  # LocalMuse (66 skills / 11 suites / 16 GB Turbo-Eco q8_0),
│   │                                          # VectorPlot (Business Card -> ISO A0), FlowSketch (9 SmartArt + Mermaid),
│   │                                          # StatLens, DataLoom, GridCalc, LabBench, QueryForge, TabulaPress,
│   │                                          # MetricBoard, CiteVault, LexiGuard, ChronoDiff, 535-symbol Typography
│   └── heyho-cli/      ( 2 files · 13 tests)  # `hey-ho` binary (44 subcommands) + hardened 127.0.0.1 Studio server
├── src-tauri/          (optional desktop)     # Optional MIT/Apache-2.0 Tauri v2 shell (excluded from offline workspace)
├── install*.sh / .ps1 & uninstall*.sh / .ps1  # 8 strictly rootless user-space installers, uninstallers & RigCheck wizards
└── docs/                                      # Exhaustive documentation suite + Cryptographic Security Spec
```

---

## Strictly Rootless Install & Uninstall (Zero `sudo`, Zero Admin)

Hey-Ho installs **100% in user-space**. It **never requests root privileges or Windows UAC Admin elevation**, never touches OS system directories, writes an exact `install-manifest.json`, bundles an offline uninstaller, and **never modifies or deletes your documents or projects** on uninstall. At runtime, `enforce_rootless_unprivileged()` actively refuses execution under elevated/root/Administrator accounts.

### Linux & macOS (User-Space `~/.local`)

```bash
# Option A — Guided interactive RigCheck Setup Wizard (checks disk/arch/toolchain, previews every step)
./install-wizard.sh --local . --dry-run    # preview first without writing
./install-wizard.sh --local .              # air-gapped offline wizard install

# Option B — Scripted user-space installer (zero elevation)
./install.sh --local . --dry-run           # preview files and marked PATH block
./install.sh --local . --desktop-entry     # install ~/.local/bin/hey-ho + launcher

# Verify installation and inspect zero-sudo companion tool recipes
hey-ho install-status
hey-ho doctor --guide

# Clean, graceful uninstall (strips ONLY Hey-Ho's marked PATH block & binary; preserves all documents)
./uninstall-wizard.sh --dry-run            # interactive RigCheck uninstall preview
./uninstall-wizard.sh                      # guided removal (optional --purge-config)
# Or non-interactively via bundled offline uninstaller / binary:
hey-ho-uninstall --dry-run
hey-ho uninstall --yes
```

### Windows 10 / 11 (Per-User `%LOCALAPPDATA%\Programs\hey-ho`, Zero UAC)

```powershell
# Option A — Guided interactive RigCheck Setup Wizard (per-user HKCU only)
.\install-wizard.ps1 -LocalRepo . -DryRun
.\install-wizard.ps1 -LocalRepo .

# Option B — Scripted per-user installer (registers Settings -> Apps -> Installed Apps -> Hey-Ho -> Uninstall)
.\install.ps1 -LocalRepo . -DryRun
.\install.ps1 -LocalRepo . -StartMenuShortcut

# Clean, graceful uninstall (Option A: Windows Settings -> Installed Apps -> Hey-Ho -> Uninstall)
# Clean, graceful uninstall (Option B: RigCheck Uninstall Wizard or bundled script)
.\uninstall-wizard.ps1 -DryRun
.\uninstall-wizard.ps1 -Yes
& "$env:LOCALAPPDATA\Programs\hey-ho\uninstall.ps1" -Yes -PurgeConfig
```

> **Building from source offline:** `cargo test --workspace --offline && cargo build --release --offline --bin hey-ho` compiles the entire `5.31 MiB` binary with zero internet access.

---

## Quick Start (100% Offline)

```bash
# 1. Initialize a QuillBinder multi-file manuscript project
hey-ho init ./my-book --title "Doctoral Manuscript"

# 2. PolyMorph: convert Markdown, legacy .doc/.dot, .docx, .odt, .tex, .epub, .pdf, .csv, .ipynb, etc.
hey-ho build manuscript.md --fmt docx  -o manuscript.docx
hey-ho build manuscript.md --fmt latex -o manuscript.tex
hey-ho build manuscript.md --fmt epub  -o book.epub
hey-ho convert legacy_draft.doc        -o modernized.docx

# 3. Typeset Studio: strictly read-only multi-file LaTeX -> full & split .docx (+ optional PDF)
hey-ho thesis ./overleaf_project --out-dir ./build_out --docx --split-docx

# 4. PageLens: Zero-TeX native %PDF-1.4 generation + PDF merge, split, annotate, stamp & blind-review scrub
hey-ho pdf native manuscript.md -o manuscript.pdf --title "My Report"
hey-ho pdf merge cover.pdf manuscript.pdf -o combined.pdf
hey-ho pdf scrub combined.pdf -o anonymized_submission.pdf

# 5. FlowSketch & VectorPlot: 9 SmartArt layouts + multi-scale Business Card -> ISO A0 Poster scaling
hey-ho smartart chevron_process outline.md -o flow.svg --palette okabe_ito --medium a0_poster --bleed
hey-ho vector-scale flow.svg -o card.svg --medium business_card --bleed
hey-ho dpi-check figure.png 160 110 a4_thesis --json

# 6. FormCast: list & render 50 templates + batch CSV/TSV/JSON Mail Merge
hey-ho templates list
hey-ho templates mail-merge letter.md --data recipients.csv --out-dir ./letters --fmt docx

# 7. LocalMuse: 66 auto-routed offline AI skills (16 GB RAM Turbo-Eco q8_0 / mistral.rs / Ollama / Zero-LLM)
hey-ho ai-skills list
hey-ho ai-skills auto "audit readability and citations" --file manuscript.md --backend auto

# 8. CipherGate, ProofSeal, ShieldScan & RigCheck
hey-ho gate enable --root ./my-book --password-stdin --hint "passphrase hint"
hey-ho provenance seal proofseal.json --input manuscript.md --output manuscript.docx
hey-ho privacy ./my-book --json
hey-ho doctor --root ./my-book --fix

# 9. Launch the air-gapped embedded Studio UI (strictly 127.0.0.1 loopback)
hey-ho serve --port 0 --root ./my-book
```

---

## Complete 37-Module Suite Overview

| Category | Locked Proprietary Modules |
| --- | --- |
| **Core Writing & Publishing (8)** | **MarkWeave** (`.md`/`.txt`/CriticMarkup) · **Folio Canvas** (`.docx`/`.odt`/`.rtf`/`.doc` + `<m:eqArr>` OMML) · **Typeset Studio** (multi-file `.tex`/`.zip`) · **QuillBinder** (`.heyho`/`.scriv` binder & BM25) · **SlideCraft** (`.pptx`/Beamer/HTML/pacing) · **PressForge** (EPUB 3 audit, Zero-TeX PDF, print cover SVG) · **SceneScript** (`.fountain` screenplays) · **FormCast** (50 templates + Mail Merge) |
| **Long-Form Narrative & Fiction (4)** | **ArcBoard** (multi-track timeline & continuity) · **FractalPlan** (10-step iterative narrative design) · **CastBook** (`.yw7` story bible & scenes) · **ProsePulse** (readability, pacing & streaks) |
| **Data, Computation & Visuals (9)** | **GridCalc** (`.xlsx`/`.csv` formulas, pivots & budgets) · **LabBench** (NativeRust + gated Python/R `.ipynb`) · **QueryForge** (read-only `.sqlite`) · **DataLoom** (12-step SHA-256 ETL) · **StatLens** (statistics + Simplex/ODE/LA math) · **VectorPlot** (multi-panel SVG + 7 physical media) · **FlowSketch** (7 diagrams + Mermaid + 9 SmartArt) · **TabulaPress** (Booktabs/OOXML tables) · **MetricBoard** (offline KPI dashboards) |
| **Research, Language & AI (4)** | **CiteVault** (`.bib`/`.ris`/CSL-JSON/SQLite + 7 styles) · **PageLens** (`%PDF-1.4` toolkit, annotations & native PDF) · **LexiGuard** (UK/US spell/grammar/readability) · **LocalMuse** (66 skills / 11 suites / 16 GB Turbo-Eco `q8_0` / Zero-LLM) |
| **Ops, Sync & Security (7)** | **Atlas Explorer** (jailed workspace tree) · **RelaySync** (3-way merge, `.hhreview`, LAN PIN pairing) · **ChronoDiff** (Myers diff, snapshots & local Git) · **CipherGate** (600k PBKDF2 + HKDF-SHA256 v2 vault & lock) · **SafeLedger** (WAL crash recovery & atomic writes) · **ShieldScan** (phishing & redacted privacy scan) · **RigCheck** (`doctor`, `--guide` & setup/uninstall wizards) |
| **`hey-ho` Exclusives (5)** | **NexusGraph** (`[[wikilinks]]` & SVG graph) · **MemoDeck** (SM-2 flashcards `.tsv`/`.apkg`) · **PolyMorph** (19-in → 10-out universal converter) · **ProofSeal** (hash-chained SHA-256 build receipts) · **TrackBoard** (Kanban, WIP & Gantt SVG) |

---

## Documentation Suite

| Document | Scope & Audience |
| --- | --- |
| [**`docs/ARCHITECTURE.md`**](docs/ARCHITECTURE.md) | 4-crate pure-Rust `std` workspace topology, IR & `PolyMorph` pipeline, bidirectional `<m:eqArr>` OMML, `PageLens` PDF 1.4 engine, `LocalMuse` Turbo-Eco architecture, `SafeLedger` WAL, HTTP server CB-01/CB-10 hardening, and optional `src-tauri` shell. |
| [**`docs/USER_GUIDE.md`**](docs/USER_GUIDE.md) | Step-by-step workflows for rootless installation, authoring, multi-file LaTeX compilation, PDF editing, 50 templates & Mail Merge, Business Card → ISO A0 vector scaling, 535-symbol typography, `LocalMuse` 66 skills, data/stats/citations, and clean uninstallation. |
| [**`docs/MODULES_REFERENCE.md`**](docs/MODULES_REFERENCE.md) | Complete encyclopedia of all **37 locked proprietary modules** plus verbatim reference catalogs: all 11 `LocalMuse` suites (66 skills), all 50 `FormCast` templates, all 15 symbol categories (535 symbols) & 26 fonts, all 9 `FlowSketch` SmartArt layouts, and all 7 `VectorPlot` physical media. |
| [**`docs/CLI_AND_API_REFERENCE.md`**](docs/CLI_AND_API_REFERENCE.md) | Exact syntax, flags, and examples for all **44 CLI subcommands**, all **53 HTTP `/api/*` route groups** (with security headers, status codes & JSON schemas), and all **20 optional Tauri v2 IPC commands**. |
| [**`docs/SECURITY_ROOTLESS_AND_TROUBLESHOOTING.md`**](docs/SECURITY_ROOTLESS_AND_TROUBLESHOOTING.md) | Rootless enforcement (`enforce_rootless_unprivileged()`), all 8 installer/uninstaller scripts, air-gap boundaries, `SafeLedger` WAL recovery, complete **`HH-E001`–`HH-E012`** diagnostic code table, and operational troubleshooting playbooks. |
| [**`docs/CRYPTO_SECURITY_SPEC.md`**](docs/CRYPTO_SECURITY_SPEC.md) | Formal cryptographic specification for `CipherGate` (PBKDF2 600k + RFC 5869 HKDF-SHA256 v2 Encrypt-then-MAC), `ProofSeal`, `RelaySync` LAN PIN pairing, published NIST/RFC test vectors, and threat-model boundaries. |

See also [`SECURITY.md`](SECURITY.md) and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

---

## License

**Proprietary — All Rights Reserved.**

Copyright © 2026 Yonatan Ariel Wolberg. All rights reserved. See [`LICENSE`](LICENSE) for full terms and [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) for optional third-party notices.
