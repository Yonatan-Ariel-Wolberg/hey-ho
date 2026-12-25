# Hey-Ho CLI, Loopback HTTP REST API & Tauri IPC Reference

Complete authoritative reference verified directly against `crates/heyho-cli/src/main.rs` (**44** CLI subcommands), `crates/heyho-cli/src/server.rs` (**53** HTTP route groups), and `src-tauri/src/main.rs` (**20** optional Tauri v2 IPC commands).

Global flags: `-h` / `--help` / `help` (prints usage and exits `0`), `-V` / `--version` (prints version/license banner and exits `0`). Every operational command first enforces `enforce_rootless_unprivileged()`.

---

## Part 1 — CLI Subcommands (All 44 Subcommands)

### 1.1 Studio Server, Project Binder & Universal Conversion

| Subcommand | Exact Syntax & Flags | Module & Behaviour |
| --- | --- | --- |
| `serve` | `hey-ho serve [--port <N> \| -p <N>] [--root <dir>]` | Starts the embedded pure-Rust HTTP/1.1 Studio UI strictly bound to `127.0.0.1` (`--port 0` picks an ephemeral port; `--root` defaults to current working directory and jails **Atlas Explorer**). |
| `init` | `hey-ho init <dir> [--title TITLE]` | **QuillBinder**: initializes a `.heyho` multi-file Binder project (`draft/`, `research/`, `trash/`, `project.json`). |
| `build` | `hey-ho build <input> --fmt <docx\|odt\|pptx\|xlsx\|tex\|epub\|scriv\|html\|pdf\|md> -o <out> [--critic accept\|reject\|track]` | **PolyMorph**: auto-detects any of 19 input formats (or a `.heyho` Binder directory) and builds the requested output format with verify-before-overwrite archive checks. Flags: `-f`/`--fmt`, `-o`/`--output`, `--critic`. |
| `convert` | `hey-ho convert <input> -o <output> [--fmt <fmt>] [--critic accept\|reject\|track]` | **PolyMorph**: infers output format from `<output>` extension (or explicit `-f`/`--fmt`) across all 19 input and 10 output formats (`docx`, `odt`, `pptx`, `xlsx`, `latex`/`tex`, `epub`, `scriv`, `html`/`htm`, `pdf`, `md`/`markdown`). |
| `thesis` | `hey-ho thesis <input-dir-or-zip-or-tex> --out-dir <dir> [--pdf] [--docx] [--split-docx] [--json]` | **Typeset Studio** (backed by `crates/heyho-formats/src/overleaf.rs`): strictly read-only multi-file LaTeX project compiler. Defaults to `--docx --split-docx` if no target flag is specified. Refuses `--out-dir` equal to source directory. Alias: `-o` for `--out-dir`. |
| `search` | `hey-ho search <project_dir> <query> [--limit N]` | **QuillBinder**: offline Okapi BM25 full-text ranked search across a Binder project. |
| `backup` | `hey-ho backup <project_dir> -o <out.hhbackup.zip>` | **SafeLedger**: creates a SHA-256 tamper-evident backup archive (`-o`/`--output`). |
| `verify-backup` | `hey-ho verify-backup <archive.hhbackup.zip>` | **SafeLedger**: validates every entry CRC-32 and embedded SHA-256 manifest digest. |

### 1.2 `PageLens` Pure-Rust PDF Toolkit & `PressForge` Publishing

| Subcommand | Exact Syntax & Flags | Module & Behaviour |
| --- | --- | --- |
| `pdf` | `hey-ho pdf <action> ...` | **PageLens** pure-Rust `%PDF-1.4` engine (fails closed on `/Encrypt` and `> 100 MiB`): |
| ↳ `pdf native` | `hey-ho pdf native <in.md> -o <out.pdf> [--title TITLE]` | Zero-TeX native multi-page `%PDF-1.4` writer with Roman/Arabic `/PageLabels`, Booktabs tables & `/Outlines`. |
| ↳ `pdf info` | `hey-ho pdf info <in.pdf> [--json]` | Inspects page count, MediaBox dimensions, `/Rotate`, metadata, and annotation count. |
| ↳ `pdf merge` | `hey-ho pdf merge <a.pdf> <b.pdf> [...] -o <out.pdf>` | Collision-free indirect-object merge preserving raw & `/FlateDecode` streams. |
| ↳ `pdf split` | `hey-ho pdf split <in.pdf> --pages <1-3,5> -o <out.pdf>` | Extracts 1-indexed page ranges. |
| ↳ `pdf rotate` | `hey-ho pdf rotate <in.pdf> --degrees <90\|180\|270> [--pages <spec>] [--relative] -o <out.pdf>` | Rotates selected (or all) pages (`-d`/`--degrees`, optional `--relative`). |
| ↳ `pdf annotate` | `hey-ho pdf annotate <in.pdf> --page <N> --text <note> [--kind text\|highlight] [--author <name>] -o <out.pdf>` | Adds ISO 32000-1 `/Text` sticky note or `/Highlight` annotation. |
| ↳ `pdf stamp` | `hey-ho pdf stamp <in.pdf> [--watermark <txt>] [--header <txt>] [--footer <txt>] [--page-numbers] -o <out.pdf>` | Overlays diagonal watermark, headers/footers, and `"Page X of Y"` without corrupting streams. |
| ↳ `pdf metadata` | `hey-ho pdf metadata <in.pdf> [--title T] [--author A] [--subject S] [--keywords K] [-o <out.pdf>] [--json]` | Reads or edits `/Info` PDF metadata. |
| ↳ `pdf scrub` | `hey-ho pdf scrub <in.pdf> -o <out.pdf>` | Strips `/Info`, XMP `/Metadata`, `/PieceInfo`, and `/ID` for double-blind review and POPIA hygiene. |
| `epub-audit` | `hey-ho epub-audit <in.epub> [--json]` | **PressForge**: validates EPUB 3.0/3.3 structure, entry-0 uncompressed `mimetype`, OPF spine, and nav XHTML. |
| `print-cover` | `hey-ho print-cover --pages <N> [--stock white\|cream\|color] [--binding paperback\|hardcover] [--width W] [--height H] [--title T] [--author A] [--svg-out <out.svg>]` | **PressForge**: calculates exact print spine/bleed/trim/barcode geometry and emits a publication cover guide SVG. |
| `preflight` | `hey-ho preflight spine --pages <N> [--stock ...] [--width W] [--height H]`<br>`hey-ho preflight pdf <in.pdf> [--pdfa-out <out.pdf>]` | **PressForge**: KDP/IngramSpark spine calculator (action `spine` or `kdp`), Type-3 bitmap font inspector, and optional PDF/A-2b conversion. |
| `slides` | `hey-ho slides <in.md> [--fmt pptx\|beamer\|html\|pacing] [-o <out>] [--json]` | **SlideCraft**: builds `.pptx`, Beamer `.tex`, standalone HTML (`html`/`reveal`), or spoken-word pacing breakdown. |
| `screenplay` | `hey-ho screenplay <in.fountain> [--fmt html\|md\|tex\|docx] [-o <out>]` | **SceneScript**: compiles `.fountain` screenplays to HTML, Markdown, LaTeX, or `.docx`. |

### 1.3 `FlowSketch`, `VectorPlot`, `FormCast`, Equations & Typography

| Subcommand | Exact Syntax & Flags | Module & Behaviour |
| --- | --- | --- |
| `smartart` | `hey-ho smartart list`<br>`hey-ho smartart <layout> <outline.md> -o <out.svg> [--palette okabe_ito\|clinical_navy\|academic_sage\|monochrome_print] [--medium <id>] [--bleed] [--json]` | **FlowSketch**: lists or renders all 9 SmartArt layouts, optionally scaled to any of the 7 physical media with 3 mm bleed and optical audit. |
| `mermaid` | `hey-ho mermaid <in.mmd> -o <out.svg> [--theme light\|dark\|sepia]` | **FlowSketch**: offline Mermaid-to-SVG compiler across 6 diagram families (`-o`/`--output`). |
| `vector-scale` | `hey-ho vector-scale <in.svg> -o <out.svg> --medium <business_card\|journal_single\|journal_double\|a4_thesis\|slide_16x9\|a1_poster\|a0_poster> [--bleed] [--json]` | **VectorPlot**: rescales SVG to physical `mm` dimensions with `geometricPrecision`, optional bleed/crop marks, and PostScript-point optical legibility audit. |
| `dpi-check` | `hey-ho dpi-check <img_file> <w_mm> <h_mm> <medium> [--json]` | **VectorPlot**: parses PNG/JPEG/BMP/GIF headers in pure Rust and validates Effective DPI against target medium floors (`>= 300` print, `>= 150` slide/poster). |
| `templates` | `hey-ho templates list [--category <cat>] [--json]`<br>`hey-ho templates render <template_id> [-o <out>] [--var key=val] [--json]`<br>`hey-ho templates mail-merge <tpl> --data <file.csv\|tsv\|json> --out-dir <dir> [--fmt md\|html\|latex\|xml\|docx] [--pattern <pat>] [--strict] [--json]` | **FormCast**: browses and renders all 50 templates across 6 categories and executes context-aware batch Mail Merge. |
| `omml` | `hey-ho omml <latex_or_xml> [--display \| --reverse]` | **Folio Canvas / Typeset Studio**: forward LaTeX → `<m:oMath>` / `<m:oMathPara>` (incl. multiline `<m:eqArr>`) or `--reverse` OMML XML → LaTeX. |
| `typography` | `hey-ho typography` | **LexiGuard**: emits full JSON catalog (26 fonts incl. `Noto Rashi Hebrew`, 19 sizes, 40 syntax languages, 535 symbols across 15 categories incl. Hebrew 32 / Niqqud 76 / Rashi 27). |
| `audit` | `hey-ho audit <file.docx> [--ref <source.md>] [--json]` | **Folio Canvas**: verifies OOXML well-formedness, Booktabs structure, zero LaTeX leaks, and text parity against `--ref`. |

### 1.4 `LocalMuse` Offline AI, Research, Citations, Data & Exclusive Modules

| Subcommand | Exact Syntax & Flags | Module & Behaviour |
| --- | --- | --- |
| `ai-skills` | `hey-ho ai-skills list [--suite <S>] [--root <dir>] [--json]`<br>`hey-ho ai-skills auto <prompt> [--file <doc.md>] [--model smollm2:1.7b-q8_0] [--pin <skill_id>] [--root <project_dir>] [--backend auto\|mistralrs\|ollama\|offline] [--offline] [--json]`<br>`hey-ho ai-skills run <skill_id> <file> [--model smollm2:1.7b-q8_0] [--root <dir>] [--backend ...]` | **LocalMuse**: lists all 66 skills across 11 suites (+ jailed `<project>/ai_skills/*.md`), runs the `<= 450`-token Always-On Auto-Skill Router, or invokes a pinned skill across `mistral.rs` / Ollama loopback / Deterministic Zero-LLM. |
| `lint` | `hey-ho lint <file> [--locale gb\|us] [--max-words 40] [--json]` | **LexiGuard**: Flesch Reading Ease, Flesch-Kincaid Grade, passive voice, sentence walls, UK/US spelling lock, terminology audit. |
| `bibtex` | `hey-ho bibtex <file.bib\|ris> [--style apa7\|nature\|vancouver\|ieee\|chicago\|harvard] [--clean] [--dups]` | **CiteVault**: parses `.bib`/`.ris`, cleans BibTeX exports (`--clean`), detects duplicates (`--dups`), formats bibliography. |
| `csl` | `hey-ho csl <file.bib> [--style apa7]`<br>`hey-ho csl highlights <file.pdf>` | **CiteVault / PageLens**: renders CSL 1.0.2 JSON bundle or extracts PDF highlights & annotations to Markdown. |
| `stats` | `hey-ho stats descriptive <v1,v2,...>`<br>`hey-ho stats ttest <x1,...> <y1,...>`<br>`hey-ho stats mann-whitney <x1,...> <y1,...>`<br>`hey-ho stats fisher <a> <b> <c> <d>`<br>`hey-ho stats clopper-pearson <k> <n> [--confidence 0.95]`<br>`hey-ho stats bh <p1,p2,...>` | **StatLens**: offline exact statistics (strict finite input validation). |
| `etl` | `hey-ho etl <inspect\|run> <in.csv\|tsv\|json> [--pipeline <pipe.json>] [--fmt csv\|tsv\|json] [-o <out>]` | **DataLoom**: schema/preview inspection or 12-step reproducible ETL execution with SHA-256 lineage. |
| `budget` | `hey-ho budget <grant\|tco\|invoices\|cohort> [--fmt json\|md\|csv\|latex] [-o <out>]` | **GridCalc**: exports verified financial/cost templates in JSON, Markdown, CSV, or LaTeX Booktabs. |
| `graph` | `hey-ho graph <notes_dir> [--svg-out <out.svg>] [--json]` | **NexusGraph**: scans `[[wikilinks]]`, backlinks, `#tags`, unlinked mentions, hub notes, and renders SVG knowledge graph. |
| `flashcards` | `hey-ho flashcards <extract\|export-apkg\|export-tsv> <in.md> [-o <out>] [--name <deck>]` | **MemoDeck**: extracts inline Q&A/cloze flashcards and exports `.tsv` or `.apkg`. |
| `kanban` | `hey-ho kanban <inspect\|gantt> <board.md\|json> [--today YYYY-MM-DD] [-o <out.svg>]` | **TrackBoard**: inspects Kanban columns/WIP/deadlines or renders milestone Gantt SVG. |
| `provenance` | `hey-ho provenance <seal\|verify> <ledger.json> [--project P] [--tool T] [--command C] [--input F] [--output F] [--root D] [--no-disk]` | **ProofSeal**: appends or verifies hash-chained SHA-256 build receipts. |

### 1.5 Collaboration, Security, Diagnostics & Lifecycle

| Subcommand | Exact Syntax & Flags | Module & Behaviour |
| --- | --- | --- |
| `collab` | `hey-ho collab merge <base> <ours> <theirs> [-o <out>] [--ours-label L1] [--theirs-label L2] [--json]`<br>`hey-ho collab review-create <base_doc> -o <out.hhreview> --reviewer <name> [--project P] [--comment C] [--pass PW] [--iterations N]`<br>`hey-ho collab review-verify <in.hhreview> [--base <doc>] [--pass PW] [--json]`<br>`hey-ho collab lan-pin [--peer-id ID] [--ip IP] [--ttl 120] [--json]` | **RelaySync / ChronoDiff**: 3-way merge, signed/encrypted `.hhreview` packs, and unbiased 6-digit CSPRNG LAN pairing (loopback / RFC 1918 only). |
| `gate` | `hey-ho gate <status\|enable\|unlock\|passwd\|disable\|seal\|unseal> --root <dir> [--password <pw> \| --password-stdin] [--new-password <pw>] [--hint <h>] [--encrypt-at-rest] [--iterations N] [--out <vault>] [--json]` | **CipherGate**: manages `.heyho-gate.json` 600k PBKDF2 project lock and `.hhvault` sealing/unsealing. |
| `vault` | `hey-ho vault <seal\|unseal> <path> -o <out> --pass <passphrase>` | **CipherGate**: direct `.hhvault` v2 (HKDF-SHA256 Encrypt-then-MAC) archive sealing and unsealing. |
| `phishing-scan` | `hey-ho phishing-scan <path> [--json]` | **ShieldScan**: detects deceptive links, homographs, and `javascript:` URIs (exits non-zero if findings exist). |
| `privacy` | `hey-ho privacy <file_or_dir> [--json]` | **ShieldScan**: read-only pre-export scan for sensitive identifiers, national IDs, secrets & local paths with 100% redaction. |
| `doctor` | `hey-ho doctor [--root <dir>] [--json] [--fix] [--guide]` | **RigCheck / SafeLedger**: inspects rootless policy, WAL journal, orphaned `.heyho.tmp.*`, `.heyho.lock`, and tools; `--fix` rolls back incomplete WAL & clears stale locks; `--guide` prints zero-sudo companion tool recipes. |
| `wizard` | `hey-ho wizard [--uninstall] [--dry-run] [--prefix <dir>] [--purge-config] [--yes\|-y]` | **RigCheck**: interactive CLI setup/uninstall wizard inside the binary. |
| `install-status` | `hey-ho install-status [--prefix <dir>] [--json]` | **RigCheck**: inspects user-space prefix, `install-manifest.json`, and bundled uninstaller. |
| `uninstall` | `hey-ho uninstall [--prefix <dir>] [--dry-run] [--purge-config] [--yes\|-y]` | **RigCheck**: gracefully removes binary, marked RC PATH block, and manifest while preserving all user documents. |
| `i18n` | `hey-ho i18n [en\|es\|fr\|de\|ar\|he]` | **RelaySync**: prints localized UI strings and RTL direction metadata for all 6 locales. |
| `file-assoc` | `hey-ho file-assoc [--bin <path>]` | **RigCheck**: prints OS file-association manifests (`.desktop` MIME / macOS / Windows registry template). |

---

## Part 2 — Loopback HTTP/1.1 REST API (`hey-ho serve`)

### 2.1 Transport Security & Limits (`crates/heyho-cli/src/server.rs`)

- **Bind Address:** Exclusively `127.0.0.1:<port>` (never `0.0.0.0`).
- **Required Headers (CB-01):**
  - `Host`: must exactly match `127.0.0.1:<port>` or `localhost:<port>` (`403 Forbidden` otherwise).
  - `Origin` *(when present)*: must exactly match `http://127.0.0.1:<port>` or `http://localhost:<port>` (`403 Forbidden` otherwise).
  - `X-HeyHo-Token`: mandatory on every `POST`/`PUT`/`DELETE`, validated via constant-time `ct_eq` against the 192-bit OS CSPRNG per-process token injected into `studio.html` as `window.__HEYHO_TOKEN__` (`403 Forbidden` otherwise).
- **Resource & DoS Limits (CB-10):** `MAX_CONCURRENT_CONNECTIONS = 32` (`503`), `SOCKET_IO_TIMEOUT = 5s` (`408`), `MAX_HEADER_BYTES = 64 KiB` (`431`), `MAX_BODY_BYTES = 16 MiB` (`413`), explicit `Content-Length` required (`411`).
- **CipherGate Lock Barrier:** When `.heyho-gate.json` is enabled and the session is locked, **only** `GET /`, `GET /index.html`, `GET /api/health`, `GET /api/gate/status`, and `POST /api/gate/unlock` succeed; every other endpoint returns `423 Locked`.
- **Workspace Jail:** Client-supplied `root` overrides are rejected (`403`); every path resolves via `safe_join` inside `--root` and blocks `.git`, `.heyho-gate.json`, `.heyho.lock`, `.heyho-wal`, symlinks, and hidden dot-paths.

### 2.2 Complete Endpoint Inventory (All 53 Dispatch Route Groups)

#### Studio UI, Health & CipherGate

| Method & Path | Request Parameters / JSON Fields | Key Response Fields / Status |
| --- | --- | --- |
| `GET /` · `GET /index.html` | — | `200 text/html` embedded `studio.html` with injected `window.__HEYHO_TOKEN__`. |
| `GET /api/health` | — | `status`, `version`, `bind` (`"127.0.0.1"`), `port`, `offline` (`true`), `license`, `root_name`, `gate_enabled`, `locked`. |
| `GET /api/gate/status` | — | Gate status JSON + `locked`, `session_unlocked`. |
| `POST /api/gate/enable` | `password`, optional `hint`, `encrypt_at_rest`, `iterations`, `lock_now` | Gate status JSON + `locked`. |
| `POST /api/gate/unlock` | `password` | `200` (`unlocked: true`), `401` (`WrongPassword`), or `429` (`LockedOut` with backoff seconds). |
| `POST /api/gate/lock` | — | `enabled`, `locked`. |
| `POST /api/gate/passwd` | `current_password` (or `password`), `new_password`, optional `hint`, `iterations` | Updated gate status JSON. |
| `POST /api/gate/disable` | `password` (or `current_password`) | `enabled: false`, `locked: false`. |

#### Atlas Explorer (Jailed Workspace File Operations)

| Method & Path | Request Parameters / JSON Fields | Key Response Fields |
| --- | --- | --- |
| `GET /api/tree` · `GET /api/files/tree` | — | `root_name`, nested `entries` (dot-paths excluded). |
| `GET /api/file?path=<rel>` | Query `path` | File metadata & UTF-8 text content inside jail. |
| `POST /api/files/read` | `path` | File metadata & content inside jail. |
| `POST /api/save` · `POST /api/files/write` | `path`, `content` | Crash-safe `SafeLedger` WAL write → `saved`, `path`, `bytes`. |
| `POST /api/mkdir` · `POST /api/files/mkdir` | `path` | `created`, `path`. |
| `POST /api/rename` | `from` (or `old_path`), `to` (or `new_path`) | `renamed`, `from`, `to`. |
| `POST /api/delete` | `path` | WAL-backed file deletion (blocks symlinks & root) → `deleted`, `path`. |
| `POST /api/upload-image` | `filename`, `content_base64` or `svg`, optional `caption`, `short_caption` | Sanitizes SVG/image → `path`, `bytes`, `markdown` embed snippet. |

#### PolyMorph Import / Export & Typeset Studio

| Method & Path | Request JSON Fields | Response Content / Fields |
| --- | --- | --- |
| `POST /api/import` | `path` OR `filename` + (`content` / `content_base64`) | Auto-detected `markdown`, `title`, format metadata. |
| `POST /api/export` | `fmt` (or `format`), `markdown` (or source fields) | Dispatches to `docx`/`odt`/`pptx`/`xlsx`/`epub`/`latex`/`html`/`pdf`. |
| `POST /api/export/docx` | `markdown` (+ optional doc metadata) | Binary OOXML `.docx` (`application/vnd.openxmlformats-officedocument.wordprocessingml.document`). |
| `POST /api/export/odt` | `markdown` | Binary ODF 1.2 `.odt`. |
| `POST /api/export/pptx` | `markdown` | Binary OOXML `.pptx`. |
| `POST /api/export/xlsx` | `csv` / `markdown` | Binary OOXML `.xlsx` (live formulas + freeze panes). |
| `POST /api/export/epub` | `markdown` | Binary EPUB 3.0 `.epub`. |
| `POST /api/export/latex` · `/api/export/tex` | `markdown` | Compiled LaTeX source (`text/plain` / JSON). |
| `POST /api/export/html` | `markdown` | XSS-escaped standalone HTML5. |
| `POST /api/thesis` | `path`, `mode`, optional `out_dir` | Strictly read-only `Typeset Studio` build → `root_name`, `title`, `author`, `parts`, `markdown_preview`, optional `pdf_used_biber`. |

#### Data, Visuals, Citations, Linting, Security & RigCheck

| Method & Path | Request Parameters / JSON Fields | Key Response Fields |
| --- | --- | --- |
| `POST /api/calc` | `csv`, `formula` | **GridCalc** evaluation → `formula`, `value`, `display`. |
| `POST /api/sql` | `path` (or `db_path`), `sql` (or `query`) | **QueryForge** strictly read-only SQLite query → `markdown` table + rows. |
| `POST /api/mermaid` | `source`, optional `theme` (`light`/`dark`/`sepia`) | **FlowSketch** → `svg`. |
| `POST /api/annotate` | Canvas & stencil JSON spec | **VectorPlot** SVG annotator → `svg`. |
| `POST /api/chart` | `csv`, `kind`, optional `title` | **VectorPlot** Okabe-Ito publication chart → `svg`. |
| `POST /api/smartart` | `layout`, `outline`/`markdown`/`bullets`/`nodes`, optional `title`, `subtitle`, `palette`, `medium`, `bleed` | **FlowSketch** SmartArt → `svg`, optional `medium_spec`, `optical_audit`, `include_bleed`. |
| `POST /api/vector/scale` | `svg`, `medium`, optional `bleed` | **VectorPlot** multi-scale physical SVG → `module`, `medium`, `include_bleed`, `spec`, `svg`, `optical_audit`. |
| `POST /api/bib` · `/api/bibtex` · `/api/csl` | `source` (or `bibtex`), optional `style`, `items` | **CiteVault** → `style`, `count`, `items`, `cleaned_bibtex`, `in_text_sample`. |
| `POST /api/lint` | `text`, optional `locale` (`gb`/`us`) | **LexiGuard** readability & prose audit JSON. |
| `POST /api/phishing` | `text` or `path` | **ShieldScan** → `passed`, findings list. |
| `POST /api/privacy` | `text` or `path` | **ShieldScan** 100%-redacted privacy pre-flight report. |
| `GET /api/doctor` | — | **RigCheck** read-only diagnostics JSON (`healthy`, `checks`). |
| `GET /api/doctor/guide` | — | **RigCheck** zero-sudo companion tool guide JSON (`tools`). |
| `GET /api/templates` | Optional query `?id=<template_id>` | **FormCast** 50-template catalog JSON or single rendered template JSON. |
| `POST /api/pdf/info` | `path` OR `content_base64` OR `markdown` (+ optional `title`) | **PageLens** → `module`, `page_count`, `bytes`, `metadata` (`title`, `author`, `subject`, `keywords`, `creator`, `producer`), per-page `width_pt`, `height_pt`, `rotate`, `annotations_count`. |
| `POST /api/collab/merge` | `base`, `ours`, `theirs`, optional `ours_label`, `theirs_label` | **RelaySync / ChronoDiff** 3-way merge result & conflicts. |
| `POST /api/audit` | `markdown` | **Folio Canvas** round-trip `.docx` OpenXML parity audit JSON. |
| `POST /api/omml` | `latex`, optional `display` | Bidirectional `<m:oMath>` / `<m:eqArr>` → `omml`, `roundtrip_latex`. |
| `POST /api/spine` · `/api/preflight/kdp` | `pages`, `stock`/`paper`, optional `trim`, `trim_width_in`, `trim_height_in`, `vendor` | **PressForge** spine width, trim & cover geometry JSON. |
| `POST /api/planning/paradoxes` | `PlanningWorkspace` JSON | **ArcBoard** chronological continuity `paradoxes` list. |
| `GET /api/skills` · `GET /api/ai/skills` | — | **LocalMuse** 11 suites & 66 skills (`count: 66`, `suite_count: 11`, `max_prompt_tokens: 450`, `turbo_eco_quantization: "q8_0"`). |
| `POST /api/skills/route` | `prompt`, optional `manuscript`/`text`, `model`, `pin`/`pinned_skill` | Always-on auto-routing decision, `estimated_ram_gb`, `fits_default_16gb`, `max_prompt_tokens`, `turbo_eco_quantization`. |
| `POST /api/skills/prompt` · `/api/ai/run` | `skill_id`, `manuscript`/`text`, optional `model` | Executes skill → `skill_id`, `skill_number`, `mode`, `model`, `chunk_count`, `output`. |
| `POST /api/skills/guard` | `original`, `revised`, `evidence`/`prose` | Numeric Grounding Auditor → `passed`, `guard`, `critic_patch`. |
| `GET /api/typography` | — | Full 26-font / 40-language / 535-symbol (15 categories) JSON catalog. |
| `GET /api/i18n?locale=<L>` · `POST /api/i18n` | Query or JSON `locale` (`en`/`es`/`fr`/`de`/`ar`/`he`) | Localized UI strings & RTL flag. |

---

## Part 3 — Optional Tauri v2 Native Desktop IPC (`src-tauri/src/main.rs`)

When compiled as a native desktop app (`cd src-tauri && cargo tauri build`), `heyho-desktop` registers **20** native IPC commands over OS WebView IPC under strict offline CSP (`default-src 'self' 'unsafe-inline' blob: data:; connect-src 'self' http://127.0.0.1:*; img-src 'self' data: blob:;`):

`export_docx` · `export_odt` · `export_pptx` · `export_xlsx` · `export_latex` · `export_native_pdf` · `render_mermaid` · `render_smartart_svg` · `scale_vector_for_medium` · `list_offline_skills` · `route_offline_skills` · `list_formcast_templates` · `render_formcast_template` · `get_typography_catalog` · `inspect_pdf_info` · `merge_three_way_text` · `check_rootless_environment` · `lint_document` · `format_bibtex_entries` · `audit_markdown_docx`.
