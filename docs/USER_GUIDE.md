# Hey-Ho User Guide

This guide walks through installing, operating, and uninstalling **`hey-ho`** across Linux, macOS, and Windows 10/11 — 100% offline, strictly rootless, and with zero cloud dependencies.

For complete flag-by-flag syntax and HTTP JSON payloads, see [`CLI_AND_API_REFERENCE.md`](CLI_AND_API_REFERENCE.md). For full module specifications and catalogs, see [`MODULES_REFERENCE.md`](MODULES_REFERENCE.md).

---

## 1. Rootless Installation & First-Time Setup

Hey-Ho installs strictly in **user-space** and **never requests `sudo` or Windows UAC Administrator elevation**. At runtime, `hey-ho` actively refuses privileged root/Administrator sessions (`enforce_rootless_unprivileged()`).

### 1.1 Linux & macOS

#### Interactive Guided Wizard (`RigCheck` — Recommended)
```bash
# Preview every pre-flight check, install path, and marked PATH block (writes zero files)
./install-wizard.sh --local . --dry-run

# Interactive step-by-step setup from a local clone (100% offline)
./install-wizard.sh --local .

# Non-interactive automated user-space install into a custom prefix
./install-wizard.sh --local . --prefix "$HOME/.local" --desktop-entry --non-interactive
```

#### Direct Scripted Installer
```bash
# Preview first
./install.sh --local . --dry-run

# Install into ~/.local/bin/hey-ho (adds a reversible marked PATH block and offline hey-ho-uninstall)
./install.sh --local . --desktop-entry

# Build cleanly from a fresh offline checkout with Cargo
cargo test --workspace --offline
cargo build --release --offline --bin hey-ho
```

### 1.2 Windows 10 / 11 (PowerShell — Per-User `HKCU`, Zero UAC)

```powershell
# Interactive guided RigCheck Setup Wizard (zero UAC elevation)
.\install-wizard.ps1 -LocalRepo . -DryRun
.\install-wizard.ps1 -LocalRepo .

# Scripted per-user install into %LOCALAPPDATA%\Programs\hey-ho
# Registers Windows Settings -> Apps -> Installed Apps -> Hey-Ho -> Uninstall
.\install.ps1 -LocalRepo . -StartMenuShortcut
```

### 1.3 Post-Install Health Check & Optional Companion Tools (`RigCheck`)

```bash
# Verify install prefix, manifest, and offline uninstaller path
hey-ho install-status

# Run offline workspace diagnostics (rootless policy, SafeLedger WAL, .heyho.lock, tools)
hey-ho doctor --root .

# Display zero-sudo / zero-Admin user-space install recipes for optional companion tools
# (pdflatex/TinyTeX, biber, uv/python3, Rscript, mistral.rs, ollama) + pure-Rust fallbacks
hey-ho doctor --guide
```

> **Every core `hey-ho` feature works out of the box without installing any external tool.** `hey-ho doctor --guide` shows optional user-space additions (such as TinyTeX in `~/.TinyTeX` or `mistral.rs` on `127.0.0.1:1234`) alongside the built-in pure-Rust fallback used when each optional tool is absent.

---

## 2. Launching the Air-Gapped Studio UI

```bash
# Launch the embedded pure-Rust web studio bound strictly to 127.0.0.1 (ephemeral port)
hey-ho serve --port 0 --root ./my-project

# Or bind a fixed local loopback port
hey-ho serve --port 8765 --root ./my-project
```

Open the printed `http://127.0.0.1:<port>/` URL in any browser. The interface (`studio.html`) is 100% embedded inside the binary with **zero external CDN links**, **zero remote fonts**, and an automatic per-session CSPRNG CSRF token (`X-HeyHo-Token`). All file operations via **Atlas Explorer** are jailed strictly inside `--root`.

### 2.1 Calm Academic Focus Mode, `+ Tools` Drawer & Grouped CLI Help
- **4-Tab Academic Focus Default:** Both `hey-ho serve` and the offline Web Studio PWA open cleanly to just **4 core workspaces** (*Write · MarkWeave*, *Compile & Parity · Typeset Studio*, *Data & Figures · GridCalc & VectorPlot*, *References · CiteVault*) so the workspace never feels overwhelming.
- **Opt-In `+ Tools ▾` Modules Drawer & `Ctrl+K` Command Palette:** Click **`+ Tools ▾`** beside the tabs (or press `Ctrl+K`) to open any specialist module (*TabulaPress*, *FlowSketch*, *SlideCraft*, *QuillBinder*, *ArcBoard*, *LocalMuse*, *LexiGuard*, *ShieldScan*, *NexusGraph*, *MemoDeck*, *ProofSeal*, *RelaySync*) on demand without switching to Full Suite.
- **4 Workspace Presets:** Switch in one click between **Academic Focus** *(Default · 4 tabs)*, **Zen Writer** *(1 distraction-free tab)*, **Fiction & Script**, and **Full Suite** *(all 37 unique modules)*.
- **Uncluttered CLI Help:** `hey-ho --help` lists the **6 core daily commands** (`thesis`, `build`, `table`, `chart`, `audit`, `serve`) plus `doctor`. Run `hey-ho --help-all` whenever you want the complete catalog of all 56 subcommands across all 37 unique modules.

---

## 3. Core Writing, Multi-Format Publishing & Multi-File LaTeX

### 3.1 `QuillBinder` Multi-File Projects & Full-Text Search
```bash
# Initialize a structured .heyho Binder project (draft/, research/, trash/, project.json)
hey-ho init ./thesis-project --title "PhD Dissertation"

# Rank manuscript files using offline Okapi BM25 full-text search
hey-ho search ./thesis-project "copy number variation" --limit 10

# Create and verify a tamper-evident SHA-256 backup archive
hey-ho backup ./thesis-project -o thesis_2026.hhbackup.zip
hey-ho verify-backup thesis_2026.hhbackup.zip
```

### 3.2 `PolyMorph`, `MarkWeave` & `Folio Canvas` Universal Conversion
`PolyMorph` auto-detects **19 input formats** (`.md`, `.txt`, `.tex`, `.zip`, `.docx`, legacy binary `.doc`/`.dot`, `.odt`, `.scriv`, `.pptx`, `.xlsx`, `.csv`, `.tsv`, `.epub`, `.html`, `.rtf`, `.ipynb`, `.bib`, `.ris`, `.pdf`) and exports to **10 output targets** (`docx`, `odt`, `pptx`, `xlsx`, `tex`, `epub`, `scriv`, `html`, `pdf`, `md`):

```bash
# Build native OOXML .docx (Booktabs tables, landscape breaks, svgBlip, Track Changes)
hey-ho build chapter1.md --fmt docx -o chapter1.docx --critic track

# Accept or reject CriticMarkup edits ({++ins++}, {--del--}, {~~old~>new~~}) on export
hey-ho build chapter1.md --fmt latex -o chapter1.tex --critic accept

# Convert legacy binary .doc/.dot or .odt/.epub/.ipynb/.csv seamlessly
hey-ho convert legacy_protocol.doc -o protocol.docx
hey-ho convert results.csv         -o results.xlsx

# Audit exported .docx for OOXML integrity, Booktabs, LaTeX leaks, and text parity
hey-ho audit chapter1.docx --ref chapter1.md --json
```

### 3.3 `Typeset Studio` — Strictly Read-Only Multi-File LaTeX Compilation
`Typeset Studio` reads an existing multi-file LaTeX directory, `.zip` archive, or `.tex` entrypoint **without modifying a single byte of the source tree**, recursively expands `\input`/`\include` safely, and builds full + per-chapter split `.docx` (plus optional isolated PDF):

```bash
# Generate full manuscript .docx + per-chapter split_docx/ (default when no target flag given)
hey-ho thesis ./my_latex_project --out-dir ./compiled_out

# Explicitly build full .docx, split per-chapter .docx, and isolated PDF (-no-shell-escape)
hey-ho thesis ./my_latex_project.zip --out-dir ./compiled_out --docx --split-docx --pdf --json
```

### 3.4 Bidirectional Multiline `<m:eqArr>` Equations (`Folio Canvas` ↔ `Typeset Studio`)
```bash
# Inline LaTeX -> <m:oMath>
hey-ho omml '\frac{-b \pm \sqrt{b^2 - 4ac}}{2a}'

# Display multiline align -> native <m:oMathPara><m:oMath><m:eqArr> with <m:aln/> anchors
hey-ho omml '\begin{align} E &= mc^2 \tag{1} \\ F &= ma \tag{2} \end{align}' --display

# Reverse OMML XML -> LaTeX round-trip extraction
hey-ho omml '<m:oMath xmlns:m="http://schemas.openxmlformats.org/officeDocument/2006/math">...</m:oMath>' --reverse
```

---

## 4. `PageLens` Pure-Rust PDF Toolkit & Zero-TeX Native PDF 1.4

Generate and manipulate ISO 32000-1 `%PDF-1.4` files completely offline without needing TeX or Ghostscript:

```bash
# 1. Zero-TeX Native %PDF-1.4 directly from Markdown (H1-H4, Booktabs tables, Roman/Arabic /PageLabels, /Outlines)
hey-ho pdf native manuscript.md -o draft.pdf --title "Annual Technical Report"

# 2. Inspect page dimensions, rotations, metadata, and annotations
hey-ho pdf info draft.pdf --json

# 3. Merge multiple PDFs with collision-free indirect object renumbering
hey-ho pdf merge title_page.pdf draft.pdf appendix.pdf -o full_pack.pdf

# 4. Extract specific 1-indexed page ranges
hey-ho pdf split full_pack.pdf --pages 1-3,7,10-12 -o excerpt.pdf

# 5. Rotate selected pages (absolute or --relative)
hey-ho pdf rotate excerpt.pdf --pages 2 --degrees 90 -o rotated.pdf

# 6. Add /Text sticky notes or /Highlight markup annotations
hey-ho pdf annotate rotated.pdf --page 1 --kind text --text "Verify Table 2 denominator" -o annotated.pdf
hey-ho pdf annotate rotated.pdf --page 1 --kind highlight --text "Key empirical finding" -o highlighted.pdf

# 7. Overlay diagonal watermarks, headers, footers, and "Page X of Y" numbers
hey-ho pdf stamp draft.pdf --watermark "CONFIDENTIAL DRAFT" --header "Division Review" --page-numbers -o stamped.pdf

# 8. Edit /Info metadata or scrub ALL /Info, XMP /Metadata, /PieceInfo & /ID for double-blind review / POPIA
hey-ho pdf metadata draft.pdf --title "Manuscript" --author "Author" --subject "Genomics" -o tagged.pdf
hey-ho pdf scrub tagged.pdf -o blind_review.pdf

# 9. Extract PDF annotations to Markdown & run PDF/A-2b / Type-3 font preflight
hey-ho csl highlights annotated.pdf
hey-ho preflight pdf draft.pdf --pdfa-out archival_pdfa2b.pdf
```

---

## 5. `FormCast` 50 Templates & Context-Aware Mail Merge

`FormCast` includes **50 commercially-safe templates** across 6 categories (`AcademicAndThesis` 18, `BusinessAndFinance` 10, `FictionAndNarrative` 9, `CareerAndPersonal` 5, `TechnicalAndSoftware` 4, `Publishing` 4):

```bash
# List all 50 templates or filter by category
hey-ho templates list
hey-ho templates list --category academic --json

# Render a template with custom {{variable}} substitutions
hey-ho templates render phd-dissertation -o outline.md --var title="My Thesis" --var author="J. Smith"

# Batch Mail Merge from CSV, TSV, or JSON with context-aware escaping (md, html, latex, xml, docx)
hey-ho templates mail-merge invite_template.md \
  --data attendees.csv \
  --out-dir ./merged_invites \
  --fmt docx \
  --pattern "invite_{{id}}.docx" \
  --strict --json
```

---

## 6. `FlowSketch` & `VectorPlot` Multi-Scale Visuals (Business Card → ISO A0 Poster)

### 6.1 Offline Diagrams & 9 SmartArt Layouts (`FlowSketch`)
```bash
# Compile Mermaid (.mmd) offline to crisp SVG (light | dark | sepia)
hey-ho mermaid pipeline.mmd -o pipeline.svg --theme sepia

# List all 9 SmartArt layouts & 4 publication palettes
hey-ho smartart list

# Render SmartArt directly scaled to an ISO A0 conference poster with 3 mm print bleed & crop marks
hey-ho smartart chevron_process outline.md -o poster_flow.svg \
  --palette okabe_ito --medium a0_poster --bleed
```

### 6.2 Multi-Scale Physical Medium Scaling & Raster DPI Preflight (`VectorPlot`)
Scale any vector figure seamlessly across all **7 physical media** (`business_card`, `journal_single`, `journal_double`, `a4_thesis`, `slide_16x9`, `a1_poster`, `a0_poster`) and run optical typography/stroke-floor plus Effective-DPI checks:

```bash
# Scale SVG to an 85 x 55 mm Business Card with 3 mm bleed and audit optical legibility
hey-ho vector-scale diagram.svg -o card.svg --medium business_card --bleed --json

# Scale SVG to an 841 x 1,189 mm ISO A0 Conference Poster
hey-ho vector-scale diagram.svg -o poster_a0.svg --medium a0_poster --bleed --json

# Check Effective DPI of a PNG/JPEG/BMP/GIF placed at 160 x 110 mm on an A4 Thesis Plate (requires >=300 DPI)
hey-ho dpi-check microscopy.png 160 110 a4_thesis --json
```

---

## 7. Typography, 535 Symbols (Hebrew/Niqqud/Rashi) & Multilingual UI

```bash
# Dump the complete JSON catalog: 26 SIL OFL / system-alias fonts (incl. Noto Rashi Hebrew),
# 19 standard font sizes (8-72 pt), 40 syntax languages, and 535 symbols across 15 categories
# (including Hebrew Letters 32, Niqqud Vowelisation 76, and Hebrew Rashi Script 27)
hey-ho typography

# Inspect localized UI strings & RTL metadata (en, es, fr, de, ar, he)
hey-ho i18n he
```

In the Studio UI (**MarkWeave**, **Folio Canvas**, **Typeset Studio**), open the Typography & Symbol Picker to insert any of the 535 Unicode/LaTeX symbols, select `Noto Rashi Hebrew` / `Noto Serif Hebrew` / `Frank Ruhl Libre` for RTL Hebrew & Rashi script typesetting, or pick any of the 40 code-block languages (standardized at `10.0 pt` monospace, `1.15` line height).

---

## 8. `LocalMuse` Offline 16 GB RAM Turbo-Eco AI Assistant

`LocalMuse` bundles **66 always-on auto-routed skills across 11 suites (Suites A–K)** and automatically selects the best local runtime:

1. **Rust `mistral.rs` (`http://127.0.0.1:1234`, `--isq q8_0`)** — preferred Turbo-Eco backend when running locally.
2. **Loopback Ollama (`http://127.0.0.1:11434`)** — applies `OLLAMA_FLASH_ATTENTION=1`, `OLLAMA_KV_CACHE_TYPE=q8_0`, `OLLAMA_MAX_LOADED_MODELS=1`, `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_KEEP_ALIVE=3m`, physical-core thread caps (`2..=6`), and adaptive `num_ctx` (`4096`/`8192`/`16384`). Approved 16 GB RAM-safe tiers: `smollm2:1.7b` (~2 GB), `phi4-mini` (~4 GB), `mistral:7b-instruct` (~6 GB).
3. **Deterministic Zero-LLM Mode** — 100% pure-Rust offline analyzer when no model server is running (`--backend offline`).

```bash
# List all 11 suites and 66 built-in skills (plus custom skills in <project>/ai_skills/*.md)
hey-ho ai-skills list
hey-ho ai-skills list --suite "Suite D" --json

# Always-On Auto-Router (keeps combined system prompt strictly <= 450 tokens)
hey-ho ai-skills auto "check statistical rigour and table captions" \
  --file chapter4.md --root ./my-project --backend auto

# Pin a specific skill ID (or custom skill from ./my-project/ai_skills/my_rubric.md)
hey-ho ai-skills run reviewer2_critique chapter4.md --model phi4-mini --root ./my-project
```

### Adding Custom Project-Jailed Skills
Place Markdown files (up to `64 KiB` each, max `128` files, zero symlinks) inside `<project_root>/ai_skills/*.md`. `LocalMuse` loads them read-only through `safe_join` and integrates them directly into the Auto-Skill Router.

### Interactive Project-Jailed Editing Safety
Even when granted `project_jailed_interactive()` access inside the Studio UI, `LocalMuse` can **never** execute shell commands, access files outside `<project_root>`, reach the internet, or request elevated privileges — and every edit requires automatic pre-edit snapshot undo plus Numeric Grounding auditing.

---

## 9. Research Data, Statistics, Citations, Narrative & PKM Workflows

```bash
# LexiGuard: readability, passive voice, sentence walls, UK/US spelling lock
hey-ho lint manuscript.md --locale gb --max-words 40 --json

# CiteVault: clean BibTeX/RIS exports, find duplicates, format in 7 CSL styles
hey-ho bibtex refs.bib --style harvard --clean --dups
hey-ho csl refs.bib --style apa7

# StatLens: exact offline statistics (rejects NaN/Inf)
hey-ho stats descriptive 12.4,14.1,13.8,15.2,11.9
hey-ho stats ttest 10.1,10.4,9.8 12.2,12.5,11.9
hey-ho stats fisher 18 4 6 22
hey-ho stats clopper-pearson 42 50 --confidence 0.95
hey-ho stats bh 0.001,0.02,0.04,0.25

# DataLoom: inspect CSV/TSV/JSON or execute reproducible 12-step ETL recipes with SHA-256 lineage
hey-ho etl inspect cohort.csv
hey-ho etl run cohort.csv --pipeline clean_recipe.json --fmt csv -o clean_cohort.csv

# GridCalc Financial Templates (grant | tco | invoices | cohort)
hey-ho budget grant --fmt latex -o budget_table.tex

# SlideCraft (pptx | beamer | html | pacing) & SceneScript (.fountain -> html | md | tex | docx)
hey-ho slides talk.md --fmt pacing
hey-ho slides talk.md --fmt beamer -o talk_beamer.tex
hey-ho screenplay pilot.fountain --fmt docx -o pilot.docx

# PressForge: EPUB 3.0/3.3 structural audit & paperback/hardcover cover SVG calculator
hey-ho epub-audit book.epub --json
hey-ho print-cover --pages 320 --stock cream --binding paperback --svg-out cover_guide.svg

# Exclusive hey-ho Modules: NexusGraph, MemoDeck, TrackBoard & ProofSeal
hey-ho graph ./notes --svg-out knowledge_graph.svg
hey-ho flashcards export-apkg study_notes.md -o deck.apkg --name "Exam Deck"
hey-ho kanban gantt project_board.md --today 2026-12-24 -o roadmap.svg
hey-ho provenance seal proofseal.json --project Thesis --input ch1.md --output ch1.docx
hey-ho provenance verify proofseal.json
```

---

## 10. Zero-Cloud Collaboration (`RelaySync` / `ChronoDiff`) & Security (`CipherGate` / `ShieldScan`)

```bash
# Three-way labeled merge
hey-ho collab merge base.md ours.md theirs.md -o merged.md --ours-label Author --theirs-label Supervisor

# Create & verify tamper-evident (optionally CipherGate v2 encrypted) .hhreview packs
hey-ho collab review-create ch1.md -o ch1.hhreview --reviewer "Prof. Reviewer" --comment "Clarify Fig 2" --pass "ReviewSecret-2026!"
hey-ho collab review-verify ch1.hhreview --base ch1.md --pass "ReviewSecret-2026!"

# Generate a 6-digit unbiased CSPRNG LAN pairing session (strictly RFC 1918 / loopback)
hey-ho collab lan-pin --ttl 120 --json

# CipherGate: enable 600k PBKDF2 project password gate & seal encrypted .hhvault v2 archives
printf '%s\n' "My-Strong-Passphrase-2026!" | hey-ho gate enable --root ./my-book --password-stdin --hint "thesis phrase"
hey-ho vault seal ./my-book -o my-book.hhvault --pass "My-Strong-Passphrase-2026!"
hey-ho vault unseal my-book.hhvault -o ./restored --pass "My-Strong-Passphrase-2026!"

# ShieldScan: anti-phishing / deceptive-link check & 100%-redacted privacy pre-flight
hey-ho phishing-scan ./my-book --json
hey-ho privacy ./my-book --json
```

---

## 11. Graceful Uninstallation (Zero Document Risk)

Uninstalling removes **only** Hey-Ho's binary, install manifest, optional launcher, and marked shell PATH block (`# >>> hey-ho initialize >>>` … `# <<< hey-ho initialize <<<`) or per-user `HKCU` registry entry. **Your manuscripts, `.heyho` projects, and `.hhvault` archives are never touched.**

- **Linux / macOS:** Run `./uninstall-wizard.sh --dry-run` (interactive preview) or `hey-ho-uninstall` / `hey-ho uninstall --yes`. Add `--purge-config` only if you also want to clear `~/.config/hey-ho` and `~/.cache/hey-ho`.
- **Windows 10 / 11:** Open **Settings → Apps → Installed Apps → Hey-Ho → Uninstall**, or run `.\uninstall-wizard.ps1 -DryRun` / `.\uninstall-wizard.ps1 -Yes` (add `-PurgeConfig` to clear `%APPDATA%\hey-ho` and `%LOCALAPPDATA%\hey-ho`).
