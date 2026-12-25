# Hey-Ho Modules Reference (All 37 Proprietary Modules & Built-In Catalogs)

`hey-ho` ships **37 integrated proprietary modules** (32 unified writing/data/research/security modules + 5 `hey-ho` exclusive flagship modules) implemented in pure Rust `std` with zero external `crates.io` dependencies. File extensions (`.docx`, `.tex`, `.scriv`, `.yw7`, `.pptx`, `.xlsx`, `.bib`, `.ris`, `.pdf`, `.doc`/`.dot`, `.ipynb`, `.sqlite`, `.epub`, `.fountain`) appear strictly as format interoperability notes.

---

## 1. Core Writing & Publishing (8 Modules)

| # | Module | Backing Source(s) | Format Interoperability | Key Capabilities & Entrypoints |
| -: | --- | --- | --- | --- |
| 1 | **MarkWeave** | `heyho-formats/src/markdown.rs`, `html.rs` | `.md`, `.markdown`, `.txt`, `.html` | Markdown & plain-text authoring, YAML frontmatter, GFM tables, section directives, CriticMarkup (`{++ins++}`, `{--del--}`, `{~~old~>new~~}`, `{>>note<<}`), XSS-escaped HTML5 export, live Studio preview. CLI: `build`, `convert`, `serve`. |
| 2 | **Folio Canvas** | `heyho-formats/src/docx.rs`, `odt.rs`, `omml.rs`, `audit.rs`, `ole2.rs` | `.docx`, `.dotx`, `.odt`, `.ott`, `.rtf`, legacy `.doc`/`.dot` | Native ECMA-376 `.docx` & OASIS ODF 1.2 `.odt` round-trip, Booktabs DXA tables (`<w:tblHeader/>`, `<w:cantSplit/>`), Portrait ↔ Landscape `<w:sectPr>` breaks, Roman/Arabic `<w:pgNumType>` + `<w:titlePg/>`, jailed `<asvg:svgBlip>` vector figures, `TC \f T`/`TC \f F` LOT/LOF fields, Track Changes (`<w:ins>`/`<w:del>`), comments, bidirectional multiline `<m:eqArr>` OMML equations, OpenXML Parity Auditor, pure-Rust MS-CFB OLE2 `.doc`/`.dot` reader. CLI: `build`, `convert`, `audit`, `omml`. API: `/api/export/docx`, `/api/export/odt`, `/api/audit`, `/api/omml`. |
| 3 | **Typeset Studio** | `heyho-formats/src/overleaf.rs`, `latex.rs`, `omml.rs` | `.tex`, `.ltx`, `.zip` (multi-file LaTeX bundles) | Strictly read-only multi-file LaTeX compiler: recursive `\input`/`\include` via `safe_join` with DoS & anti-billion-laughs macro caps (`MAX_INCLUDE_DEPTH=32`, `MAX_INCLUDE_FILES=256`, `MAX_MACRO_EXPANSIONS=5,000`, `MAX_EXPANDED_BYTES=8 MiB`); splits projects into Front Matter / Chapters / Consolidated References / Appendices; emits full & per-chapter `.docx` plus optional isolated `-no-shell-escape` `pdflatex`+`biber` PDF. CLI: `thesis`, `build --fmt tex`. API: `/api/thesis`, `/api/export/latex`. |
| 4 | **QuillBinder** | `heyho-core/src/binder.rs`, `search.rs`; `heyho-formats/src/scrivener.rs` | `.heyho` (`project.json`), `.scriv` (`.scrivx` + RTF) | Hierarchical multi-file Draft / Research / Trash binder, Scrivenings composite compiler, metadata/tags/word-targets, corkboard cards, Okapi BM25 full-text search, hardened `.scriv` RTF ↔ Markdown import/export. CLI: `init`, `search`, `build --fmt scriv`. |
| 5 | **SlideCraft** | `heyho-formats/src/pptx.rs`, `fountain_quarto.rs` | `.pptx`, `.potx`, Beamer `.tex`, Reveal HTML, `.qmd` | Presentation slide compiler supporting `---` slide splits, speaker notes (`notesSlide*.xml`), native `<a:tbl>` tables, vector visuals, Beamer `.tex` & standalone HTML deck export, and spoken-word pacing calculation. CLI: `slides`, `build --fmt pptx`. API: `/api/export/pptx`. |
| 6 | **PressForge** | `heyho-formats/src/epub.rs`, `epub_audit.rs`, `preflight.rs`, `pdf_native.rs` | `.epub` (3.0/3.3), `.pdf` (`%PDF-1.4`, PDF/A-2b) | Reflowable EPUB 3 exporter/importer & standards validator (`epub-audit`), Zero-TeX native `%PDF-1.4` writer, Type-3 bitmap font & PDF/A-2b preflight, paperback/hardcover spine/bleed/trim/barcode geometry calculator & publication SVG cover print guide (`print-cover`). CLI: `epub-audit`, `print-cover`, `preflight`, `build --fmt epub`. API: `/api/export/epub`, `/api/spine`, `/api/preflight/kdp`. |
| 7 | **SceneScript** | `heyho-formats/src/fountain_quarto.rs` | `.fountain` → `.html`, `.md`, `.tex`, `.docx` | Full Fountain screenplay parser & beat/element breakdown (scene headings, scene numbers, action, characters, parentheticals, dialogue, transitions) exporting to HTML, Markdown, LaTeX, or `.docx`. CLI: `screenplay`. |
| 8 | **FormCast** | `heyho-formats/src/templates.rs` | `.csv`, `.tsv`, `.json` → `.md`, `.html`, `.tex`, `.xml`, `.docx` | **50** commercially-safe built-in templates across **6** categories plus context-aware batch Mail Merge (`{{var}}` escaping matched to target format). CLI: `templates <list\|render\|mail-merge>`. API: `GET /api/templates`. |

---

## 2. Long-Form Narrative & Fiction (4 Modules)

| # | Module | Backing Source(s) | Format Interoperability | Key Capabilities & Entrypoints |
| -: | --- | --- | --- | --- |
| 9 | **ArcBoard** | `heyho-core/src/snowflake.rs`, `planning.rs` | `.json`, `.svg` | Multi-track plot timeline, act markers, character/subplot swimlanes, beat cards, chronological paradox & continuity issue detector, standalone SVG timeline export (`render_arcboard_svg`). API: `POST /api/planning/paradoxes`. |
| 10 | **FractalPlan** | `heyho-core/src/snowflake.rs` | `.json`, `.md` | Guided 10-step iterative narrative design from one-sentence premise and character bibles to scene-level outlines (`SnowflakeProject`, `FractalStepStatus`). |
| 11 | **CastBook** | `heyho-core/src/ywriter.rs` | `.yw7` XML | Complete story-bible importer/exporter preserving chapters, scenes, character/location/item dossiers, POV assignments, scene status breakdowns, and word-count targets. |
| 12 | **ProsePulse** | `heyho-core/src/snowflake.rs` | `.md`, `.txt`, `.json` | Offline quantitative readability telemetry, chapter pacing curves, syllable counting, sentence-length distributions, n-gram frequency analysis, and daily writing-goal streak tracking. |

---

## 3. Data, Computation & Publication Visuals (9 Modules)

| # | Module | Backing Source(s) | Format Interoperability | Key Capabilities & Entrypoints |
| -: | --- | --- | --- | --- |
| 13 | **GridCalc** | `heyho-formats/src/xlsx.rs`; `heyho-engines/src/calc_notebook.rs`, `budget_templates.rs` | `.xlsx`, `.csv`, `.tsv` | Sparse multi-sheet OOXML `.xlsx` exporter/importer preserving live `<f>` formulas, cached `<v>` values, `A..XFD` column indices, freeze panes, formula-injection neutralization, visual pivot tables, and verified multi-currency Academic Grant / Institutional TCO / Research Invoice / Sample-Cost templates. CLI: `budget`, `build --fmt xlsx`. API: `POST /api/calc`, `POST /api/export/xlsx`. |
| 14 | **LabBench** | `heyho-engines/src/ai_runtime.rs`, `calc_notebook.rs` | `.ipynb` (v4.5) | Stateful offline multi-cell notebook running **100% NativeRust standalone** formula evaluation, `StatLens` statistics, `DataLoom` ETL, and `VectorPlot` SVG charts — plus optional policy-gated local Python (with `bdb` step debugger) and R execution bridges. |
| 15 | **QueryForge** | `heyho-engines/src/data.rs` | `.sqlite`, `.db`, `.csv`, `.tsv` | Strict read-only SQLite browser & query runner enforcing `?mode=ro&immutable=1` URI encoding, 16-byte header verification, and rejection of all mutating SQL keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `ATTACH`, `PRAGMA` write). API: `POST /api/sql`. |
| 16 | **DataLoom** | `heyho-engines/src/etl.rs` | `.csv`, `.tsv`, `.json` | Strongly typed columnar `DataTable` and declarative 12-transformation ETL pipeline (`Filter`, `Select`, `Rename`, `Mutate`, `CastType`, `FillNa`, `DropNa`, `Deduplicate`, `Sort`, `GroupAggregate`, `Join`, `Pivot`) with JSON recipes and cryptographic SHA-256 per-step audit lineage. CLI: `etl <inspect\|run>`. |
| 17 | **StatLens** | `heyho-engines/src/stats.rs`, `math_prog.rs` | `.csv`, `.json` | Strict finite-input statistical suite (descriptive stats, exact special functions, one/two-sample/paired/Welch t-tests, Mann-Whitney U, Wilcoxon signed-rank, Kruskal-Wallis H, one-way ANOVA, Chi-square, Fisher exact 2×2, Pearson/Spearman, OLS QR, IRLS logistic regression, Clopper-Pearson/Wilson/cluster-bootstrap CIs, BH/Holm FDR, Kaplan-Meier + log-rank, ROC-AUC/PR-AUC/Brier/ECE) + mathematical programming (Two-Phase Simplex LP with Bland's rule, Nelder-Mead, Golden-Section, Newton/Brent roots, LU/Jacobi dense LA, adaptive Simpson quadrature, RK4 ODEs). CLI: `stats`. |
| 18 | **VectorPlot** | `heyho-engines/src/charts.rs`, `dashboard.rs`, `vector_scale.rs`, `svg_annotator.rs` | `.svg`, `.png`, `.jpg`, `.bmp`, `.gif` | Publication SVG plots using the colorblind-safe Okabe-Ito palette across 10 standalone chart types & 11 multi-panel A/B/C/D chart kinds, 7 MIT-licensed scientific stencils (`DnaHelix`, `Chromosome`, `Cell`, `PipelineNode`, `Database`, `CohortIcon`, `Microscope`), AND **7** multi-scale physical medium presets (`business_card` `85 × 55 mm` → `iso_a0_poster` `841 × 1,189 mm`) with 3 mm bleed/crop marks, optical legibility auditing, and raster Effective-DPI preflight. CLI: `vector-scale`, `dpi-check`. API: `POST /api/chart`, `POST /api/annotate`, `POST /api/vector/scale`. |
| 19 | **FlowSketch** | `heyho-engines/src/smartart.rs`, `mermaid.rs`, `dashboard.rs` | `.mmd`, `.md`, `.svg` | **9** standalone SmartArt layouts across **4** palettes + **7** native diagram types (Flowchart, DAG, Sequence, Entity-Relationship, Gantt, MindMap, Timeline) + offline Mermaid-to-SVG across **6** families (`Light`/`Dark`/`Sepia` themes). CLI: `smartart`, `mermaid`. API: `POST /api/smartart`, `POST /api/mermaid`. |
| 20 | **TabulaPress** | `heyho-engines/src/table_exporter.rs` | `.tex`, `.docx`, `.md`, `.html`, `.csv` | Publication table compiler supporting Booktabs `tabular`/`tabularx`/`longtable`/`xltabular`, landscape rotation, `\caption[short]{full}`, `threeparttable` notes, `\multicolumn`/`\multirow`, safe allowlisted `\cite`/`\ref`/`\eqref` preservation (blocking `\write18`/`\input`), and native OOXML `<w:tblHeader/>`/`<w:cantSplit/>`/`w:gridSpan`/`w:vMerge`/`TC \f T` LOT fields. |
| 21 | **MetricBoard** | `heyho-engines/src/dashboard.rs` | `.html` (zero-CDN standalone) | Self-contained offline interactive HTML KPI cards (`Up`/`Down`/`Neutral` trends), embedded multi-panel SVG charts, and interactive tables with zero external JS/CSS requests. |

---

## 4. Research, Language & Offline AI (4 Modules)

| # | Module | Backing Source(s) | Format Interoperability | Key Capabilities & Entrypoints |
| -: | --- | --- | --- | --- |
| 22 | **CiteVault** | `heyho-engines/src/bibtex.rs`, `zotero_mendeley.rs`, `csl_pdf.rs` | `.bib`, `.ris`, `.json` (CSL-JSON), read-only `.sqlite` snapshots | Direct BibTeX/RIS/CSL-JSON parsing plus isolated temporary-snapshot read-only import of local reference-manager SQLite databases, automated BibTeX cleanup, DOI/PMID/Title+Year deduplication, and 7-style CSL bibliography & in-text formatting (`Harvard`, `APA 7`, `Vancouver`, `IEEE`, `Chicago`, `Nature`, `MLA`). CLI: `bibtex`, `csl`. API: `POST /api/bib`, `/api/bibtex`, `/api/csl`. |
| 23 | **PageLens** | `heyho-formats/src/pdf_toolkit.rs`, `pdf_native.rs`; `heyho-engines/src/csl_pdf.rs` | `.pdf` (`%PDF-1.4`) | Pure-Rust ISO 32000-1 `%PDF-1.4` object/xref toolkit (`info`, `merge`, `split`, `rotate`, `annotate` `/Text` & `/Highlight`, `stamp` watermark/header/footer/page numbers, `metadata`, blind-review/POPIA `scrub`), Zero-TeX native `%PDF-1.4` writer (`native`), PDF highlight extraction, and fail-closed `/Encrypt` guard. CLI: `pdf`, `csl highlights`. API: `POST /api/pdf/info`. |
| 24 | **LexiGuard** | `heyho-engines/src/grammar_spell.rs`, `linter.rs`, `typography.rs` | `.md`, `.txt`, `.tex` | Offline spellchecker, UK/US spelling lock (`gb`/`us`), Flesch Reading Ease & Flesch-Kincaid Grade Level, passive voice & sentence-wall alerts, academic terminology audit, plus the 535-symbol / 26-font / 40-language typography engine. CLI: `lint`, `typography`. API: `POST /api/lint`, `GET /api/typography`. |
| 25 | **LocalMuse** | `heyho-engines/src/ai_skills.rs`, `ai_runtime.rs`, `ollama.rs` | `.md`, `<project>/ai_skills/*.md` | **66** auto-routed offline AI skills across **11** suites (`<= 450`-token prompt cap) + unlimited jailed custom skills (`<= 128` files, `<= 64 KiB` each), 16 GB RAM Turbo-Eco (`q8_0`, `keep_alive=3m`), 3-tier cascade (`mistral.rs` → Ollama loopback → Deterministic Zero-LLM), Numeric Grounding Auditor, CriticMarkup tracked changes, and strict project-jailed interaction with zero shell/internet/root access. CLI: `ai-skills <list\|auto\|run>`. API: `/api/skills`, `/api/skills/route`, `/api/skills/prompt`, `/api/skills/guard`. |

---

## 5. Ops, Sync, Versioning & Security (7 Modules)

| # | Module | Backing Source(s) | Format Interoperability | Key Capabilities & Entrypoints |
| -: | --- | --- | --- | --- |
| 26 | **Atlas Explorer** | `heyho-cli/src/server.rs`, `heyho-core/src/fs_safe.rs` | Local workspace directories | Strictly jailed nested file browser & atomic workspace CRUD (`safe_join` + canonical symlink verification), blocking `.git`, `.heyho-gate.json`, `.heyho.lock`, `.heyho-wal`, and hidden dot-paths. API: `/api/tree`, `/api/file`, `/api/save`, `/api/mkdir`, `/api/rename`, `/api/delete`, `/api/upload-image`. |
| 27 | **RelaySync** | `heyho-core/src/collab.rs`, `lan_i18n.rs` | `.hhreview`, `.md`, `.txt`, LAN RFC 1918 | Cross-editor synchronization, 3-way labeled text merge, SHA-256 ProofSeal-bound `.hhreview` bundles (with optional HMAC signature & `CipherGate` v2 encryption), and unbiased 6-digit CSPRNG LAN pairing strictly limited to loopback / RFC 1918 / IPv6 ULA (`169.254.0.0/16` blocked). CLI: `collab`, `i18n`. API: `POST /api/collab/merge`, `/api/i18n`. |
| 28 | **ChronoDiff** | `heyho-engines/src/git_diff.rs`; `heyho-core/src/versioning.rs` | `.md`, `.txt`, local `.git` | Pure-Rust Myers `O(ND)` line & word diff, unified diff, CriticMarkup exporter, rolling SHA-256 snapshots, and hardened local Git wrapper (zero shell interpolation). |
| 29 | **CipherGate** | `heyho-core/src/vault.rs`, `sha256.rs` | `.hhvault` (v1 & v2), `.heyho-gate.json` | 600,000-iteration PBKDF2-HMAC-SHA256 project password gate with exponential lockout (`0/0/0/5/15/60/300s`), HTTP `423 Locked` session barrier, and Encrypt-then-MAC `.hhvault` v2 with RFC 5869 HKDF-SHA256 subkey derivation & downgrade protection. CLI: `gate`, `vault`. API: `/api/gate/*`. See [`CRYPTO_SECURITY_SPEC.md`](CRYPTO_SECURITY_SPEC.md). |
| 30 | **SafeLedger** | `heyho-core/src/fs_safe.rs`, `lock.rs`, `versioning.rs`; `heyho-formats/src/lib.rs` | `.heyho/journal.wal.json`, `.heyho.lock`, `.hhbackup.zip` | Atomic `create_new` + `sync_all` + `rename` + parent `fsync` writes, multi-file Write-Ahead Transaction Journal with crash rollback, exclusive `.heyho.lock` with dead-PID recovery, verify-before-overwrite XML archive validation, and SHA-256 backup archives. CLI: `backup`, `verify-backup`, `doctor --fix`. |
| 31 | **ShieldScan** | `heyho-core/src/vault.rs` | `.md`, `.tex`, `.docx`, `.csv`, directories | Read-only anti-phishing / homograph / deceptive-link / `javascript:` scanner (`phishing-scan`) and 100%-redacted privacy/secret/PII pre-flight scanner (`privacy`). CLI: `phishing-scan`, `privacy`. API: `POST /api/phishing`, `POST /api/privacy`. |
| 32 | **RigCheck** | `heyho-cli/src/main.rs`, `install*.sh/.ps1`, `uninstall*.sh/.ps1` | Cross-OS user-space toolchains | Offline workspace diagnostics (`doctor`), automatic WAL/lock repair (`doctor --fix`), zero-sudo companion tool install guide (`doctor --guide`), installation status (`install-status`), file-association generator (`file-assoc`), graceful removal (`uninstall`), and interactive rootless Install / Uninstall Wizards (`wizard`, `install-wizard.*`, `uninstall-wizard.*`). API: `GET /api/doctor`, `GET /api/doctor/guide`. |

---

## 6. Exclusive `hey-ho` Flagship Modules (5 Modules)

| # | Module | Backing Source(s) | Format Interoperability | Key Capabilities & Entrypoints |
| -: | --- | --- | --- | --- |
| 33 | **NexusGraph** | `heyho-core/src/knowledge_graph.rs` | `.md`, `.svg`, `.json` | Bidirectional `[[wikilinks]]` (`[[Target|Alias]]`, `[[Target#Heading]]`, `![[Embed]]`), backlinks, unlinked mention discovery, inline `#tags`, unique Zettelkasten UIDs, hub-note detection, and standalone SVG knowledge graph generation. CLI: `graph`. |
| 34 | **MemoDeck** | `heyho-core/src/flashcards.rs` | `.md`, `.tex`, `.tsv`, `.apkg` | Inline Q&A and cloze flashcard extraction from Markdown/LaTeX notes, SM-2 spaced-repetition scheduler, atomic JSON deck persistence, `.tsv` export, and self-contained `.apkg`-compatible ZIP packaging. CLI: `flashcards <extract\|export-apkg\|export-tsv>`. |
| 35 | **PolyMorph** | `heyho-formats/src/universal_import.rs`, `ole2.rs`, `lib.rs` | **19** inputs → **10** outputs | Offline universal format interchange auto-detecting `.md`, `.txt`, `.tex`, `.zip`, `.docx`/`.dotx`, legacy binary `.doc`/`.dot`, `.odt`/`.ott`, `.scriv`, `.pptx`/`.potx`, `.xlsx`, `.csv`, `.tsv`, `.epub`, `.html`, `.rtf`, `.ipynb`, `.bib`, `.ris`, `.pdf` and exporting to `docx`, `odt`, `pptx`, `xlsx`, `tex`, `epub`, `scriv`, `html`, `pdf`, `md`. CLI: `build`, `convert`. API: `POST /api/import`, `POST /api/export`. |
| 36 | **ProofSeal** | `heyho-core/src/provenance.rs` | `proofseal.json` | Cryptographic tamper-evident build provenance ledger: length-prefixed canonical SHA-256 hashing of all input/output artifacts chained from the 64-zero genesis digest (`prev_receipt_sha256 -> receipt_sha256`), deterministically detecting any 1-byte tamper in metadata or on-disk artifacts. CLI: `provenance <seal\|verify>`. |
| 37 | **TrackBoard** | `heyho-core/src/kanban.rs` | `.md`, `.json`, `.svg` | Offline Kanban boards with Markdown & JSON persistence, card priorities, WIP-limit alerts, calendar-exact deadline countdowns, and milestone Gantt chart SVG rendering. CLI: `kanban <inspect\|gantt>`. |

---

## Reference Catalog A — All 11 `LocalMuse` Skill Suites (66 Built-In Skills)

Auto-routed within a strict `<= 450`-token combined prompt budget (`MAX_AUTO_ROUTE_PROMPT_TOKENS`), extensible with up to `128` project-jailed `<project>/ai_skills/*.md` files (`<= 64 KiB` each).

| Suite | Title | Count | Exact Skill IDs |
| --- | --- | ---: | --- |
| **Suite A** | App Mastery, Onboarding & Troubleshooting | 6 | `workspace_onboarding_coach`, `cross_editor_sync_troubleshooter`, `import_migration_repair_advisor`, `project_health_safety_advisor`, `template_and_style_selector`, `offline_runtime_and_ram_tuner` |
| **Suite B** | Manuscript Architecture, Outlining & Coherence | 6 | `research_question_hypothesis_spine`, `chapter_outline_architect`, `cross_chapter_continuity_auditor`, `section_altitude_and_redundancy_guard`, `acronym_and_nomenclature_auditor`, `executive_synthesis` |
| **Suite C** | Academic Prose, Clarity, Style & Humanization | 6 | `plain_english`, `de_ai_humanize`, `conciseness_and_bloat_trimmer`, `grammar_gb_us`, `readability_and_cognitive_load_coach`, `tone_and_audience_calibrator` |
| **Suite D** | Mathematical, Statistical & Empirical Integrity | 6 | `zero_fabrication_gate`, `results_table_narrator`, `statistical_rigour_and_fallacy_hunter`, `equation_notation_and_symbol_auditor`, `methods_reproducibility_auditor`, `table_caption_split` |
| **Suite E** | Data Science, Spreadsheets, SQL & Visualisation Copilots | 5 | `queryforge_sql_copilot`, `gridcalc_formula_and_budget_copilot`, `labbench_notebook_and_code_copilot`, `dataloom_etl_recipe_advisor`, `vectorplot_and_flowsketch_designer` |
| **Suite F** | Literature, Citations & Knowledge Management | 5 | `citevault_bib_hygiene_auditor`, `citation_entailment`, `literature_gap_and_synthesis_mapper`, `nexusgraph_knowledge_linker`, `memodeck_study_card_generator` |
| **Suite G** | LaTeX, OOXML, Print & Typesetting QA | 4 | `latex_troubleshoot`, `docx_layout_audit`, `booktabs_and_table_clarity_refiner`, `pressforge_epub_and_print_preflight` |
| **Suite H** | Peer Review, Viva Defence & Publication Strategy | 6 | `reviewer2_critique`, `viva_interrogator`, `reviewer_rebuttal_drafter`, `journal_submission_and_reporting_gate`, `abstract_distiller`, `cover_letter_builder` |
| **Suite I** | Privacy, Governance & Collaboration Safety | 3 | `popia_phi_review`, `ethics_consent_and_ai_governance_auditor`, `three_way_merge_and_review_mediator` |
| **Suite J** | Fiction, Screenplay & Narrative Craft | 14 | `fiction_continuity`, `creative_scene_craft_coach`, `scenescript_screenplay_formatter_coach`, `world_bible_and_character_consistency_guard`, `dialogue_subtext_and_voice_distinctor`, `show_dont_tell_and_sensory_immersion`, `pov_and_psychic_distance_guard`, `plot_hole_and_chekhov_tracker`, `character_arc_and_motivation_auditor`, `opening_hook_and_chapter_cliffhanger_coach`, `emotional_beat_and_tension_curve_mapper`, `info_dump_and_exposition_integrator`, `genre_tropes_and_reader_promise_auditor`, `blurb_query_and_synopsis_pitcher` |
| **Suite K** | Domain-Specialist Document Craft & Professional Publishing | 5 | `technical_docs_sop_and_rfc_auditor`, `grant_proposal_and_specific_aims_coach`, `nonfiction_book_and_policy_brief_coach`, `career_cv_and_executive_comms_coach`, `stageplay_poetry_and_prose_rhythm_coach` |
| **Total** | **11 Suites** | **66** | *Plus unlimited jailed `<project>/ai_skills/*.md` custom skills (`<= 128` active)* |

---

## Reference Catalog B — All 50 `FormCast` Templates (6 Categories)

| Category | Count | Exact Template IDs |
| --- | ---: | --- |
| **AcademicAndThesis** | 18 | `phd-dissertation`, `journal-article-imrad`, `literature-review`, `grant-proposal`, `peer-review-rebuttal`, `conference-poster`, `lab-report`, `ethics-protocol`, `ieee_transactions`, `acm_sigconf`, `nature_springer`, `springer_lncs`, `apa7_manuscript`, `elsevier_article`, `plos_article`, `oxford_bioinformatics`, `cell_press_ajhg`, `neurips_icml` |
| **BusinessAndFinance** | 10 | `executive-report`, `project-proposal`, `invoice`, `grant-budget`, `tco-analysis`, `meeting-minutes`, `sop-manual`, `press-release`, `policy_brief`, `case_study_report` |
| **FictionAndNarrative** | 9 | `novel-manuscript`, `short-story`, `screenplay`, `story-bible`, `character-dossier`, `chapter-outline`, `novella_manuscript`, `two_act_stageplay`, `poetry_anthology` |
| **CareerAndPersonal** | 5 | `academic-cv`, `industry-resume`, `cover-letter`, `reference-letter`, `motivation_letter` |
| **TechnicalAndSoftware** | 4 | `software-rfc`, `api-spec`, `security-audit`, `release-notes` |
| **Publishing** | 4 | `ebook-frontmatter`, `slide-deck`, `nonfiction_book`, `memoir_biography` |
| **Total** | **50** | *All compatible with `templates render` and `templates mail-merge` (CSV/TSV/JSON → MD/HTML/LaTeX/XML/DOCX)* |

---

## Reference Catalog C — Typography: 535 Symbols (15 Categories), 26 Fonts & 40 Languages

### 15 Symbol Categories (535 Total Symbols)

| # | Category | Symbols | # | Category | Symbols |
| -: | --- | ---: | -: | --- | ---: |
| 1 | Greek Lower/Upper | 56 | 9 | Science & Units | 30 |
| 2 | Operators | 34 | 10 | Typographic & Legal | 30 |
| 3 | Relations | 36 | 11 | Currency | 24 |
| 4 | Sets & Logic | 34 | 12 | Super/Subscripts & Fractions | 44 |
| 5 | Calculus & Linear Algebra | 28 | 13 | **Hebrew Letters & Punctuation** | **32** |
| 6 | Arrows | 36 | 14 | **Hebrew Vowelisation (Niqqud & Vocalised)** | **76** |
| 7 | Accents | 24 | 15 | **Hebrew Rashi Script (27 Letters)** | **27** |
| 8 | Delimiters | 24 | | **Grand Total** | **535** |

### 26 Publication Fonts & System Aliases
- **SIL OFL 1.1 / Permissive Open Publication Fonts (21):** `Carlito`, `Caladea`, `Liberation Serif`, `Liberation Sans`, `Inter`, `IBM Plex Sans`, `IBM Plex Serif`, `Source Serif 4`, `Source Sans 3`, `EB Garamond`, `Libertinus Serif`, `Latin Modern Roman` (GUST Font License), `STIX Two Text`, `JetBrains Mono`, `Fira Code`, `Source Code Pro`, `Noto Sans`, `Noto Serif`, **`Noto Rashi Hebrew`** (`hebrew-rashi`), **`Noto Serif Hebrew`** (`hebrew-serif`), **`Frank Ruhl Libre`** (`hebrew-serif`).
- **System-Reference Office Aliases (5):** `Calibri` (Carlito-compatible), `Times New Roman` (Liberation Serif-compatible), `Arial` (Liberation Sans-compatible), `Georgia` (Caladea-compatible), `Consolas` (JetBrains Mono-compatible).
- **Font Sizes:** 19 presets (`8`, `9`, `10`, `10.5`, `11`, `12`, `13`, `14`, `16`, `18`, `20`, `22`, `24`, `26`, `28`, `32`, `36`, `48`, `72 pt`), custom numeric validation `4.0..=144.0 pt`, standardized Code Blocks at `10.0 pt` / `1.15` line height.
- **40 Code Syntax Languages:** `python`, `r`, `bash`, `nextflow`, `latex`, `javascript`, `typescript`, `rust`, `c`, `cpp`, `csharp`, `go`, `java`, `kotlin`, `swift`, `julia`, `matlab`, `fortran`, `perl`, `awk`, `ruby`, `php`, `scala`, `sql`, `html`, `css`, `json`, `yaml`, `toml`, `xml`, `markdown`, `snakemake`, `groovy`, `dockerfile`, `powershell`, `makefile`, `diff`, `typst`, `graphql`, `plain`.

---

## Reference Catalog D — `FlowSketch` 9 SmartArt Layouts, 4 Palettes & Diagram Families

- **9 SmartArt Layouts (`hey-ho smartart list`):** `chevron_process`, `circular_cycle`, `pyramid`, `inverted_funnel`, `venn_diagram`, `matrix_2x2`, `radial_hub`, `concentric_target`, `pillar_cards`.
- **4 SmartArt Palettes:** `okabe_ito`, `clinical_navy`, `academic_sage`, `monochrome_print`.
- **7 Native `FlowSketch` Diagram Types:** `Flowchart`, `Dag`, `Sequence`, `EntityRelationship`, `Gantt`, `MindMap`, `Timeline`.
- **6 Offline Mermaid Families (`hey-ho mermaid`):** `flowchart`/`graph` (TD/TB/LR/RL/BT + `subgraph`), `sequenceDiagram`, `stateDiagram-v2`/`stateDiagram`, `classDiagram`, `erDiagram`, `pie` — rendered in `light`, `dark`, or `sepia` themes.

---

## Reference Catalog E — `VectorPlot` 7 Physical Medium Presets (Business Card → ISO A0 Poster)

| Medium ID | CLI Alias | Physical Trim (mm) | Bleed (mm) | Min Body (pt) | Min Title (pt) | Min Stroke (pt) | Target DPI | Min Effective DPI |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `business_card` | `business_card` | `85 × 55` | `3.0` | `6.5` | `8.5` | `0.50` | `600` | `300` |
| `journal_single_col` | `journal_single` | `89 × 68` | `0.0` | `7.0` | `9.0` | `0.50` | `600` | `300` |
| `journal_double_col` | `journal_double` | `183 × 120` | `0.0` | `7.5` | `10.0` | `0.60` | `600` | `300` |
| `a4_thesis` | `a4_thesis` | `160 × 110` | `0.0` | `8.0` | `11.0` | `0.75` | `600` | `300` |
| `slide_16x9` | `slide_16x9` | `338.67 × 190.5` | `0.0` | `14.0` | `24.0` | `1.25` | `300` | `150` |
| `iso_a1_poster` | `a1_poster` | `594 × 841` | `3.0` | `20.0` | `56.0` | `1.50` | `300` | `150` |
| `iso_a0_poster` | `a0_poster` | `841 × 1,189` | `3.0` | `24.0` | `72.0` | `2.00` | `300` | `150` |
