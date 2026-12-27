// Copyright (c) 2026 Yonatan Ariel Wolberg. All rights reserved.
// SPDX-License-Identifier: LicenseRef-Proprietary
//! **`heyho-engines` Umbrella** — Offline Computation, Visualisation, Research & AI Engine Crate.
//!
//! - **Crate / Layer:** `heyho-engines` (Offline Computation, Visualisation, Research & AI Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (`heyho-core` + Rust `std` only)
//! - **Rootless & Safety Invariants:** Crate-wide `#![forbid(unsafe_code)]`; strictly air-gapped & loopback-only local AI adapters; read-only `?mode=ro&immutable=1` SQLite access; zero shell interpolation and `--` barriers on optional local subprocesses; finite-math input validation.
//! - **Key Public APIs:** `ai_runtime`, `ai_skills`, `bibtex`, `budget_templates`, `calc_notebook`, `charts`, `csl_pdf`, `dashboard`, `data`, `etl`, `git_diff`, `grammar_spell`, `linter`, `math_prog`, `mermaid`, `ollama`, `smartart`, `stats`, `svg_annotator`, `table_exporter`, `typography`, `vector_scale`, `zotero_mendeley`
//!
//! Re-exports all 23 pure-Rust offline engines powering **LocalMuse**, **LabBench**, **StatLens**,
//! **DataLoom**, **GridCalc**, **QueryForge**, **VectorPlot**, **FlowSketch**, **TabulaPress**,
//! **MetricBoard**, **CiteVault**, **PageLens**, **LexiGuard**, **ChronoDiff**, **PressForge**,
//! and **Folio Canvas** / **Typeset Studio** / **MarkWeave**.

#![forbid(unsafe_code)]

// 23 pure-Rust zero-external-dep offline engine modules (alphabetical re-export order preserved).
pub mod ai_runtime;
pub mod ai_skills;
pub mod bibtex;
pub mod budget_templates;
pub mod calc_notebook;
pub mod charts;
pub mod charts_extended;
pub mod charts_interactive;
pub mod csl_pdf;
pub mod dashboard;
pub mod data;
pub mod etl;
pub mod git_diff;
pub mod grammar_spell;
pub mod linter;
pub mod math_prog;
pub mod mermaid;
pub mod ollama;
pub mod smartart;
pub mod stats;
pub mod svg_annotator;
pub mod table_exporter;
pub mod typography;
pub mod vector_scale;
pub mod zotero_mendeley;
