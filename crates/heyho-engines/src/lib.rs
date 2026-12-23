//! Pure-Rust offline engines for `hey-ho`: Mermaid-to-SVG compiler, publication SVG
//! charts, BibTeX/RIS/CSL-JSON citations, read-only SQLite/CSV data adapter,
//! loopback-only Ollama client, writing quality linter, plus **StatLens**
//! (mathematical optimization & statistics), **DataLoom** (ETL), **TabulaPress**
//! (publication tables), **VectorPlot** (multi-panel SVG), **FlowSketch** (diagrams),
//! and **MetricBoard** (offline reactive dashboards).
//!
//! Zero external crates.io dependencies — built strictly on `heyho-core` and Rust `std`.

#![forbid(unsafe_code)]

pub mod ai_runtime;
pub mod ai_skills;
pub mod bibtex;
pub mod budget_templates;
pub mod calc_notebook;
pub mod charts;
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
