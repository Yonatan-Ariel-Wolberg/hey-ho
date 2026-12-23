//! Pure-Rust offline engines for `hey-ho`: Mermaid-to-SVG compiler, publication SVG
//! charts, BibTeX/RIS/CSL-JSON citations, read-only SQLite/CSV data adapter,
//! loopback-only Ollama client, and writing quality linter.
//!
//! Zero external crates.io dependencies — built strictly on `heyho-core` and Rust `std`.

pub mod ai_skills;
pub mod bibtex;
pub mod calc_notebook;
pub mod charts;
pub mod csl_pdf;
pub mod data;
pub mod linter;
pub mod mermaid;
pub mod ollama;
pub mod svg_annotator;
pub mod typography;
