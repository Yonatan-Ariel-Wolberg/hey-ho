//! Pure-Rust offline engines for `hey-ho`: Mermaid-to-SVG compiler, publication SVG
//! charts, BibTeX/RIS/CSL-JSON citations, read-only SQLite/CSV data adapter,
//! loopback-only Ollama client, and writing quality linter.
//!
//! Zero external crates.io dependencies — built strictly on `heyho-core` and Rust `std`.

pub mod bibtex;
pub mod charts;
pub mod data;
pub mod linter;
pub mod mermaid;
pub mod ollama;
