//! Pure-Rust document interchange, publishing exporters/importers, and OpenXML parity auditing.
//!
//! Zero external crates.io dependencies — built strictly on `heyho-core` and Rust `std`.

pub mod audit;
pub mod docx;
pub mod epub;
pub mod html;
pub mod ir;
pub mod latex;
pub mod markdown;
pub mod odt;
pub mod omml;
pub mod pptx;
pub mod preflight;
pub mod scrivener;
pub mod xlsx;
