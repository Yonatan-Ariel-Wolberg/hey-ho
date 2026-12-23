//! Core crash-safe storage, cryptography, JSON/XML, hardened ZIP,
//! multi-file Binder projects, WAL crash recovery, and Okapi BM25 search for `hey-ho`.
//!
//! Zero external dependencies — built strictly on Rust `std`.

pub mod binder;
pub mod crc32;
pub mod deflate;
pub mod error;
pub mod fs_safe;
pub mod json;
pub mod lan_i18n;
pub mod lock;
pub mod planning;
pub mod search;
pub mod sha256;
pub mod vault;
pub mod versioning;
pub mod xml;
pub mod zip;

pub use error::{HeyHoError, Result};
pub use fs_safe::{atomic_write, atomic_write_bytes, safe_join};
pub use lock::ProjectLock;
pub use sha256::{sha256_bytes, sha256_file, sha256_hex, Sha256};
pub use vault::{
    backoff_secs_for_attempt, csprng_bytes, scan_phishing_and_scam_links, GateVerifyOutcome,
    PhishingCategory, PhishingFinding, ProjectGateConfig, ProjectGateStatus, ProjectPasswordGate,
    MIN_GATE_PASSWORD_LEN, PROJECT_GATE_FILE, PROJECT_GATE_KDF, PROJECT_GATE_VERSION,
};
pub use versioning::{recover_incomplete_wal, WalRecoveryReport, WalTransaction};
