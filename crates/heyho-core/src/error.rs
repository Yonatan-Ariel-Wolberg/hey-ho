//! Unified error types for `hey-ho`.

use std::fmt;
use std::io;

/// Convenient result alias using [`HeyHoError`].
pub type Result<T> = std::result::Result<T, HeyHoError>;

/// Structured error categories across `hey-ho` crates.
#[derive(Debug)]
pub enum HeyHoError {
    /// Underlying filesystem or network I/O error.
    Io(io::Error),
    /// Path traversal, symlink escape, Zip-Slip, Zip-Bomb, or air-gap violation.
    SecurityViolation(String),
    /// Project lock is currently held by another active process.
    LockHeld(String),
    /// Malformed input format (JSON, XML, ZIP, RTF, Markdown, BibTeX, etc.).
    InvalidFormat(String),
    /// Checksum or integrity verification failure.
    IntegrityError(String),
    /// Requested entity or file was not found.
    NotFound(String),
    /// General operational failure.
    Other(String),
}

impl fmt::Display for HeyHoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::SecurityViolation(msg) => write!(f, "security violation: {msg}"),
            Self::LockHeld(msg) => write!(f, "project lock held: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "invalid format: {msg}"),
            Self::IntegrityError(msg) => write!(f, "integrity error: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::Other(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for HeyHoError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for HeyHoError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
