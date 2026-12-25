//! **`RigCheck` Error Diagnostics** — Unified Error Types, Diagnostic Codes & Remediation Hints.
//!
//! - **Crate / Layer:** `heyho-core` (Core Error & Diagnostic Layer)
//! - **License:** Proprietary — All Rights Reserved (Copyright (c) 2026 Yonatan Ariel Wolberg)
//! - **Dependencies:** `0 external crates.io deps` (pure Rust `std` only)
//! - **Rootless & Safety Invariants:** Zero `unsafe` code; pure deterministic error classification with
//!   explicit security, lock, air-gap, and rootless policy violation separation (`HH-E005`..`HH-E008`).
//! - **Key Public APIs:** `Result`, `HeyHoError`, `HeyHoError::code`, `HeyHoError::remediation_hint`,
//!   `HeyHoError::http_status`, `HeyHoError::formatted_diagnostic`.
//!
//! Maps every workspace failure into a stable machine-readable code (`HH-E001`..`HH-E012`),
//! an HTTP status for local Studio API responses, and a plain-English remediation hint.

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

impl HeyHoError {
    /// Returns a stable machine-readable error code (`HH-E001`..`HH-E012`).
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Io(e) => match e.kind() {
                io::ErrorKind::NotFound => "HH-E001",
                io::ErrorKind::PermissionDenied => "HH-E002",
                io::ErrorKind::AlreadyExists => "HH-E003",
                _ => "HH-E004",
            },
            Self::SecurityViolation(msg) => {
                // Classify security violations into fine-grained RigCheck codes:
                // HH-E006 = network/air-gap/SSRF/replay, HH-E007 = crypto/CSPRNG/privacy/phishing,
                // HH-E005 = filesystem traversal, symlink escape, archive bomb, or rootless policy violation.
                let lower = msg.to_ascii_lowercase();
                if lower.contains("air-gap")
                    || lower.contains("rfc1918")
                    || lower.contains("lan")
                    || lower.contains("link-local")
                    || lower.contains("ssrf")
                    || lower.contains("replay")
                    || lower.contains("cloud")
                {
                    "HH-E006"
                } else if lower.contains("csprng")
                    || lower.contains("entropy")
                    || lower.contains("passphrase")
                    || lower.contains("pbkdf2")
                    || lower.contains("phishing")
                    || lower.contains("privacy")
                {
                    "HH-E007"
                } else {
                    "HH-E005"
                }
            }
            Self::LockHeld(_) => "HH-E008",
            Self::InvalidFormat(_) => "HH-E009",
            Self::IntegrityError(_) => "HH-E010",
            Self::NotFound(_) => "HH-E011",
            Self::Other(_) => "HH-E012",
        }
    }

    /// Returns a plain-English remediation hint explaining how to resolve this error.
    #[must_use]
    pub fn remediation_hint(&self) -> &'static str {
        match self.code() {
            "HH-E001" => "Verify that the target file or directory path exists and is spelled correctly.",
            "HH-E002" => "Check filesystem read/write permissions and close any other program holding the file open.",
            "HH-E003" => "A file or directory already exists at the destination; choose a new path or remove the existing target.",
            "HH-E004" => "Check available disk space, local drive health, and file permissions, then retry the operation.",
            "HH-E005" => "Use relative paths inside the workspace without '..', escaping symlinks, reserved OS device names, or oversized archive ratios.",
            "HH-E006" => "Use only loopback (127.0.0.1 / ::1) or private RFC1918 LAN addresses with fresh, monotonic sync envelopes.",
            "HH-E007" => "Verify OS cryptographic entropy and passphrase requirements, and remove any sensitive or deceptive content before retrying.",
            "HH-E008" => "Close any other Hey-Ho process using this project, or let stale lock recovery reclaim an abandoned lock from a crashed process.",
            "HH-E009" => "Validate the input file syntax (JSON, XML, ZIP, DEFLATE, or project metadata) and verify the file is not truncated or corrupted.",
            "HH-E010" => "Double-check your passphrase or restore from a verified backup; the SHA-256 checksum, HMAC tag, or manifest did not match.",
            "HH-E011" => "Confirm that the requested binder item ID, archive entry, or document path exists in the current project.",
            _ => "Review the error details above, confirm local workspace integrity and required tools, and try again.",
        }
    }

    /// Returns an appropriate HTTP status code for local API/CLI error mapping.
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Io(e) => match e.kind() {
                io::ErrorKind::NotFound => 404,
                io::ErrorKind::PermissionDenied => 403,
                io::ErrorKind::AlreadyExists => 409,
                _ => 500,
            },
            Self::SecurityViolation(_) => 403,
            Self::LockHeld(_) => 409,
            Self::InvalidFormat(_) | Self::IntegrityError(_) => 422,
            Self::NotFound(_) => 404,
            Self::Other(_) => 500,
        }
    }

    /// Formats a user-facing diagnostic including error code, message, and remediation hint.
    #[must_use]
    pub fn formatted_diagnostic(&self) -> String {
        format!(
            "[{}] {} — Hint: {}",
            self.code(),
            self,
            self.remediation_hint()
        )
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_variant_has_code_hint_and_status() {
        let cases: Vec<(HeyHoError, &str, u16)> = vec![
            (
                HeyHoError::Io(io::Error::new(io::ErrorKind::NotFound, "missing")),
                "HH-E001",
                404,
            ),
            (
                HeyHoError::Io(io::Error::new(io::ErrorKind::PermissionDenied, "denied")),
                "HH-E002",
                403,
            ),
            (
                HeyHoError::Io(io::Error::new(io::ErrorKind::AlreadyExists, "exists")),
                "HH-E003",
                409,
            ),
            (HeyHoError::Io(io::Error::other("disk")), "HH-E004", 500),
            (
                HeyHoError::SecurityViolation("path traversal rejected".into()),
                "HH-E005",
                403,
            ),
            (
                HeyHoError::SecurityViolation("air-gap LAN guard rejected".into()),
                "HH-E006",
                403,
            ),
            (
                HeyHoError::SecurityViolation("CSPRNG entropy failed".into()),
                "HH-E007",
                403,
            ),
            (
                HeyHoError::LockHeld("held by PID 12".into()),
                "HH-E008",
                409,
            ),
            (HeyHoError::InvalidFormat("bad json".into()), "HH-E009", 422),
            (
                HeyHoError::IntegrityError("crc mismatch".into()),
                "HH-E010",
                422,
            ),
            (HeyHoError::NotFound("item ch99".into()), "HH-E011", 404),
            (HeyHoError::Other("unexpected".into()), "HH-E012", 500),
        ];

        for (err, expected_code, expected_status) in cases {
            assert_eq!(err.code(), expected_code);
            assert_eq!(err.http_status(), expected_status);
            assert!(!err.remediation_hint().is_empty());
            let diag = err.formatted_diagnostic();
            assert!(diag.contains(expected_code));
            assert!(diag.contains("Hint:"));
        }
    }
}
