//! **Hey-Ho Desktop (`src-tauri`)** — Tauri v2 Build Script.
//!
//! - **Crate / Layer:** `heyho-desktop` (`src-tauri`, optional native desktop shell)
//! - **License:** `MIT OR Apache-2.0`
//! - **Dependencies:** `tauri-build` v2 (build-time only; core workspace remains 0 external crates.io deps)
//! - **Rootless & Safety Invariants:** `#![forbid(unsafe_code)]`; build-time asset/config metadata only, zero privileged ops
//! - **Purpose:** Invokes `tauri_build::build()` to generate Tauri v2 context/IPC metadata from `tauri.conf.json`.

#![forbid(unsafe_code)]

fn main() {
    // Emit Cargo rerun directives and compile-time Tauri v2 window/CSP context from `tauri.conf.json`.
    tauri_build::build();
}
