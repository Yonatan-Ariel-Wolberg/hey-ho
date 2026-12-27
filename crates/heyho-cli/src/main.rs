//! **`hey-ho` CLI Binary Entry Point** — delegates to `heyho_cli::run_cli()`.

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    heyho_cli::run_cli()
}
