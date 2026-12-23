# Hey-Ho Desktop (`src-tauri/`)

Optional **MIT OR Apache-2.0** Tauri v2 native desktop shell wrapping:

- `heyho-core`
- `heyho-formats`
- `heyho-engines`
- `crates/heyho-cli/assets/studio.html`

## Why Excluded From Default Workspace?

`src-tauri` is intentionally listed in root `Cargo.toml` under `[workspace] exclude = ["src-tauri"]` so that:

1. Headless Linux servers, HPC nodes, and offline environments compile and test all 4 pure-Rust core crates (`cargo test --workspace`, `cargo build --release --bin hey-ho`) with **zero crates.io network access** and **zero WebKitGTK/GTK3 system dependencies**.
2. GitHub Actions (`v*` tags or `workflow_dispatch`) builds native macOS (WKWebView), Windows (WebView2), and Linux (WebKitGTK) installers cleanly.

## Building Locally (Desktop OS with WebView Toolchain)

```bash
cd src-tauri
cargo tauri build
```
