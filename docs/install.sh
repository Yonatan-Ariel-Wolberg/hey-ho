#!/usr/bin/env bash
# Hey-Ho Installer for Linux & macOS
# Dual-licensed under MIT OR Apache-2.0
# Installs the pure-Rust (std-only, 0 external deps) `hey-ho` CLI & Studio binary.
set -euo pipefail

HEYHO_REPO="${HEYHO_REPO:-Yonatan-Ariel-Wolberg/hey-ho}"
HEYHO_VERSION="${HEYHO_VERSION:-latest}"
HEYHO_PREFIX="${HEYHO_PREFIX:-${HOME}/.local}"
HEYHO_FROM_SOURCE="${HEYHO_FROM_SOURCE:-0}"

usage() {
  cat <<'EOF'
Hey-Ho Installer (Linux / macOS)

Usage:
  install.sh [options]

Options:
  --prefix <dir>      Install prefix (default: ~/.local; binary goes to <prefix>/bin/hey-ho)
  --version <ver>     Release tag (e.g. v0.1.0) or "latest" (default: latest)
  --repo <owner/repo> GitHub repository (default: Yonatan-Ariel-Wolberg/hey-ho)
  --source            Force pure-Rust source build via cargo (0 external deps)
  -h, --help          Show this help message

Environment variables:
  HEYHO_PREFIX, HEYHO_VERSION, HEYHO_REPO, HEYHO_FROM_SOURCE=1
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      HEYHO_PREFIX="${2:?missing value for --prefix}"
      shift 2
      ;;
    --version)
      HEYHO_VERSION="${2:?missing value for --version}"
      shift 2
      ;;
    --repo)
      HEYHO_REPO="${2:?missing value for --repo}"
      shift 2
      ;;
    --source)
      HEYHO_FROM_SOURCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown option: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

log() {
  printf '[hey-ho] %s\n' "$*"
}

fail() {
  printf '[hey-ho] error: %s\n' "$*" >&2
  exit 1
}

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)  os="unknown-linux-gnu" ;;
    Darwin) os="apple-darwin" ;;
    *)      fail "Unsupported OS: ${os}. Use --source with Rust/Cargo installed." ;;
  esac

  case "$arch" in
    x86_64|amd64)   arch="x86_64" ;;
    aarch64|arm64)  arch="aarch64" ;;
    *)              fail "Unsupported architecture: ${arch}. Use --source with Rust/Cargo installed." ;;
  esac

  printf '%s-%s' "$arch" "$os"
}

verify_sha256() {
  local file="$1"
  local checksum_file="$2"
  local expected actual
  expected="$(awk '{print $1}' "$checksum_file" | head -n 1)"
  if [[ -z "$expected" ]]; then
    return 0
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    log "Warning: sha256sum/shasum not found; skipping checksum verification."
    return 0
  fi
  if [[ "$actual" != "$expected" ]]; then
    fail "SHA-256 mismatch for ${file} (expected ${expected}, got ${actual})"
  fi
  log "SHA-256 checksum verified."
}

download_file() {
  local url="$1"
  local dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" "$url"
  else
    return 1
  fi
}

install_binary() {
  local src="$1"
  local bin_dir="${HEYHO_PREFIX}/bin"
  mkdir -p "$bin_dir"
  local tmp_dest="${bin_dir}/.hey-ho.tmp.$$"
  cp "$src" "$tmp_dest"
  chmod 0755 "$tmp_dest"
  mv -f "$tmp_dest" "${bin_dir}/hey-ho"
  log "Installed binary to ${bin_dir}/hey-ho"
}

install_from_release() {
  local workdir="$1"
  local target="$2"
  local base_url asset_url sha_url archive

  if [[ "$HEYHO_VERSION" == "latest" ]]; then
    base_url="https://github.com/${HEYHO_REPO}/releases/latest/download"
    archive="hey-ho-${target}.tar.gz"
  else
    base_url="https://github.com/${HEYHO_REPO}/releases/download/${HEYHO_VERSION}"
    archive="hey-ho-${HEYHO_VERSION}-${target}.tar.gz"
  fi

  asset_url="${base_url}/${archive}"
  sha_url="${asset_url}.sha256"

  log "Checking prebuilt release asset: ${asset_url}"
  if ! download_file "$asset_url" "${workdir}/${archive}" 2>/dev/null; then
    return 1
  fi

  if download_file "$sha_url" "${workdir}/${archive}.sha256" 2>/dev/null; then
    verify_sha256 "${workdir}/${archive}" "${workdir}/${archive}.sha256"
  fi

  tar -xzf "${workdir}/${archive}" -C "$workdir"
  local found
  found="$(find "$workdir" -type f -name 'hey-ho' | head -n 1)"
  if [[ -z "$found" ]]; then
    return 1
  fi
  install_binary "$found"
  return 0
}

install_from_source() {
  local workdir="$1"
  command -v cargo >/dev/null 2>&1 || fail "cargo is required to build from source. Install Rust (rustup.rs) first."
  command -v git >/dev/null 2>&1 || fail "git is required to clone ${HEYHO_REPO}."

  local repo_url="https://github.com/${HEYHO_REPO}.git"
  local src_dir="${workdir}/src"
  log "Cloning ${repo_url} (pure Rust std-only, 0 external crates.io deps)..."
  if [[ "$HEYHO_VERSION" != "latest" ]]; then
    git clone --depth 1 --branch "$HEYHO_VERSION" "$repo_url" "$src_dir"
  else
    git clone --depth 1 "$repo_url" "$src_dir"
  fi

  log "Building optimized release binary (cargo build --release --bin hey-ho)..."
  (cd "$src_dir" && cargo build --release --bin hey-ho)
  install_binary "${src_dir}/target/release/hey-ho"
}

main() {
  local workdir target
  workdir="$(mktemp -d)"
  trap 'rm -rf "$workdir"' EXIT

  target="$(detect_target)"
  log "Detected target: ${target}"

  if [[ "$HEYHO_FROM_SOURCE" == "1" ]]; then
    install_from_source "$workdir"
  else
    if ! install_from_release "$workdir" "$target"; then
      log "No prebuilt release asset found for ${target}; falling back to pure-Rust source build..."
      install_from_source "$workdir"
    fi
  fi

  local installed="${HEYHO_PREFIX}/bin/hey-ho"
  if "${installed}" --version >/dev/null 2>&1; then
    log "Verified: $("${installed}" --version)"
  fi

  case ":${PATH}:" in
    *":${HEYHO_PREFIX}/bin:"*) ;;
    *)
      printf '\nAdd %s/bin to your PATH to invoke `hey-ho` directly:\n' "${HEYHO_PREFIX}"
      printf '  export PATH="%s/bin:$PATH"\n' "${HEYHO_PREFIX}"
      ;;
  esac
  log "Quick start: hey-ho serve --port 0"
}

main "$@"
