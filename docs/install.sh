#!/usr/bin/env bash
# Hey-Ho Graceful User-Space Installer for Linux & macOS
# Dual-licensed under MIT OR Apache-2.0
# Installs the pure-Rust (std-only, 0 external deps) `hey-ho` CLI & Studio binary
# strictly inside user-space (~/.local by default; NEVER requires sudo/root).
set -euo pipefail

HEYHO_REPO="${HEYHO_REPO:-Yonatan-Ariel-Wolberg/hey-ho}"
HEYHO_VERSION="${HEYHO_VERSION:-latest}"
HEYHO_PREFIX="${HEYHO_PREFIX:-${HOME}/.local}"
HEYHO_FROM_SOURCE="${HEYHO_FROM_SOURCE:-0}"
HEYHO_LOCAL_REPO="${HEYHO_LOCAL_REPO:-}"
HEYHO_MODIFY_PATH="${HEYHO_MODIFY_PATH:-1}"
HEYHO_DESKTOP_ENTRY="${HEYHO_DESKTOP_ENTRY:-0}"
HEYHO_DRY_RUN="${HEYHO_DRY_RUN:-0}"
HEYHO_ASSUME_YES="${HEYHO_ASSUME_YES:-0}"
HEYHO_ALLOW_ROOT="${HEYHO_ALLOW_ROOT:-0}"

MARKER_BEGIN="# >>> hey-ho initialize >>>"
MARKER_END="# <<< hey-ho initialize <<<"

usage() {
  cat <<'EOF'
Hey-Ho Graceful Installer (Linux / macOS — 100% User-Space, Zero sudo)

Usage:
  install.sh [options]

Options:
  --prefix <dir>       Install prefix (default: ~/.local; binary -> <prefix>/bin/hey-ho)
  --version <ver>      Release tag (e.g. v0.1.0) or "latest" (default: latest)
  --repo <owner/repo>  GitHub repository (default: Yonatan-Ariel-Wolberg/hey-ho)
  --source             Build from GitHub source via cargo (pure Rust std, 0 external deps)
  --local <dir>        Offline install from a local git clone of hey-ho (zero network)
  --no-path            Do not edit ~/.bashrc, ~/.zshrc, or ~/.profile
  --desktop-entry      Install a user-space app launcher (Linux .desktop / macOS .command)
  --dry-run            Preview every file and PATH change without writing anything
  -y, --yes            Non-interactive mode (no prompts)
  --allow-root         Permit installation when running as UID 0 (not recommended)
  -h, --help           Show this help message

Uninstall cleanly anytime:
  hey-ho-uninstall              (installed offline at <prefix>/bin/hey-ho-uninstall)
  hey-ho uninstall --dry-run    (preview uninstall from the binary itself)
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
    --local)
      HEYHO_LOCAL_REPO="${2:?missing value for --local}"
      shift 2
      ;;
    --no-path)
      HEYHO_MODIFY_PATH=0
      shift
      ;;
    --desktop-entry)
      HEYHO_DESKTOP_ENTRY=1
      shift
      ;;
    --dry-run)
      HEYHO_DRY_RUN=1
      shift
      ;;
    -y|--yes)
      HEYHO_ASSUME_YES=1
      shift
      ;;
    --allow-root)
      HEYHO_ALLOW_ROOT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[hey-ho] unknown option: %s\n' "$1" >&2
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

# Reject ASCII control characters (0x01-0x1F, 0x7F), newlines, carriage returns, and tabs
validate_safe_path() {
  local label="$1"
  local val="$2"
  [[ -n "$val" ]] || fail "${label} must not be empty."
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* || "$val" == *$'\t'* ]]; then
    fail "Invalid ${label}: control characters or newlines are not permitted."
  fi
  if LC_ALL=C printf '%s' "$val" | LC_ALL=C grep -q '[[:cntrl:]]'; then
    fail "Invalid ${label}: control characters are not permitted."
  fi
}

# POSIX-safe single-quote escaping: replaces every ' with '\'' and wraps in '...'
sh_sq() {
  local s="$1" out="" head="" q="'"
  while [[ "$s" == *"$q"* ]]; do
    head="${s%%"$q"*}"
    out="${out}${head}'\\''"
    s="${s#*"$q"}"
  done
  printf "'%s%s'" "$out" "$s"
}

# FreeDesktop .desktop Exec= double-quoted argument escaping
# Escapes \, ", $, ` (double-escaped for Desktop Entry string unescaping) and % -> %%
desktop_exec_quote() {
  local s="$1"
  s="${s//\\/\\\\\\\\}"
  s="${s//\"/\\\\\"}"
  s="${s//\$/\\\\\$}"
  s="${s//\`/\\\\\`}"
  s="${s//%/%%}"
  printf '"%s"' "$s"
}

if [[ "$(id -u)" -eq 0 && "$HEYHO_ALLOW_ROOT" != "1" ]]; then
  fail "Refusing to run as root (hey-ho installs cleanly in user-space without sudo). Re-run as your normal user, or pass --allow-root."
fi

validate_safe_path "--prefix" "$HEYHO_PREFIX"
[[ "$HEYHO_PREFIX" != -* ]] || fail "Invalid install prefix (cannot start with '-'): ${HEYHO_PREFIX}"

if [[ -n "$HEYHO_LOCAL_REPO" ]]; then
  validate_safe_path "--local" "$HEYHO_LOCAL_REPO"
fi

if [[ ! "$HEYHO_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  fail "Invalid --repo format (expected owner/repo): ${HEYHO_REPO}"
fi
validate_safe_path "--version" "$HEYHO_VERSION"
if [[ "$HEYHO_VERSION" =~ [[:space:]] || "$HEYHO_VERSION" == *".."* ]]; then
  fail "Invalid --version value: ${HEYHO_VERSION}"
fi

# Resolve relative --prefix cleanly
case "$HEYHO_PREFIX" in
  /*) ;;
  *)  HEYHO_PREFIX="${PWD}/${HEYHO_PREFIX}" ;;
esac
HEYHO_PREFIX="${HEYHO_PREFIX%/}"
validate_safe_path "resolved --prefix" "$HEYHO_PREFIX"
[[ -n "$HEYHO_PREFIX" && "$HEYHO_PREFIX" != "/" ]] || fail "Invalid install prefix: ${HEYHO_PREFIX}"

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

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

verify_sha256() {
  local file="$1"
  local checksum_file="$2"
  local expected actual
  expected="$(awk '{print $1}' "$checksum_file" | head -n 1)"
  [[ -z "$expected" ]] && return 0
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum -- "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 -- "$file" | awk '{print $1}')"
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
    curl -fsSL --retry 2 -o "$dest" -- "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$dest" -- "$url"
  else
    return 1
  fi
}

stop_running_heyho() {
  local bin_path="${HEYHO_PREFIX}/bin/hey-ho"
  if command -v pgrep >/dev/null 2>&1; then
    local pids pid
    pids="$(pgrep -u "$(id -u)" -f -- "${bin_path} serve" 2>/dev/null || true)"
    if [[ -n "$pids" ]]; then
      if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
        log "[dry-run] Would gracefully stop running hey-ho server PIDs: ${pids}"
      else
        log "Gracefully stopping running hey-ho server before upgrade..."
        while IFS= read -r pid; do
          [[ "$pid" =~ ^[0-9]+$ ]] && kill -TERM -- "$pid" 2>/dev/null || true
        done <<< "$pids"
        sleep 1
      fi
    fi
  fi
}

install_binary() {
  local src="$1"
  local bin_dir="${HEYHO_PREFIX}/bin"
  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would install executable -> ${bin_dir}/hey-ho"
    return 0
  fi
  mkdir -p -- "$bin_dir"
  local tmp_dest="${bin_dir}/.hey-ho.tmp.$$"
  cp -- "$src" "$tmp_dest"
  chmod -- 0755 "$tmp_dest"
  mv -f -- "$tmp_dest" "${bin_dir}/hey-ho"
  log "Installed binary -> ${bin_dir}/hey-ho"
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
  [[ -z "$found" ]] && return 1
  install_binary "$found"
  return 0
}

install_from_local() {
  local repo_dir="$1"
  [[ -f "${repo_dir}/Cargo.toml" ]] || fail "Not a hey-ho repository: ${repo_dir}"
  local prebuilt="${repo_dir}/target/release/hey-ho"
  if [[ -x "$prebuilt" ]]; then
    log "Using existing local release binary: ${prebuilt}"
    install_binary "$prebuilt"
  else
    command -v cargo >/dev/null 2>&1 || fail "cargo is required to build from local source."
    if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
      log "[dry-run] Would run: cargo build --release --offline --bin hey-ho in ${repo_dir}"
      install_binary "${prebuilt}"
    else
      log "Building pure-Rust release binary offline from ${repo_dir}..."
      (cd -- "$repo_dir" && cargo build --release --offline --bin hey-ho)
      install_binary "$prebuilt"
    fi
  fi
}

install_from_source() {
  local workdir="$1"
  command -v cargo >/dev/null 2>&1 || fail "cargo is required to build from source. Install Rust (https://rustup.rs) first."
  command -v git >/dev/null 2>&1 || fail "git is required to clone ${HEYHO_REPO}."

  local repo_url="https://github.com/${HEYHO_REPO}.git"
  local src_dir="${workdir}/src"
  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would clone ${repo_url} and build with cargo build --release --bin hey-ho"
    install_binary "${src_dir}/target/release/hey-ho"
    return 0
  fi
  log "Cloning ${repo_url} (pure Rust std-only, 0 external crates.io deps)..."
  if [[ "$HEYHO_VERSION" != "latest" ]]; then
    git clone --depth 1 --branch "$HEYHO_VERSION" -- "$repo_url" "$src_dir"
  else
    git clone --depth 1 -- "$repo_url" "$src_dir"
  fi

  log "Building optimized release binary (cargo build --release --bin hey-ho)..."
  (cd -- "$src_dir" && cargo build --release --bin hey-ho)
  install_binary "${src_dir}/target/release/hey-ho"
}

write_bundled_uninstaller() {
  local share_dir="${HEYHO_PREFIX}/share/hey-ho"
  local uninst_path="${share_dir}/uninstall.sh"
  local bin_link="${HEYHO_PREFIX}/bin/hey-ho-uninstall"

  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would install offline uninstaller -> ${uninst_path}"
    log "[dry-run] Would install uninstall command  -> ${bin_link}"
    return 0
  fi

  mkdir -p -- "$share_dir" "${HEYHO_PREFIX}/bin"

  local script_dir=""
  if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
  fi

  if [[ -n "$HEYHO_LOCAL_REPO" && -f "${HEYHO_LOCAL_REPO}/docs/uninstall.sh" ]]; then
    cp -- "${HEYHO_LOCAL_REPO}/docs/uninstall.sh" "$uninst_path"
  elif [[ -n "$script_dir" && -f "${script_dir}/uninstall.sh" ]]; then
    cp -- "${script_dir}/uninstall.sh" "$uninst_path"
  elif download_file "https://raw.githubusercontent.com/${HEYHO_REPO}/main/docs/uninstall.sh" "$uninst_path" 2>/dev/null; then
    :
  else
    # Self-contained offline fallback uninstaller
    cat > "$uninst_path" <<'FALLBACK_EOF'
#!/usr/bin/env bash
set -euo pipefail
PREFIX="${HEYHO_PREFIX:-${HOME}/.local}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix) PREFIX="${2:?missing value for --prefix}"; shift 2 ;;
    *) shift ;;
  esac
done
if [[ -z "$PREFIX" || "$PREFIX" == "/" || "$PREFIX" == "$HOME" || "$PREFIX" == *$'\n'* || "$PREFIX" == *$'\r'* ]]; then
  printf '[hey-ho] error: refusing unsafe prefix\n' >&2
  exit 1
fi
rm -f -- "${PREFIX}/bin/hey-ho" "${PREFIX}/bin/hey-ho-uninstall"
rm -rf -- "${PREFIX}/share/hey-ho"
printf '[hey-ho] Removed hey-ho from %s\n' "$PREFIX"
FALLBACK_EOF
  fi
  chmod -- 0755 "$uninst_path"

  local sq_uninst sq_prefix
  sq_uninst="$(sh_sq "$uninst_path")"
  sq_prefix="$(sh_sq "$HEYHO_PREFIX")"
  cat > "$bin_link" <<EOF
#!/usr/bin/env bash
exec ${sq_uninst} --prefix ${sq_prefix} "\$@"
EOF
  chmod -- 0755 "$bin_link"
  log "Installed offline uninstaller -> ${bin_link}"
}

detect_shell_rc() {
  local shell_name
  shell_name="$(basename -- "${SHELL:-sh}")"
  case "$shell_name" in
    zsh)  printf '%s' "${HOME}/.zshrc" ;;
    bash)
      if [[ "$(uname -s)" == "Darwin" && ! -f "${HOME}/.bashrc" ]]; then
        printf '%s' "${HOME}/.bash_profile"
      else
        printf '%s' "${HOME}/.bashrc"
      fi
      ;;
    *)    printf '%s' "${HOME}/.profile" ;;
  esac
}

configure_shell_path() {
  local rc_file="$1"
  local bin_dir="${HEYHO_PREFIX}/bin"
  local sq_bin_dir
  sq_bin_dir="$(sh_sq "$bin_dir")"

  if [[ "$HEYHO_MODIFY_PATH" != "1" ]]; then
    log "Skipping shell PATH modification (--no-path)."
    return 0
  fi

  if [[ -f "$rc_file" ]] && grep -Fq -- "$MARKER_BEGIN" "$rc_file"; then
    log "PATH block already configured in ${rc_file}."
    return 0
  fi

  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would append marked PATH block to ${rc_file}: _heyho_bin=${sq_bin_dir}"
    return 0
  fi

  touch -- "$rc_file"
  {
    printf '\n%s\n' "$MARKER_BEGIN"
    printf '_heyho_bin=%s\n' "$sq_bin_dir"
    printf 'case ":$PATH:" in\n'
    printf '  *":${_heyho_bin}:"*) ;;\n'
    printf '  *) export PATH="${_heyho_bin}:$PATH" ;;\n'
    printf 'esac\n'
    printf 'unset _heyho_bin\n'
    printf '%s\n' "$MARKER_END"
  } >> "$rc_file"
  log "Added reversible PATH block to ${rc_file}"
}

HEYHO_LAUNCHER=""
HEYHO_WORKDIR=""

install_desktop_launcher() {
  local os
  os="$(uname -s)"
  HEYHO_LAUNCHER=""
  if [[ "$HEYHO_DESKTOP_ENTRY" != "1" ]]; then
    return 0
  fi

  if [[ "$os" == "Linux" ]]; then
    HEYHO_LAUNCHER="${HOME}/.local/share/applications/hey-ho.desktop"
    if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
      log "[dry-run] Would write Linux desktop launcher -> ${HEYHO_LAUNCHER}"
      return 0
    fi
    local quoted_exec
    quoted_exec="$(desktop_exec_quote "${HEYHO_PREFIX}/bin/hey-ho")"
    mkdir -p -- "$(dirname -- "$HEYHO_LAUNCHER")"
    cat > "$HEYHO_LAUNCHER" <<EOF
[Desktop Entry]
Type=Application
Name=Hey-Ho Studio
Comment=Pure-Rust Offline Publishing Suite (127.0.0.1)
Exec=${quoted_exec} serve --port 0
Terminal=true
Categories=Office;Publishing;TextEditor;
EOF
    log "Installed Linux desktop launcher -> ${HEYHO_LAUNCHER}"
  elif [[ "$os" == "Darwin" ]]; then
    HEYHO_LAUNCHER="${HOME}/Applications/Hey-Ho.command"
    if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
      log "[dry-run] Would write macOS user launcher -> ${HEYHO_LAUNCHER}"
      return 0
    fi
    local sq_bin
    sq_bin="$(sh_sq "${HEYHO_PREFIX}/bin/hey-ho")"
    mkdir -p -- "$(dirname -- "$HEYHO_LAUNCHER")"
    cat > "$HEYHO_LAUNCHER" <<EOF
#!/usr/bin/env bash
exec ${sq_bin} serve --port 0
EOF
    chmod -- 0755 "$HEYHO_LAUNCHER"
    log "Installed macOS launcher -> ${HEYHO_LAUNCHER}"
  fi
}

write_manifest() {
  local rc_file="$1"
  local launcher="$2"
  local version_str="$3"
  local manifest="${HEYHO_PREFIX}/share/hey-ho/install-manifest.json"
  local now_utc
  now_utc="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would write install manifest -> ${manifest}"
    return 0
  fi

  local rc_json="[]"
  if [[ "$HEYHO_MODIFY_PATH" == "1" && -n "$rc_file" ]]; then
    rc_json="[\"$(json_escape "$rc_file")\"]"
  fi

  mkdir -p -- "$(dirname -- "$manifest")"
  cat > "$manifest" <<EOF
{
  "app": "hey-ho",
  "version": "$(json_escape "$version_str")",
  "os": "$(uname -s)",
  "prefix": "$(json_escape "$HEYHO_PREFIX")",
  "binary": "$(json_escape "${HEYHO_PREFIX}/bin/hey-ho")",
  "uninstaller_bin": "$(json_escape "${HEYHO_PREFIX}/bin/hey-ho-uninstall")",
  "uninstaller_script": "$(json_escape "${HEYHO_PREFIX}/share/hey-ho/uninstall.sh")",
  "desktop_entry": "$(json_escape "$launcher")",
  "rc_files": ${rc_json},
  "installed_at_utc": "${now_utc}"
}
EOF
  log "Wrote install manifest -> ${manifest}"
}

main() {
  local target rc_file version_str
  HEYHO_WORKDIR="$(mktemp -d)"
  trap 'if [[ -n "${HEYHO_WORKDIR:-}" ]]; then rm -rf -- "$HEYHO_WORKDIR"; fi' EXIT

  target="$(detect_target)"
  log "Detected target: ${target} (prefix: ${HEYHO_PREFIX}, user-space only)"

  stop_running_heyho

  if [[ -n "$HEYHO_LOCAL_REPO" ]]; then
    install_from_local "$HEYHO_LOCAL_REPO"
  elif [[ "$HEYHO_FROM_SOURCE" == "1" ]]; then
    install_from_source "$HEYHO_WORKDIR"
  else
    if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
      log "[dry-run] Would try prebuilt release for ${target}, else build from pure-Rust source."
      install_binary "${HEYHO_WORKDIR}/hey-ho"
    elif ! install_from_release "$HEYHO_WORKDIR" "$target"; then
      log "No prebuilt release asset found for ${target}; falling back to pure-Rust source build..."
      install_from_source "$HEYHO_WORKDIR"
    fi
  fi

  write_bundled_uninstaller
  rc_file="$(detect_shell_rc)"
  configure_shell_path "$rc_file"
  install_desktop_launcher

  version_str="0.1.0"
  local installed="${HEYHO_PREFIX}/bin/hey-ho"
  if [[ "$HEYHO_DRY_RUN" != "1" && -x "$installed" ]]; then
    version_str="$("${installed}" --version 2>/dev/null || printf '0.1.0')"
    log "Verified: ${version_str}"
  fi
  write_manifest "$rc_file" "$HEYHO_LAUNCHER" "$version_str"

  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "Dry-run complete: zero files were written or modified."
  else
    log "Install complete! Run: hey-ho serve --port 0"
    log "Graceful uninstall anytime: hey-ho-uninstall (or hey-ho uninstall --dry-run)"
  fi
}

main "$@"
