#!/usr/bin/env bash
# Hey-Ho RigCheck — Interactive Step-by-Step Setup Wizard (Linux & macOS)
# Dual-licensed under MIT OR Apache-2.0
# Strictly user-space (zero sudo/root), zero telemetry, offline-ready.
set -euo pipefail

WIZ_PREFIX="${HEYHO_PREFIX:-${HOME}/.local}"
WIZ_VERSION="${HEYHO_VERSION:-latest}"
WIZ_REPO="${HEYHO_REPO:-Yonatan-Ariel-Wolberg/hey-ho}"
WIZ_LOCAL_REPO="${HEYHO_LOCAL_REPO:-}"
WIZ_FROM_SOURCE="${HEYHO_FROM_SOURCE:-0}"
WIZ_ADD_PATH=1
WIZ_DESKTOP_ENTRY=1
WIZ_DESKTOP_EXPLICIT=0
WIZ_PATH_EXPLICIT=0
WIZ_PASSWORD_GATE=0
WIZ_PASSWORD_EXPLICIT=0
WIZ_DRY_RUN=0
WIZ_NON_INTERACTIVE=0
WIZ_ALLOW_ROOT=0

usage() {
  cat <<'EOF'
Hey-Ho RigCheck — Interactive Setup Wizard (Linux / macOS · Zero sudo · User-Space)

Usage:
  install-wizard.sh [options]

Options:
  --prefix <dir>        Target install directory (default: ~/.local)
  --non-interactive     Run without interactive prompts using defaults/flags
  -y, --yes             Alias for --non-interactive
  --dry-run             Preview every check, file, and PATH action without writing
  --no-path             Skip reversible shell PATH update (~/.bashrc, ~/.zshrc, etc.)
  --no-desktop          Skip user-space desktop launcher (.desktop / .command)
  --desktop-entry       Explicitly enable user-space desktop launcher
  --password-gate       Enable default CipherGate Password Gate policy (PBKDF2 600k)
  --no-password-gate    Keep CipherGate Password Gate optional per project
  --version <ver>       Release tag (e.g. v0.1.0) or "latest" (default: latest)
  --repo <owner/repo>   Release repository (default: Yonatan-Ariel-Wolberg/hey-ho)
  --local <dir>         Offline install from a local hey-ho repository checkout
  --source              Build from source via cargo (pure Rust std, 0 external deps)
  --allow-root          Allow UID 0 execution (not recommended)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      WIZ_PREFIX="${2:?missing value for --prefix}"
      shift 2
      ;;
    --non-interactive|-y|--yes)
      WIZ_NON_INTERACTIVE=1
      shift
      ;;
    --dry-run)
      WIZ_DRY_RUN=1
      shift
      ;;
    --no-path)
      WIZ_ADD_PATH=0
      WIZ_PATH_EXPLICIT=1
      shift
      ;;
    --no-desktop)
      WIZ_DESKTOP_ENTRY=0
      WIZ_DESKTOP_EXPLICIT=1
      shift
      ;;
    --desktop-entry)
      WIZ_DESKTOP_ENTRY=1
      WIZ_DESKTOP_EXPLICIT=1
      shift
      ;;
    --password-gate)
      WIZ_PASSWORD_GATE=1
      WIZ_PASSWORD_EXPLICIT=1
      shift
      ;;
    --no-password-gate)
      WIZ_PASSWORD_GATE=0
      WIZ_PASSWORD_EXPLICIT=1
      shift
      ;;
    --version)
      WIZ_VERSION="${2:?missing value for --version}"
      shift 2
      ;;
    --repo)
      WIZ_REPO="${2:?missing value for --repo}"
      shift 2
      ;;
    --local)
      WIZ_LOCAL_REPO="${2:?missing value for --local}"
      shift 2
      ;;
    --source)
      WIZ_FROM_SOURCE=1
      shift
      ;;
    --allow-root)
      WIZ_ALLOW_ROOT=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[hey-ho-carekit] unknown option: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

log() {
  printf '[hey-ho-carekit] %s\n' "$*"
}

fail() {
  printf '[hey-ho-carekit] error: %s\n' "$*" >&2
  exit 1
}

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

sh_sq() {
  local s="$1"
  printf "'%s'" "${s//\'/\'\\\'\'}"
}

is_interactive() {
  [[ "$WIZ_NON_INTERACTIVE" != "1" && -t 0 ]]
}

prompt_yn() {
  local question="$1"
  local default_val="$2"
  local hint="[Y/n]"
  [[ "$default_val" == "0" ]] && hint="[y/N]"
  if ! is_interactive; then
    return $(( default_val == 1 ? 0 : 1 ))
  fi
  local reply=""
  printf '%s %s ' "$question" "$hint"
  IFS= read -r reply || true
  if [[ -z "$reply" ]]; then
    return $(( default_val == 1 ? 0 : 1 ))
  fi
  case "$reply" in
    y|Y|yes|YES) return 0 ;;
    *)           return 1 ;;
  esac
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

check_disk_mb() {
  local probe="$1"
  while [[ ! -d "$probe" && "$probe" != "/" ]]; do
    probe="$(dirname -- "$probe")"
  done
  if command -v df >/dev/null 2>&1; then
    df -Pk -- "$probe" 2>/dev/null | awk 'NR==2 {printf "%d", int($4/1024)}' || printf '0'
  else
    printf '0'
  fi
}

if [[ "$(id -u)" -eq 0 && "$WIZ_ALLOW_ROOT" != "1" ]]; then
  fail "Refusing to run as root (Hey-Ho installs strictly in user-space without sudo). Re-run as a normal user or pass --allow-root."
fi

validate_safe_path "--prefix" "$WIZ_PREFIX"
[[ "$WIZ_PREFIX" != -* ]] || fail "Invalid --prefix (cannot start with '-'): ${WIZ_PREFIX}"
if [[ -n "$WIZ_LOCAL_REPO" ]]; then
  validate_safe_path "--local" "$WIZ_LOCAL_REPO"
fi
if [[ ! "$WIZ_REPO" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]]; then
  fail "Invalid --repo format (expected owner/repo): ${WIZ_REPO}"
fi

printf '\n'
printf '==================================================================\n'
printf '  Hey-Ho RigCheck — Guided Interactive Setup Wizard\n'
printf '  License: MIT OR Apache-2.0 · Zero sudo · Loopback 127.0.0.1\n'
printf '==================================================================\n\n'

# STEP 1: System, Architecture, Disk & Toolchain Check
printf 'Step 1/6 — System & Environment Pre-Flight Check\n'
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
TARGET_TRIPLE="${ARCH_NAME}-${OS_NAME}"
case "${OS_NAME}:${ARCH_NAME}" in
  Linux:x86_64|Linux:amd64)     TARGET_TRIPLE="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64|Linux:arm64)    TARGET_TRIPLE="aarch64-unknown-linux-gnu" ;;
  Darwin:x86_64|Darwin:amd64)   TARGET_TRIPLE="x86_64-apple-darwin" ;;
  Darwin:aarch64|Darwin:arm64)  TARGET_TRIPLE="aarch64-apple-darwin" ;;
esac
log "OS / Arch     : ${OS_NAME} / ${ARCH_NAME} (${TARGET_TRIPLE})"

RUST_STATUS="not installed (prebuilt release binary will be used)"
if command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1; then
  RUST_STATUS="$(rustc --version 2>/dev/null || printf 'rustc present') | $(cargo --version 2>/dev/null || printf 'cargo present')"
fi
log "Rust Toolchain: ${RUST_STATUS}"

NET_TOOL="none"
if command -v curl >/dev/null 2>&1; then
  NET_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
  NET_TOOL="wget"
fi
log "Downloader    : ${NET_TOOL} (offline --local installs need zero network)"

# STEP 2: Install Directory Selection
printf '\nStep 2/6 — Install Directory (User-Space Prefix)\n'
if is_interactive; then
  printf 'Enter install prefix [%s]: ' "$WIZ_PREFIX"
  IFS= read -r custom_prefix || true
  if [[ -n "$custom_prefix" ]]; then
    WIZ_PREFIX="$custom_prefix"
  fi
fi

validate_safe_path "install prefix" "$WIZ_PREFIX"
[[ "$WIZ_PREFIX" != -* ]] || fail "Invalid install prefix: ${WIZ_PREFIX}"
case "$WIZ_PREFIX" in
  /*) ;;
  *)  WIZ_PREFIX="${PWD}/${WIZ_PREFIX}" ;;
esac
WIZ_PREFIX="${WIZ_PREFIX%/}"
validate_safe_path "resolved install prefix" "$WIZ_PREFIX"
[[ -n "$WIZ_PREFIX" && "$WIZ_PREFIX" != "/" ]] || fail "Refusing unsafe install prefix: ${WIZ_PREFIX}"

FREE_MB="$(check_disk_mb "$WIZ_PREFIX")"
log "Install Prefix: ${WIZ_PREFIX} (available disk: ${FREE_MB} MB)"
if [[ "$FREE_MB" =~ ^[0-9]+$ && "$FREE_MB" -gt 0 && "$FREE_MB" -lt 100 ]]; then
  log "Warning: low free disk space (${FREE_MB} MB); >= 100 MB recommended."
fi

if [[ -x "${WIZ_PREFIX}/bin/hey-ho" ]]; then
  log "Existing binary detected at ${WIZ_PREFIX}/bin/hey-ho (will upgrade cleanly in place)."
fi

# STEP 3: Shell PATH & Desktop Shortcut
printf '\nStep 3/6 — Shell PATH & Desktop Shortcut\n'
SHELL_RC="$(detect_shell_rc)"
if [[ "$WIZ_PATH_EXPLICIT" != "1" ]] && is_interactive; then
  if prompt_yn "Add ${WIZ_PREFIX}/bin to reversible PATH block in ${SHELL_RC}?" 1; then
    WIZ_ADD_PATH=1
  else
    WIZ_ADD_PATH=0
  fi
fi

if [[ "$WIZ_DESKTOP_EXPLICIT" != "1" ]] && is_interactive; then
  if prompt_yn "Install user-space desktop launcher (Linux .desktop / macOS .command)?" 1; then
    WIZ_DESKTOP_ENTRY=1
  else
    WIZ_DESKTOP_ENTRY=0
  fi
fi

# STEP 4: Optional CipherGate Project Password Gate Defaults
printf '\nStep 4/6 — Optional CipherGate Project Password Gate Defaults\n'
CONFIG_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/hey-ho"
SECURITY_CFG="${CONFIG_DIR}/security-defaults.json"
if [[ "$WIZ_PASSWORD_EXPLICIT" != "1" ]] && is_interactive; then
  if prompt_yn "Initialize default CipherGate Password Gate policy (PBKDF2-HMAC-SHA256 600,000 iter + lockout backoff) in ${SECURITY_CFG}?" 0; then
    WIZ_PASSWORD_GATE=1
  else
    WIZ_PASSWORD_GATE=0
  fi
fi

# STEP 5: Confirmation Summary
printf '\nStep 5/6 — Installation Summary\n'
printf '  Mode                : %s\n' "$([[ "$WIZ_DRY_RUN" == "1" ]] && printf 'DRY-RUN (zero writes)' || printf 'LIVE (user-space, zero sudo)')"
printf '  Target Triple       : %s\n' "$TARGET_TRIPLE"
printf '  Install Prefix      : %s\n' "$WIZ_PREFIX"
printf '  Binary Destination  : %s/bin/hey-ho\n' "$WIZ_PREFIX"
printf '  Offline Uninstaller : %s/bin/hey-ho-uninstall\n' "$WIZ_PREFIX"
printf '  Shell PATH Update   : %s (%s)\n' "$([[ "$WIZ_ADD_PATH" == "1" ]] && printf 'YES (reversible marked block)' || printf 'NO (--no-path)')" "$SHELL_RC"
printf '  Desktop Launcher    : %s\n' "$([[ "$WIZ_DESKTOP_ENTRY" == "1" ]] && printf 'YES' || printf 'NO (--no-desktop)')"
printf '  CipherGate Defaults : %s\n' "$([[ "$WIZ_PASSWORD_GATE" == "1" ]] && printf "YES (%s)" "$SECURITY_CFG" || printf 'Optional per project')"
printf '  User Documents      : Untouched & preserved\n\n'

if is_interactive; then
  if ! prompt_yn "Proceed with Hey-Ho installation?" 1; then
    log "Installation cancelled by user. Zero files were changed."
    exit 0
  fi
fi

# STEP 6: Locate and Invoke install.sh Cleanly
printf 'Step 6/6 — Executing User-Space Installer & RigCheck Verification\n'
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
fi

INSTALLER_SCRIPT=""
TEMP_WORKDIR=""
cleanup() {
  if [[ -n "${TEMP_WORKDIR:-}" && -d "${TEMP_WORKDIR}" ]]; then
    rm -rf -- "$TEMP_WORKDIR"
  fi
}
trap cleanup EXIT

if [[ -n "$WIZ_LOCAL_REPO" && -f "${WIZ_LOCAL_REPO}/docs/install.sh" ]]; then
  INSTALLER_SCRIPT="${WIZ_LOCAL_REPO}/docs/install.sh"
elif [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/install.sh" ]]; then
  INSTALLER_SCRIPT="${SCRIPT_DIR}/install.sh"
elif [[ "$WIZ_DRY_RUN" == "1" ]]; then
  log "[dry-run] No local install.sh sibling found; would fetch https://raw.githubusercontent.com/${WIZ_REPO}/main/docs/install.sh"
else
  TEMP_WORKDIR="$(mktemp -d)"
  INSTALLER_SCRIPT="${TEMP_WORKDIR}/install.sh"
  local_url="https://raw.githubusercontent.com/${WIZ_REPO}/main/docs/install.sh"
  log "Downloading installer from ${local_url}..."
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 2 -o "$INSTALLER_SCRIPT" -- "$local_url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$INSTALLER_SCRIPT" -- "$local_url"
  else
    fail "Neither local install.sh nor curl/wget is available."
  fi
  chmod -- 0755 "$INSTALLER_SCRIPT"
fi

INSTALL_ARGS=(--prefix "$WIZ_PREFIX" --version "$WIZ_VERSION" --repo "$WIZ_REPO" --yes)
[[ -n "$WIZ_LOCAL_REPO" ]] && INSTALL_ARGS+=(--local "$WIZ_LOCAL_REPO")
[[ "$WIZ_FROM_SOURCE" == "1" ]] && INSTALL_ARGS+=(--source)
[[ "$WIZ_ADD_PATH" != "1" ]] && INSTALL_ARGS+=(--no-path)
[[ "$WIZ_DESKTOP_ENTRY" == "1" ]] && INSTALL_ARGS+=(--desktop-entry)
[[ "$WIZ_DRY_RUN" == "1" ]] && INSTALL_ARGS+=(--dry-run)
[[ "$WIZ_ALLOW_ROOT" == "1" ]] && INSTALL_ARGS+=(--allow-root)

if [[ -n "$INSTALLER_SCRIPT" ]]; then
  bash "$INSTALLER_SCRIPT" "${INSTALL_ARGS[@]}"
else
  log "[dry-run] Would execute: install.sh --prefix $(sh_sq "$WIZ_PREFIX")"
fi

if [[ "$WIZ_PASSWORD_GATE" == "1" ]]; then
  if [[ "$WIZ_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would write CipherGate Password Gate defaults -> ${SECURITY_CFG}"
  else
    mkdir -p -- "$CONFIG_DIR"
    chmod -- 0700 "$CONFIG_DIR" 2>/dev/null || true
    cat > "$SECURITY_CFG" <<'EOF'
{
  "schema_version": 1,
  "module": "CipherGate",
  "project_password_gate_default": true,
  "kdf": "pbkdf2-hmac-sha256",
  "pbkdf2_iterations": 600000,
  "min_passphrase_length": 8,
  "lockout_backoff_secs": [0, 0, 0, 5, 15, 60, 300],
  "shieldscan_preflight": true
}
EOF
    chmod -- 0600 "$SECURITY_CFG" 2>/dev/null || true
    log "Wrote CipherGate Password Gate policy defaults -> ${SECURITY_CFG}"
  fi
fi

INSTALLED_BIN="${WIZ_PREFIX}/bin/hey-ho"
if [[ "$WIZ_DRY_RUN" == "1" ]]; then
  log "[dry-run] Would verify installation via: $(sh_sq "$INSTALLED_BIN") install-status --prefix $(sh_sq "$WIZ_PREFIX")"
  log "[dry-run] Would run RigCheck doctor via: $(sh_sq "$INSTALLED_BIN") doctor"
  log "RigCheck setup wizard dry-run complete — zero files were written or modified."
else
  if [[ -x "$INSTALLED_BIN" ]]; then
    log "Running verification: hey-ho install-status --prefix ${WIZ_PREFIX}"
    "$INSTALLED_BIN" install-status --prefix "$WIZ_PREFIX" || log "Warning: install-status returned non-zero."
    log "Running RigCheck verification: hey-ho doctor"
    if ! "$INSTALLED_BIN" doctor 2>/dev/null; then
      log "Note: 'hey-ho doctor' subcommand not available in this binary build; verified version: $("$INSTALLED_BIN" --version 2>/dev/null || printf 'installed')"
    fi
  else
    log "Warning: expected binary not found at ${INSTALLED_BIN}"
  fi
  printf '\n'
  log "Hey-Ho setup complete!"
  log "  Start local Studio : hey-ho serve --port 0"
  log "  Check install      : hey-ho install-status"
  log "  RigCheck doctor     : hey-ho doctor"
  log "  Graceful uninstall : hey-ho-uninstall --dry-run"
fi
