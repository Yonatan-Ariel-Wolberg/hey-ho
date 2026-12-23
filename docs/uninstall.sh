#!/usr/bin/env bash
# Hey-Ho Graceful Uninstaller for Linux & macOS
# Dual-licensed under MIT OR Apache-2.0
# Cleanly removes the user-space hey-ho binary, marked shell PATH block, optional launcher,
# and install metadata while strictly preserving all user documents and projects.
set -euo pipefail

HEYHO_PREFIX="${HEYHO_PREFIX:-${HOME}/.local}"
HEYHO_DRY_RUN="${HEYHO_DRY_RUN:-0}"
HEYHO_PURGE_CONFIG="${HEYHO_PURGE_CONFIG:-0}"
HEYHO_ASSUME_YES="${HEYHO_ASSUME_YES:-0}"

MARKER_BEGIN="# >>> hey-ho initialize >>>"
MARKER_END="# <<< hey-ho initialize <<<"

usage() {
  cat <<'EOF'
Hey-Ho Graceful Uninstaller (Linux / macOS — Zero sudo, Preserves User Documents)

Usage:
  uninstall.sh [options]

Options:
  --prefix <dir>    Install prefix to remove (default: ~/.local)
  --purge-config    Also delete ~/.config/hey-ho and ~/.cache/hey-ho (never touches manuscripts)
  --dry-run         Preview every item that would be removed without deleting anything
  -y, --yes         Skip confirmation prompt
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      HEYHO_PREFIX="${2:?missing value for --prefix}"
      shift 2
      ;;
    --purge-config)
      HEYHO_PURGE_CONFIG=1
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

validate_safe_path "--prefix" "$HEYHO_PREFIX"
[[ "$HEYHO_PREFIX" != -* ]] || fail "Refusing unsafe prefix (starts with '-'): ${HEYHO_PREFIX}"

case "$HEYHO_PREFIX" in
  /*) ;;
  *)  HEYHO_PREFIX="${PWD}/${HEYHO_PREFIX}" ;;
esac
HEYHO_PREFIX="${HEYHO_PREFIX%/}"
validate_safe_path "resolved --prefix" "$HEYHO_PREFIX"
if [[ -z "$HEYHO_PREFIX" || "$HEYHO_PREFIX" == "/" || "$HEYHO_PREFIX" == "$HOME" ]]; then
  fail "Refusing unsafe prefix: ${HEYHO_PREFIX}"
fi

manifest_path="${HEYHO_PREFIX}/share/hey-ho/install-manifest.json"
bin_path="${HEYHO_PREFIX}/bin/hey-ho"
uninst_bin="${HEYHO_PREFIX}/bin/hey-ho-uninstall"
share_dir="${HEYHO_PREFIX}/share/hey-ho"
linux_desktop="${HOME}/.local/share/applications/hey-ho.desktop"
linux_mime="${HOME}/.local/share/mime/packages/hey-ho.xml"
macos_launcher="${HOME}/Applications/Hey-Ho.command"
config_dir="${XDG_CONFIG_HOME:-${HOME}/.config}/hey-ho"
cache_dir="${XDG_CACHE_HOME:-${HOME}/.cache}/hey-ho"

# Confirmation prompt when running interactively
if [[ "$HEYHO_DRY_RUN" != "1" && "$HEYHO_ASSUME_YES" != "1" && -t 0 ]]; then
  printf '[hey-ho] This will cleanly remove hey-ho from %s\n' "$HEYHO_PREFIX"
  printf '[hey-ho] Your documents, manuscripts, and projects will NOT be touched.\n'
  if [[ "$HEYHO_PURGE_CONFIG" == "1" ]]; then
    printf '[hey-ho] --purge-config set: %s and %s will also be removed.\n' "$config_dir" "$cache_dir"
  fi
  printf 'Proceed with graceful uninstall? [y/N] '
  read -r reply
  case "$reply" in
    y|Y|yes|YES) ;;
    *)
      log "Uninstall cancelled; nothing was changed."
      exit 0
      ;;
  esac
fi

# 1. Gracefully stop any running user-owned hey-ho server
stop_running_heyho() {
  if command -v pgrep >/dev/null 2>&1; then
    local pids pid
    pids="$(pgrep -u "$(id -u)" -f -- "${bin_path} serve" 2>/dev/null || true)"
    if [[ -n "$pids" ]]; then
      if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
        log "[dry-run] Would gracefully stop running hey-ho server (SIGTERM): ${pids}"
      else
        log "Gracefully stopping running hey-ho server (SIGTERM): ${pids}"
        while IFS= read -r pid; do
          [[ "$pid" =~ ^[0-9]+$ ]] && kill -TERM -- "$pid" 2>/dev/null || true
        done <<< "$pids"
        sleep 1
      fi
    fi
  fi
}

# 2. Surgically strip ONLY the marked hey-ho PATH block from shell rc files
strip_rc_block() {
  local rc_file="$1"
  [[ -f "$rc_file" ]] || return 0
  grep -Fq -- "$MARKER_BEGIN" "$rc_file" || return 0

  if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
    log "[dry-run] Would remove hey-ho PATH block from ${rc_file} (other lines preserved)"
    return 0
  fi

  local tmp_file
  tmp_file="$(mktemp "${rc_file}.heyho-clean.XXXXXX")"
  awk -v b="$MARKER_BEGIN" -v e="$MARKER_END" '
    $0 == b { skip = 1; next }
    $0 == e { skip = 0; next }
    !skip { print }
  ' "$rc_file" > "$tmp_file"
  mv -f -- "$tmp_file" "$rc_file"
  log "Removed hey-ho PATH block from ${rc_file}"
}

remove_path_if_exists() {
  local target="$1"
  local label="$2"
  if [[ -e "$target" || -L "$target" ]]; then
    if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
      log "[dry-run] Would remove ${label}: ${target}"
    else
      rm -rf -- "$target"
      log "Removed ${label}: ${target}"
    fi
  fi
}

stop_running_heyho

# Clean marked block from all common user shell rc files
for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.bash_profile" "${HOME}/.profile"; do
  strip_rc_block "$rc"
done

# Remove installed binaries, launchers, and manifest directory
remove_path_if_exists "$bin_path" "binary"
remove_path_if_exists "$uninst_bin" "uninstaller command"
remove_path_if_exists "$linux_desktop" "Linux desktop entry"
remove_path_if_exists "$linux_mime" "Linux MIME entry"
remove_path_if_exists "$macos_launcher" "macOS launcher"
remove_path_if_exists "$cache_dir" "cache directory"

if [[ "$HEYHO_PURGE_CONFIG" == "1" ]]; then
  remove_path_if_exists "$config_dir" "config directory (--purge-config)"
elif [[ -d "$config_dir" ]]; then
  log "Kept config directory: ${config_dir} (pass --purge-config to delete)"
fi

# Remove share/hey-ho last (contains manifest and bundled uninstall.sh)
if [[ -f "$manifest_path" || -d "$share_dir" ]]; then
  remove_path_if_exists "$share_dir" "install metadata & bundled uninstaller"
fi

# Clean up empty bin/ or share/ ONLY if they are now completely empty and not ~/.local itself
if [[ "$HEYHO_DRY_RUN" != "1" ]]; then
  rmdir -- "${HEYHO_PREFIX}/bin" 2>/dev/null || true
  rmdir -- "${HEYHO_PREFIX}/share" 2>/dev/null || true
  if [[ "$HEYHO_PREFIX" != "${HOME}/.local" ]]; then
    rmdir -- "${HEYHO_PREFIX}" 2>/dev/null || true
  fi
fi

if [[ "$HEYHO_DRY_RUN" == "1" ]]; then
  log "Dry-run complete: nothing was deleted."
else
  log "Hey-Ho has been cleanly and gracefully uninstalled. Your user documents were untouched."
fi
