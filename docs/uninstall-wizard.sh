#!/usr/bin/env bash
# Hey-Ho RigCheck — Guided Graceful Uninstall Wizard (Linux & macOS)
# Dual-licensed under MIT OR Apache-2.0
# Previews every binary, launcher, and marked PATH block before removal while
# strictly guaranteeing that user manuscripts and projects are NEVER touched.
set -euo pipefail

WIZ_PREFIX="${HEYHO_PREFIX:-${HOME}/.local}"
WIZ_DRY_RUN=0
WIZ_PURGE_CONFIG=0
WIZ_PURGE_EXPLICIT=0
WIZ_ASSUME_YES=0

MARKER_BEGIN="# >>> hey-ho initialize >>>"

usage() {
  cat <<'EOF'
Hey-Ho RigCheck — Guided Graceful Uninstall Wizard (Linux / macOS · Zero sudo)

Usage:
  uninstall-wizard.sh [options]

Options:
  --prefix <dir>    Install prefix to uninstall (default: ~/.local)
  --dry-run         Preview every item to remove without deleting anything
  --purge-config    Also remove ~/.config/hey-ho and ~/.cache/hey-ho (never touches manuscripts)
  --keep-config     Keep ~/.config/hey-ho for future reinstalls (default)
  -y, --yes         Skip interactive confirmation prompts
  --non-interactive Alias for --yes
  -h, --help        Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      WIZ_PREFIX="${2:?missing value for --prefix}"
      shift 2
      ;;
    --dry-run)
      WIZ_DRY_RUN=1
      shift
      ;;
    --purge-config)
      WIZ_PURGE_CONFIG=1
      WIZ_PURGE_EXPLICIT=1
      shift
      ;;
    --keep-config)
      WIZ_PURGE_CONFIG=0
      WIZ_PURGE_EXPLICIT=1
      shift
      ;;
    -y|--yes|--non-interactive)
      WIZ_ASSUME_YES=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[hey-ho-carekit-uninstall] unknown option: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

log() {
  printf '[hey-ho-carekit-uninstall] %s\n' "$*"
}

fail() {
  printf '[hey-ho-carekit-uninstall] error: %s\n' "$*" >&2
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

is_interactive() {
  [[ "$WIZ_ASSUME_YES" != "1" && -t 0 ]]
}

validate_safe_path "--prefix" "$WIZ_PREFIX"
[[ "$WIZ_PREFIX" != -* ]] || fail "Refusing unsafe prefix: ${WIZ_PREFIX}"
case "$WIZ_PREFIX" in
  /*) ;;
  *)  WIZ_PREFIX="${PWD}/${WIZ_PREFIX}" ;;
esac
WIZ_PREFIX="${WIZ_PREFIX%/}"
validate_safe_path "resolved --prefix" "$WIZ_PREFIX"
if [[ -z "$WIZ_PREFIX" || "$WIZ_PREFIX" == "/" || "$WIZ_PREFIX" == "$HOME" ]]; then
  fail "Refusing unsafe uninstall prefix: ${WIZ_PREFIX}"
fi

bin_path="${WIZ_PREFIX}/bin/hey-ho"
uninst_bin="${WIZ_PREFIX}/bin/hey-ho-uninstall"
share_dir="${WIZ_PREFIX}/share/hey-ho"
linux_desktop="${HOME}/.local/share/applications/hey-ho.desktop"
linux_mime="${HOME}/.local/share/mime/packages/hey-ho.xml"
macos_launcher="${HOME}/Applications/Hey-Ho.command"
config_dir="${XDG_CONFIG_HOME:-${HOME}/.config}/hey-ho"
cache_dir="${XDG_CACHE_HOME:-${HOME}/.cache}/hey-ho"

printf '\n'
printf '==================================================================\n'
printf '  Hey-Ho RigCheck — Guided Graceful Uninstall Wizard\n'
printf '  Guarantee: Your manuscripts, theses & projects are NEVER touched\n'
printf '==================================================================\n\n'

# STEP 1: Inspect installation footprint
printf 'Step 1/4 — Exact Removal Preview (Prefix: %s)\n' "$WIZ_PREFIX"

report_item() {
  local label="$1"
  local path="$2"
  local action="$3"
  if [[ -e "$path" || -L "$path" ]]; then
    printf '  [%-11s] %-26s : %s\n' "$action" "$label" "$path"
  else
    printf '  [NOT PRESENT] %-26s : %s\n' "$label" "$path"
  fi
}

report_item "Binary" "$bin_path" "WILL REMOVE"
report_item "Uninstaller Wrapper" "$uninst_bin" "WILL REMOVE"
report_item "Install Share/Manifest" "$share_dir" "WILL REMOVE"
report_item "Linux Desktop Entry" "$linux_desktop" "WILL REMOVE"
report_item "Linux MIME Entry" "$linux_mime" "WILL REMOVE"
report_item "macOS App Launcher" "$macos_launcher" "WILL REMOVE"
report_item "Cache Directory" "$cache_dir" "WILL REMOVE"

rc_found=0
for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.bash_profile" "${HOME}/.profile"; do
  if [[ -f "$rc" ]] && grep -Fq -- "$MARKER_BEGIN" "$rc"; then
    printf '  [STRIP BLOCK] %-26s : %s (marked hey-ho PATH block only)\n' "Shell RC PATH" "$rc"
    rc_found=1
  fi
done
if [[ "$rc_found" == "0" ]]; then
  printf '  [NOT PRESENT] %-26s : No marked hey-ho PATH blocks found\n' "Shell RC PATH"
fi

# STEP 2: Config disposition (Keep vs Purge)
printf '\nStep 2/4 — User Configuration Preference\n'
if [[ "$WIZ_PURGE_EXPLICIT" != "1" ]] && is_interactive; then
  if [[ -d "$config_dir" ]]; then
    printf 'Found user config directory: %s\n' "$config_dir"
    printf 'Do you want to PURGE this config directory too? (Default: Keep) [y/N] '
    IFS= read -r cfg_reply || true
    case "$cfg_reply" in
      y|Y|yes|YES) WIZ_PURGE_CONFIG=1 ;;
      *)           WIZ_PURGE_CONFIG=0 ;;
    esac
  else
    log "No config directory found at ${config_dir}; keeping default (--keep-config)."
  fi
fi

if [[ "$WIZ_PURGE_CONFIG" == "1" ]]; then
  report_item "Config Directory" "$config_dir" "WILL PURGE"
else
  report_item "Config Directory" "$config_dir" "WILL KEEP"
fi

printf '  [PROTECTED  ] %-26s : All user manuscripts, documents & project folders\n\n' "User Manuscripts"

# STEP 3: Confirm and invoke uninstall.sh
printf 'Step 3/4 — Execute Graceful Uninstaller (%s)\n' "$([[ "$WIZ_DRY_RUN" == "1" ]] && printf 'DRY-RUN' || printf 'LIVE')"
if [[ "$WIZ_DRY_RUN" != "1" ]] && is_interactive; then
  printf 'Proceed with graceful uninstall of Hey-Ho from %s? [y/N] ' "$WIZ_PREFIX"
  IFS= read -r confirm_reply || true
  case "$confirm_reply" in
    y|Y|yes|YES) ;;
    *)
      log "Uninstall cancelled by user. Zero files were changed."
      exit 0
      ;;
  esac
fi

SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
  SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
fi

UNINSTALLER=""
if [[ -n "$SCRIPT_DIR" && -f "${SCRIPT_DIR}/uninstall.sh" ]]; then
  UNINSTALLER="${SCRIPT_DIR}/uninstall.sh"
elif [[ -f "${share_dir}/uninstall.sh" ]]; then
  UNINSTALLER="${share_dir}/uninstall.sh"
fi

UNINST_ARGS=(--prefix "$WIZ_PREFIX" --yes)
[[ "$WIZ_DRY_RUN" == "1" ]] && UNINST_ARGS+=(--dry-run)
[[ "$WIZ_PURGE_CONFIG" == "1" ]] && UNINST_ARGS+=(--purge-config)

if [[ -n "$UNINSTALLER" ]]; then
  bash "$UNINSTALLER" "${UNINST_ARGS[@]}"
else
  fail "Could not locate uninstall.sh (checked script directory and ${share_dir}/uninstall.sh)."
fi

# STEP 4: Verify clean removal
printf '\nStep 4/4 — Post-Uninstall Verification\n'
if [[ "$WIZ_DRY_RUN" == "1" ]]; then
  log "[dry-run] Verification skipped (zero files were deleted during dry-run preview)."
  exit 0
fi

leftover=0
for check_target in "$bin_path" "$uninst_bin" "$share_dir"; do
  if [[ -e "$check_target" || -L "$check_target" ]]; then
    log "Warning: leftover artifact still exists: ${check_target}"
    leftover=1
  fi
done
for rc in "${HOME}/.bashrc" "${HOME}/.zshrc" "${HOME}/.bash_profile" "${HOME}/.profile"; do
  if [[ -f "$rc" ]] && grep -Fq -- "$MARKER_BEGIN" "$rc"; then
    log "Warning: marked PATH block still present in ${rc}"
    leftover=1
  fi
done

if [[ "$leftover" == "0" ]]; then
  log "[PASS] Clean removal verified: binary, uninstaller metadata, and shell PATH blocks are completely removed."
  log "Your user documents and manuscripts were untouched."
else
  log "Some artifacts remain; review warnings above."
  exit 1
fi
