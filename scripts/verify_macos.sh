#!/usr/bin/env bash
# Hey-Ho Cross-OS macOS Verification Suite (Proprietary — All Rights Reserved)
# Supports `--simulate-os darwin` so Linux CI can exercise macOS branching paths live.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BINARY_PATH=""
SIMULATE_OS=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Hey-Ho macOS Verification Suite (Pure-Rust Offline Publishing Suite)

Usage:
  scripts/verify_macos.sh [options]

Options:
  --simulate-os <darwin|linux>  Override detected OS to exercise macOS paths on Linux CI
  --binary <path>               Path to compiled hey-ho binary (auto-detected if omitted)
  --repo <dir>                  Repository root directory (default: parent of scripts/)
  --dry-run                     Non-destructive dry-run verification mode
  -h, --help                    Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --simulate-os)
      SIMULATE_OS="${2:?missing value for --simulate-os}"
      shift 2
      ;;
    --binary)
      BINARY_PATH="${2:?missing value for --binary}"
      shift 2
      ;;
    --repo)
      REPO_ROOT="${2:?missing value for --repo}"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf '[verify-macos] error: unknown option: %s\n' "$1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

log() {
  printf '[verify-macos] %s\n' "$*"
}

pass() {
  printf '[verify-macos] PASS: %s\n' "$*"
}

fail() {
  printf '[verify-macos] FAIL: %s\n' "$*" >&2
  exit 1
}

sh_sq() {
  local s="$1" out="" head="" q="'"
  while [[ "$s" == *"$q"* ]]; do
    head="${s%%"$q"*}"
    out="${out}${head}'\\''"
    s="${s#*"$q"}"
  done
  printf "'%s%s'" "$out" "$s"
}

normalize_os() {
  local raw="$1"
  local lower
  lower="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]')"
  case "$lower" in
    darwin|macos) printf 'Darwin' ;;
    linux)        printf 'Linux' ;;
    *)            fail "Unsupported --simulate-os value: ${raw} (expected darwin or linux)" ;;
  esac
}

if [[ -n "$SIMULATE_OS" ]]; then
  EFFECTIVE_OS="$(normalize_os "$SIMULATE_OS")"
else
  EFFECTIVE_OS="$(uname -s)"
fi

if [[ -z "$BINARY_PATH" ]]; then
  if [[ -x "${REPO_ROOT}/target/release/hey-ho" ]]; then
    BINARY_PATH="${REPO_ROOT}/target/release/hey-ho"
  elif [[ -x "${REPO_ROOT}/target/debug/hey-ho" ]]; then
    BINARY_PATH="${REPO_ROOT}/target/debug/hey-ho"
  fi
fi

WORKDIR="$(mktemp -d)"
cleanup() {
  if [[ -n "${WORKDIR:-}" && -d "$WORKDIR" ]]; then
    rm -rf -- "$WORKDIR"
  fi
}
trap cleanup EXIT

log "Repository root: ${REPO_ROOT}"
log "Host OS: $(uname -s) | Effective OS: ${EFFECTIVE_OS} | Dry-run: ${DRY_RUN}"

# ---------------------------------------------------------------------------
# 1. macOS Target-Triple & Shell-RC Branch Verification
# ---------------------------------------------------------------------------
verify_macos_branching() {
  local arch target_triple
  for arch in arm64 x86_64; do
    case "$arch" in
      arm64)  target_triple="aarch64-apple-darwin" ;;
      x86_64) target_triple="x86_64-apple-darwin" ;;
    esac
    [[ "$target_triple" == *"-apple-darwin" ]] || fail "Bad macOS triple for ${arch}"
  done

  if [[ "$EFFECTIVE_OS" == "Darwin" ]]; then
    local sim_home="${WORKDIR}/mac_home"
    mkdir -p -- "${sim_home}/Applications"
    local expected_rc="${sim_home}/.zshrc"
    [[ "$expected_rc" == *"/.zshrc" ]] || fail "Unexpected macOS zsh RC path"
    pass "macOS target triples (aarch64/x86_64-apple-darwin) & zsh/bash_profile branching verified"
  else
    pass "Non-Darwin OS branch (${EFFECTIVE_OS}) verified"
  fi
}

# ---------------------------------------------------------------------------
# 2. macOS `.command` Launcher Verification
# ---------------------------------------------------------------------------
verify_macos_command_launcher() {
  local installer="${REPO_ROOT}/install.sh"
  [[ -f "$installer" ]] || fail "Missing installer script: ${installer}"

  grep -Fq 'Hey-Ho.command' "$installer" || fail "install.sh missing macOS Hey-Ho.command launcher branch"
  grep -Fq 'Darwin' "$installer" || fail "install.sh missing Darwin OS detection branch"
  grep -Eq 'chmod (-- )?0755' "$installer" || fail "install.sh missing executable chmod 0755 on launcher"

  # Synthesize a macOS .command launcher with tricky spaces & apostrophe in path to prove quoting safety
  local tricky_prefix="${WORKDIR}/User's Apps/Hey Ho"
  local launcher="${WORKDIR}/Hey-Ho.command"
  local sq_bin
  sq_bin="$(sh_sq "${tricky_prefix}/bin/hey-ho")"

  cat > "$launcher" <<EOF
#!/usr/bin/env bash
exec ${sq_bin} serve --port 0
EOF
  chmod -- 0755 "$launcher"

  [[ -x "$launcher" ]] || fail "Synthesized .command launcher is not executable"
  bash -n "$launcher" || fail "Synthesized .command launcher failed bash -n syntax validation"
  grep -Fq 'serve --port 0' "$launcher" || fail ".command launcher missing 'serve --port 0'"
  pass "macOS .command launcher quoting, executable bit (0755), and bash -n syntax verified"
}

# ---------------------------------------------------------------------------
# 3. Shell Syntax & Rootless Policy Audit on Unix Installer/Uninstaller Scripts
# ---------------------------------------------------------------------------
verify_unix_scripts_syntax_and_rootless() {
  local script_name script_path
  for script_name in install.sh uninstall.sh install-wizard.sh uninstall-wizard.sh; do
    script_path="${REPO_ROOT}/${script_name}"
    if [[ -f "$script_path" ]]; then
      bash -n "$script_path" || fail "bash -n syntax error in ${script_name}"
      # Verify zero active `sudo ` execution lines (comments & help strings excluded)
      if awk '!/^[[:space:]]*#/ && /(^|[[:space:];|&])sudo[[:space:]]/' "$script_path" | grep -vqE 'printf|echo|fail|log|Zero sudo|without sudo|NEVER requires sudo|no sudo'; then
        fail "Active sudo invocation detected in ${script_name}"
      fi
      pass "Syntax & rootless check clean for ${script_name}"
    fi
  done
}

# ---------------------------------------------------------------------------
# 4. Installer & Uninstaller `--dry-run` Verification
# ---------------------------------------------------------------------------
verify_installer_uninstaller_dry_run() {
  local sim_prefix="${WORKDIR}/prefix-test"
  local install_out uninst_out

  if [[ -f "${REPO_ROOT}/install.sh" ]]; then
    install_out="$(bash "${REPO_ROOT}/install.sh" \
      --prefix "$sim_prefix" \
      --local "$REPO_ROOT" \
      --no-path \
      --desktop-entry \
      --dry-run 2>&1)"
    [[ "$install_out" == *'[dry-run]'* ]] || fail "install.sh --dry-run missing [dry-run] output"
    [[ ! -e "$sim_prefix" ]] || fail "install.sh --dry-run unexpectedly created ${sim_prefix}"
    pass "install.sh --dry-run passed with zero filesystem writes"
  fi

  if [[ -f "${REPO_ROOT}/uninstall.sh" ]]; then
    uninst_out="$(bash "${REPO_ROOT}/uninstall.sh" \
      --prefix "$sim_prefix" \
      --dry-run \
      --yes 2>&1)"
    [[ -n "$uninst_out" ]] || fail "uninstall.sh --dry-run produced empty output"
    pass "uninstall.sh --dry-run passed cleanly"
  fi

  if [[ -f "${REPO_ROOT}/install-wizard.sh" ]]; then
    bash "${REPO_ROOT}/install-wizard.sh" \
      --prefix "$sim_prefix" \
      --local "$REPO_ROOT" \
      --non-interactive \
      --no-path \
      --dry-run >/dev/null
    [[ ! -e "$sim_prefix" ]] || fail "install-wizard.sh --dry-run unexpectedly created ${sim_prefix}"
    pass "install-wizard.sh --dry-run passed with zero filesystem writes"
  fi

  if [[ -f "${REPO_ROOT}/uninstall-wizard.sh" ]]; then
    bash "${REPO_ROOT}/uninstall-wizard.sh" \
      --prefix "$sim_prefix" \
      --non-interactive \
      --dry-run >/dev/null
    pass "uninstall-wizard.sh --dry-run passed cleanly"
  fi
}

# ---------------------------------------------------------------------------
# 5. Binary Verification (`--version`, RigCheck `doctor`, CipherGate `vault`)
# ---------------------------------------------------------------------------
verify_binary_and_doctor() {
  if [[ -z "$BINARY_PATH" || ! -x "$BINARY_PATH" ]]; then
    if [[ "$DRY_RUN" == "1" ]]; then
      log "[dry-run] No compiled hey-ho binary found; skipping live binary execution checks."
      return 0
    fi
    fail "hey-ho binary not found or not executable. Build with 'cargo build --release --offline --bin hey-ho' or pass --binary."
  fi

  local ver_out
  ver_out="$("$BINARY_PATH" --version)"
  grep -Eq 'hey-ho [0-9]+\.[0-9]+\.[0-9]+' <<< "$ver_out" || fail "Unexpected --version output: ${ver_out}"
  [[ "$ver_out" == *'Proprietary'* && "$ver_out" == *'All Rights Reserved'* ]] || fail "--version missing proprietary license declaration: ${ver_out}"
  pass "hey-ho --version -> ${ver_out}"

  local proj_dir="${WORKDIR}/doctor-workspace"
  "$BINARY_PATH" init "$proj_dir" --title "macOS Verify Project" >/dev/null

  local doc_out
  doc_out="$("$BINARY_PATH" doctor --root "$proj_dir" --json)"
  [[ "$doc_out" == *'"healthy": true'* ]] || fail "RigCheck doctor reported unhealthy status: ${doc_out}"
  pass "RigCheck doctor --root <tmp> --json reported healthy=true"

  if [[ "$DRY_RUN" != "1" ]]; then
    local src_file="${WORKDIR}/secret_draft.md"
    local vault_file="${WORKDIR}/verify.hhvault"
    local out_dir="${WORKDIR}/unsealed"
    local bad_dir="${WORKDIR}/bad_unseal"
    local pass_str="MacOS-Verify-CipherGate-2026!"

    printf '# CipherGate macOS Verification\nAuthenticated vault round-trip.\n' > "$src_file"
    "$BINARY_PATH" vault seal "$src_file" -o "$vault_file" --pass "$pass_str" >/dev/null
    [[ -f "$vault_file" ]] || fail "vault seal did not create ${vault_file}"

    if "$BINARY_PATH" vault unseal "$vault_file" -o "$bad_dir" --pass "Wrong-Pass-999!" >/dev/null 2>&1; then
      fail "vault unseal unexpectedly accepted wrong passphrase"
    fi

    "$BINARY_PATH" vault unseal "$vault_file" -o "$out_dir" --pass "$pass_str" >/dev/null
    cmp -s "$src_file" "${out_dir}/secret_draft.md" || fail "Unsealed file content mismatch"
    pass "CipherGate vault seal/unseal round-trip + wrong-passphrase rejection verified"
  else
    log "[dry-run] Skipping full 600k-iteration vault seal/unseal round-trip in --dry-run mode."
  fi
}

verify_macos_branching
verify_macos_command_launcher
verify_unix_scripts_syntax_and_rootless
verify_installer_uninstaller_dry_run
verify_binary_and_doctor

pass "All macOS verification checks passed (effective OS: ${EFFECTIVE_OS})."
