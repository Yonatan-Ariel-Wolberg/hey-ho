<#
.SYNOPSIS
    Hey-Ho Cross-OS Windows Verification Suite (PowerShell 5.1 & 7+ · Proprietary — All Rights Reserved)
.DESCRIPTION
    Verifies the pure-Rust `hey-ho.exe` binary and Windows per-user scripts:
      1. Static AST/syntax & safety verification of install/uninstall PowerShell scripts
         (balanced braces/quotes via PowerShell Parser + zero unquoted legacy cmd-shell invocations).
      2. `hey-ho.exe --version` output verification.
      3. `RigCheck` `hey-ho.exe doctor --root <tmp> --json` workspace health verification.
      4. `CipherGate` encrypted `.hhvault` round-trip (`vault seal` -> `vault unseal` +
         byte-for-byte SHA-256 parity + wrong-passphrase rejection).
      5. Graceful per-user installer & uninstaller `-DryRun` verification (`install.ps1`,
         `uninstall.ps1`, `install-wizard.ps1`, `uninstall-wizard.ps1`).
.EXAMPLE
    .\scripts\verify_windows.ps1
.EXAMPLE
    .\scripts\verify_windows.ps1 -BinaryPath .\target\release\hey-ho.exe
.EXAMPLE
    .\scripts\verify_windows.ps1 -DryRun
#>
[CmdletBinding()]
param(
    [string]$BinaryPath = "",
    [string]$RepoRoot = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Check {
    param([string]$Message)
    Write-Host "[verify-windows] $Message" -ForegroundColor Cyan
}

function Write-Pass {
    param([string]$Message)
    Write-Host "[verify-windows] PASS: $Message" -ForegroundColor Green
}

function Fail-Check {
    param([string]$Message)
    throw "[verify-windows] FAIL: $Message"
}

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    if ($PSScriptRoot) {
        $RepoRoot = Split-Path -Parent $PSScriptRoot
    } else {
        $RepoRoot = (Get-Location).Path
    }
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

if ([string]::IsNullOrWhiteSpace($BinaryPath)) {
    $releaseCandidate = Join-Path $RepoRoot "target\release\hey-ho.exe"
    $debugCandidate = Join-Path $RepoRoot "target\debug\hey-ho.exe"
    if (Test-Path -LiteralPath $releaseCandidate) {
        $BinaryPath = $releaseCandidate
    } elseif (Test-Path -LiteralPath $debugCandidate) {
        $BinaryPath = $debugCandidate
    }
}

Write-Check "Repository root: $RepoRoot"
Write-Check "PowerShell version: $($PSVersionTable.PSVersion)"

# ---------------------------------------------------------------------------
# 1. Static AST/Syntax, Balanced Braces/Quotes & Zero Unquoted cmd-shell Check
# ---------------------------------------------------------------------------
$psScripts = @(
    (Join-Path $RepoRoot "scripts\verify_windows.ps1"),
    (Join-Path $RepoRoot "install.ps1"),
    (Join-Path $RepoRoot "uninstall.ps1"),
    (Join-Path $RepoRoot "install-wizard.ps1"),
    (Join-Path $RepoRoot "uninstall-wizard.ps1")
)

$forbiddenCmdRegex = '(?i)(^|[^A-Za-z0-9_])cmd(\.exe)?\s+/c\b'

foreach ($scriptPath in $psScripts) {
    if (-not (Test-Path -LiteralPath $scriptPath)) {
        continue
    }
    $tokens = $null
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        $scriptPath,
        [ref]$tokens,
        [ref]$parseErrors
    )
    if ($parseErrors -and @($parseErrors).Count -gt 0) {
        $summary = ($parseErrors | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }) -join "; "
        Fail-Check "PowerShell syntax/balance errors in $scriptPath -> $summary"
    }

    # Verify zero active (non-comment) legacy cmd-shell /c invocations
    $lines = @(Get-Content -LiteralPath $scriptPath)
    $inBlockComment = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        $trimmed = $line.Trim()
        if ($trimmed.StartsWith("<#")) { $inBlockComment = $true }
        if ($inBlockComment) {
            if ($trimmed.Contains("#>")) { $inBlockComment = $false }
            continue
        }
        if ($trimmed.StartsWith("#")) {
            continue
        }
        if ($line -match $forbiddenCmdRegex) {
            Fail-Check "Disallowed legacy shell '/c' invocation detected in $scriptPath line $($i + 1)"
        }
    }
    Write-Pass "AST/syntax balanced & zero legacy cmd-shell /c in $(Split-Path -Leaf $scriptPath)"
}

# ---------------------------------------------------------------------------
# 2. Isolated Temp Workspace for Binary, Doctor, Vault & Dry-Run Checks
# ---------------------------------------------------------------------------
$tempBase = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
$workDir = Join-Path $tempBase ("heyho-win-verify-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

try {
    # 2a. Binary checks (--version, RigCheck doctor, CipherGate vault round-trip)
    if ([string]::IsNullOrWhiteSpace($BinaryPath) -or -not (Test-Path -LiteralPath $BinaryPath)) {
        if ($DryRun) {
            Write-Check "[dry-run] hey-ho.exe binary not yet built; skipping live binary execution checks."
        } else {
            Fail-Check "hey-ho.exe binary not found. Build with 'cargo build --release --offline --bin hey-ho' or pass -BinaryPath."
        }
    } else {
        $BinaryPath = (Resolve-Path -LiteralPath $BinaryPath).Path
        Write-Check "Testing binary: $BinaryPath"

        $verOut = & $BinaryPath --version 2>&1
        if ($LASTEXITCODE -ne 0) {
            Fail-Check "hey-ho.exe --version exited with code $LASTEXITCODE"
        }
        $verText = ($verOut | Out-String).Trim()
        if ($verText -notmatch 'hey-ho\s+[0-9]+\.[0-9]+\.[0-9]+' -or $verText -notmatch 'Proprietary' -or $verText -notmatch 'All Rights Reserved') {
            Fail-Check "Unexpected --version output: $verText"
        }
        Write-Pass "hey-ho.exe --version -> $verText"

        # Initialize isolated workspace and run RigCheck doctor
        $projDir = Join-Path $workDir "workspace"
        & $BinaryPath init $projDir --title "Windows Verify Project" | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Fail-Check "hey-ho.exe init exited with code $LASTEXITCODE"
        }

        $docJsonRaw = (& $BinaryPath doctor --root $projDir --json | Out-String)
        if ($LASTEXITCODE -ne 0) {
            Fail-Check "hey-ho.exe doctor exited with code $LASTEXITCODE"
        }
        $docObj = $docJsonRaw | ConvertFrom-Json
        if (-not $docObj.healthy) {
            Fail-Check "RigCheck doctor reported unhealthy workspace: $docJsonRaw"
        }
        Write-Pass "RigCheck doctor --json healthy ($(@($docObj.checks).Count) checks)"

        # CipherGate vault round-trip + wrong-passphrase rejection
        $secretSrc = Join-Path $workDir "ciphergate_input.md"
        $vaultFile = Join-Path $workDir "roundtrip.hhvault"
        $unsealDir = Join-Path $workDir "unsealed"
        $badDir = Join-Path $workDir "bad_unseal"
        $payload = "# CipherGate Windows Verification`nAuthenticated PBKDF2-HMAC-SHA256 600k round-trip.`n"
        [System.IO.File]::WriteAllText($secretSrc, $payload, [System.Text.UTF8Encoding]::new($false))
        $passphrase = "WinVerify-CipherGate-2026!"

        & $BinaryPath vault seal $secretSrc -o $vaultFile --pass $passphrase | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $vaultFile)) {
            Fail-Check "hey-ho.exe vault seal failed (exit $LASTEXITCODE)"
        }

        # Wrong passphrase MUST fail
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $null = & $BinaryPath vault unseal $vaultFile -o $badDir --pass "Wrong-Passphrase-999!" 2>&1
        $wrongExit = $LASTEXITCODE
        $ErrorActionPreference = $prevEap
        if ($wrongExit -eq 0) {
            Fail-Check "CipherGate vault unseal unexpectedly succeeded with wrong passphrase"
        }

        # Correct passphrase MUST restore exact bytes
        & $BinaryPath vault unseal $vaultFile -o $unsealDir --pass $passphrase | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Fail-Check "hey-ho.exe vault unseal failed (exit $LASTEXITCODE)"
        }
        $restoredFile = Join-Path $unsealDir "ciphergate_input.md"
        if (-not (Test-Path -LiteralPath $restoredFile)) {
            Fail-Check "Unsealed payload file missing: $restoredFile"
        }
        $origHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $secretSrc).Hash
        $restHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $restoredFile).Hash
        if ($origHash -ne $restHash) {
            Fail-Check "CipherGate vault SHA-256 mismatch ($origHash vs $restHash)"
        }
        Write-Pass "CipherGate vault seal/unseal SHA-256 verified + wrong-passphrase rejected"
    }

    # 2b. Per-user installer & uninstaller dry-run checks
    $simPrefix = Join-Path $workDir "Programs\hey-ho-test"
    $installScript = Join-Path $RepoRoot "install.ps1"
    $uninstallScript = Join-Path $RepoRoot "uninstall.ps1"
    $installWizard = Join-Path $RepoRoot "install-wizard.ps1"
    $uninstallWizard = Join-Path $RepoRoot "uninstall-wizard.ps1"

    if (Test-Path -LiteralPath $installScript) {
        & $installScript -Prefix $simPrefix -LocalRepo $RepoRoot -NoPath -DryRun | Out-Null
        if (Test-Path -LiteralPath $simPrefix) {
            Fail-Check "install.ps1 -DryRun unexpectedly created $simPrefix"
        }
        Write-Pass "install.ps1 -DryRun completed with zero filesystem mutations"
    }

    if (Test-Path -LiteralPath $uninstallScript) {
        & $uninstallScript -Prefix $simPrefix -DryRun -Yes | Out-Null
        Write-Pass "uninstall.ps1 -DryRun -Yes completed cleanly"
    }

    if (Test-Path -LiteralPath $installWizard) {
        & $installWizard -Prefix $simPrefix -LocalRepo $RepoRoot -NonInteractive -NoPath -DryRun | Out-Null
        if (Test-Path -LiteralPath $simPrefix) {
            Fail-Check "install-wizard.ps1 -DryRun unexpectedly created $simPrefix"
        }
        Write-Pass "install-wizard.ps1 -DryRun completed with zero filesystem mutations"
    }

    if (Test-Path -LiteralPath $uninstallWizard) {
        & $uninstallWizard -Prefix $simPrefix -NonInteractive -DryRun | Out-Null
        Write-Pass "uninstall-wizard.ps1 -DryRun completed cleanly"
    }

    Write-Pass "All Windows verification checks passed."
}
finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
