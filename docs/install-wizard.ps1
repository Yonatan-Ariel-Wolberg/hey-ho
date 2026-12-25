<#
.SYNOPSIS
    Hey-Ho RigCheck — Interactive Step-by-Step Setup Wizard for Windows 10/11 (MIT OR Apache-2.0)
.DESCRIPTION
    Guided per-user installation wizard for Hey-Ho (zero UAC / Admin elevation required).
    Checks Windows architecture, free disk space, and Rust/Cargo toolchain; lets the user
    configure install prefix, HKCU User PATH, Start Menu shortcut, and optional CipherGate
    Project Password Gate defaults; invokes install.ps1 cleanly; and runs `hey-ho install-status`
    plus `hey-ho doctor` verification.
.EXAMPLE
    .\install-wizard.ps1
.EXAMPLE
    .\install-wizard.ps1 -NonInteractive -DryRun
.EXAMPLE
    .\install-wizard.ps1 -Prefix "$env:LOCALAPPDATA\Programs\hey-ho" -NoDesktop -DryRun
#>
[CmdletBinding()]
param(
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\hey-ho"),
    [string]$Version = "latest",
    [string]$Repo = "Yonatan-Ariel-Wolberg/hey-ho",
    [string]$LocalRepo = "",
    [switch]$FromSource,
    [switch]$NoPath,
    [switch]$NoDesktop,
    [switch]$PasswordGateDefaults,
    [switch]$DryRun,
    [Alias("Yes")]
    [switch]$NonInteractive,
    [switch]$Help
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 0
}

function Write-Log {
    param([string]$Message)
    Write-Host "[hey-ho-carekit] $Message" -ForegroundColor Cyan
}

function Assert-SafePrefix {
    param([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        throw "Invalid install prefix: path cannot be empty."
    }
    if ($Candidate -match '[\x00-\x1F\x7F]') {
        throw "Invalid install prefix: control characters or newlines are not permitted."
    }
    if ($Candidate.Contains('"')) {
        throw "Invalid install prefix: double-quote characters are not permitted."
    }
    $norm = $Candidate.TrimEnd("\")
    if ($norm.Length -lt 4) {
        throw "Refusing unsafe install prefix: $Candidate"
    }
    return $norm
}

function Prompt-YesNo {
    param([string]$Question, [bool]$DefaultYes = $true)
    if ($NonInteractive) { return $DefaultYes }
    $hint = if ($DefaultYes) { "[Y/n]" } else { "[y/N]" }
    $ans = Read-Host "$Question $hint"
    if ([string]::IsNullOrWhiteSpace($ans)) { return $DefaultYes }
    return ($ans -in @("y", "Y", "yes", "YES"))
}

$Prefix = Assert-SafePrefix -Candidate $Prefix
if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
    throw "Invalid -Repo format (expected owner/repo): $Repo"
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor DarkCyan
Write-Host "  Hey-Ho RigCheck — Guided Interactive Setup Wizard" -ForegroundColor White
Write-Host "  License: MIT OR Apache-2.0 | Per-User Only | Zero UAC / Admin" -ForegroundColor Gray
Write-Host "==================================================================" -ForegroundColor DarkCyan
Write-Host ""

# STEP 1: System, Architecture, Disk & Rust Toolchain Check
Write-Host "Step 1/6 — System & Environment Pre-Flight Check" -ForegroundColor Yellow
$arch = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "aarch64-pc-windows-msvc" } else { "x86_64-pc-windows-msvc" }
Write-Log "OS / Arch     : Windows ($env:PROCESSOR_ARCHITECTURE) -> $arch"

$freeMb = 0
try {
    $driveLetter = (Split-Path -Qualifier $Prefix).TrimEnd(":")
    $drv = Get-PSDrive -Name $driveLetter -ErrorAction SilentlyContinue
    if ($drv -and $null -ne $drv.Free) {
        $freeMb = [math]::Floor($drv.Free / 1MB)
    }
} catch {}
Write-Log "Free Disk     : $freeMb MB on target drive"

$cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
$rustcCmd = Get-Command rustc -ErrorAction SilentlyContinue
if ($cargoCmd -and $rustcCmd) {
    $rVer = (& rustc --version 2>$null)
    $cVer = (& cargo --version 2>$null)
    Write-Log "Rust Toolchain: $rVer | $cVer"
} else {
    Write-Log "Rust Toolchain: not installed (prebuilt release binary will be used)"
}

# STEP 2: Install Directory Selection
Write-Host ""
Write-Host "Step 2/6 — Install Directory (Per-User Prefix)" -ForegroundColor Yellow
if (-not $NonInteractive) {
    $entered = Read-Host "Enter install prefix [$Prefix]"
    if (-not [string]::IsNullOrWhiteSpace($entered)) {
        $Prefix = Assert-SafePrefix -Candidate $entered
    }
}
Write-Log "Install Prefix: $Prefix"

# STEP 3: User PATH & Start Menu / Desktop Shortcut
Write-Host ""
Write-Host "Step 3/6 — HKCU User PATH & Start Menu Shortcut" -ForegroundColor Yellow
$addPath = -not $NoPath
if (-not $PSBoundParameters.ContainsKey("NoPath") -and -not $NonInteractive) {
    $addPath = Prompt-YesNo -Question "Add $Prefix\bin to per-user HKCU PATH?" -DefaultYes $true
}

$addShortcut = -not $NoDesktop
if (-not $PSBoundParameters.ContainsKey("NoDesktop") -and -not $NonInteractive) {
    $addShortcut = Prompt-YesNo -Question "Create per-user Start Menu shortcut for Hey-Ho Studio?" -DefaultYes $true
}

# STEP 4: Optional CipherGate Project Password Gate Defaults
Write-Host ""
Write-Host "Step 4/6 — Optional CipherGate Project Password Gate Defaults" -ForegroundColor Yellow
$configDir = Join-Path $env:APPDATA "hey-ho"
$secCfgPath = Join-Path $configDir "security-defaults.json"
$enablePwdDefaults = [bool]$PasswordGateDefaults
if (-not $PSBoundParameters.ContainsKey("PasswordGateDefaults") -and -not $NonInteractive) {
    $enablePwdDefaults = Prompt-YesNo -Question "Initialize default CipherGate Password Gate policy (PBKDF2-HMAC-SHA256 600,000 iter) in $secCfgPath?" -DefaultYes $false
}

# STEP 5: Confirmation Summary
Write-Host ""
Write-Host "Step 5/6 — Installation Summary" -ForegroundColor Yellow
Write-Host ("  Mode                : " + $(if ($DryRun) { "DRY-RUN (zero writes)" } else { "LIVE (per-user, zero UAC)" }))
Write-Host "  Target Triple       : $arch"
Write-Host "  Install Prefix      : $Prefix"
Write-Host "  Binary Destination  : $(Join-Path $Prefix 'bin\hey-ho.exe')"
Write-Host "  HKCU User PATH      : $(if ($addPath) { 'YES (reversible)' } else { 'NO (-NoPath)' })"
Write-Host "  Start Menu Shortcut : $(if ($addShortcut) { 'YES' } else { 'NO (-NoDesktop)' })"
Write-Host "  CipherGate Defaults : $(if ($enablePwdDefaults) { "YES ($secCfgPath)" } else { 'Optional per project' })"
Write-Host "  User Documents      : Untouched & preserved"
Write-Host ""

if (-not $NonInteractive) {
    if (-not (Prompt-YesNo -Question "Proceed with Hey-Ho installation?" -DefaultYes $true)) {
        Write-Log "Installation cancelled by user. Zero files or registry keys were changed."
        exit 0
    }
}

# STEP 6: Locate and Invoke install.ps1 Cleanly + Post-Install Verification
Write-Host "Step 6/6 — Executing Per-User Installer & RigCheck Verification" -ForegroundColor Yellow
$installerScript = ""
$tempDir = ""

try {
    if ($LocalRepo -and (Test-Path -LiteralPath (Join-Path $LocalRepo "docs\install.ps1"))) {
        $installerScript = Join-Path $LocalRepo "docs\install.ps1"
    } elseif ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot "install.ps1"))) {
        $installerScript = Join-Path $PSScriptRoot "install.ps1"
    } elseif ($DryRun) {
        Write-Log "[dry-run] No local install.ps1 sibling found; would fetch https://raw.githubusercontent.com/$Repo/main/docs/install.ps1"
    } else {
        $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hey-ho-wiz-" + [System.Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $tempDir | Out-Null
        $installerScript = Join-Path $tempDir "install.ps1"
        Invoke-WebRequest -Uri "https://raw.githubusercontent.com/$Repo/main/docs/install.ps1" -OutFile $installerScript -UseBasicParsing
    }

    $installParams = @{
        Prefix  = $Prefix
        Version = $Version
        Repo    = $Repo
    }
    if ($LocalRepo) { $installParams["LocalRepo"] = $LocalRepo }
    if ($FromSource) { $installParams["FromSource"] = $true }
    if (-not $addPath) { $installParams["NoPath"] = $true }
    if ($addShortcut) { $installParams["StartMenuShortcut"] = $true }
    if ($DryRun) { $installParams["DryRun"] = $true }

    if ($installerScript) {
        & $installerScript @installParams
    }

    if ($enablePwdDefaults) {
        if ($DryRun) {
            Write-Log "[dry-run] Would write CipherGate Password Gate policy defaults -> $secCfgPath"
        } else {
            New-Item -ItemType Directory -Force -Path $configDir | Out-Null
            $policyObj = [ordered]@{
                schema_version                = 1
                module                        = "CipherGate"
                project_password_gate_default = $true
                kdf                           = "pbkdf2-hmac-sha256"
                pbkdf2_iterations             = 600000
                min_passphrase_length         = 8
                lockout_backoff_secs          = @(0, 0, 0, 5, 15, 60, 300)
                shieldscan_preflight          = $true
            }
            $policyObj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $secCfgPath -Encoding UTF8
            Write-Log "Wrote CipherGate Password Gate policy defaults -> $secCfgPath"
        }
    }

    $installedExe = Join-Path $Prefix "bin\hey-ho.exe"
    if ($DryRun) {
        Write-Log "[dry-run] Would verify installation via: & `"$installedExe`" install-status --prefix `"$Prefix`""
        Write-Log "[dry-run] Would run RigCheck doctor via: & `"$installedExe`" doctor"
        Write-Log "RigCheck setup wizard dry-run complete — zero files or registry keys were modified."
    } else {
        if (Test-Path -LiteralPath $installedExe) {
            Write-Log "Running verification: hey-ho install-status --prefix $Prefix"
            & $installedExe install-status --prefix $Prefix
            Write-Log "Running RigCheck verification: hey-ho doctor"
            try {
                & $installedExe doctor
            } catch {
                $v = & $installedExe --version
                Write-Log "Note: 'hey-ho doctor' not present in this build; verified binary: $v"
            }
        }
        Write-Host ""
        Write-Log "Hey-Ho setup complete!"
        Write-Log "  Start local Studio : hey-ho serve --port 0"
        Write-Log "  RigCheck doctor     : hey-ho doctor"
        Write-Log "  Graceful uninstall : Windows Settings -> Installed Apps -> Hey-Ho"
    }
} finally {
    if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
