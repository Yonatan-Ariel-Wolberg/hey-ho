<#
.SYNOPSIS
    Hey-Ho RigCheck — Guided Graceful Uninstall Wizard for Windows 10/11 (MIT OR Apache-2.0)
.DESCRIPTION
    Previews every Hey-Ho binary, Start Menu shortcut, HKCU registry entry, and HKCU User
    PATH entry before removal; asks whether to keep or purge user config while NEVER
    touching user manuscripts or project folders; invokes uninstall.ps1 cleanly; and
    verifies clean removal. Zero UAC / Admin elevation required.
.EXAMPLE
    .\uninstall-wizard.ps1 -DryRun
.EXAMPLE
    .\uninstall-wizard.ps1 -Yes
.EXAMPLE
    .\uninstall-wizard.ps1 -PurgeConfig -Yes
#>
[CmdletBinding()]
param(
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\hey-ho"),
    [switch]$PurgeConfig,
    [switch]$DryRun,
    [Alias("NonInteractive")]
    [switch]$Yes,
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
    Write-Host "[hey-ho-uninstall-wizard] $Message" -ForegroundColor Cyan
}

function Assert-SafePrefix {
    param([string]$Candidate)
    if ([string]::IsNullOrWhiteSpace($Candidate)) {
        throw "Refusing empty uninstall prefix."
    }
    if ($Candidate -match '[\x00-\x1F\x7F]') {
        throw "Refusing unsafe uninstall prefix containing control characters or newlines."
    }
    if ($Candidate.Contains('"')) {
        throw "Refusing unsafe uninstall prefix containing double-quote characters."
    }
    $norm = $Candidate.TrimEnd("\")
    if ($norm.Length -lt 5) {
        throw "Refusing unsafe uninstall prefix: $Candidate"
    }
    foreach ($b in @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, $env:SystemRoot)) {
        if ($b -and $norm -ieq $b.TrimEnd("\")) {
            throw "Refusing unsafe uninstall prefix: $Candidate"
        }
    }
    return $norm
}

$normPrefix = Assert-SafePrefix -Candidate $Prefix
$binDir = Join-Path $normPrefix "bin"
$exePath = Join-Path $binDir "hey-ho.exe"
$manifestPath = Join-Path $normPrefix "install-manifest.json"
$shortcutPath = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Hey-Ho Studio.lnk"
$configDir = Join-Path $env:APPDATA "hey-ho"
$cacheDir = Join-Path $env:LOCALAPPDATA "hey-ho"
$uninstallReg = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HeyHo"

Write-Host ""
Write-Host "==================================================================" -ForegroundColor DarkYellow
Write-Host "  Hey-Ho RigCheck — Guided Graceful Uninstall Wizard" -ForegroundColor White
Write-Host "  Guarantee: Your manuscripts, theses & projects are NEVER touched" -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor DarkYellow
Write-Host ""

# STEP 1: Exact Preview of Every Artifact to Remove
Write-Host "Step 1/4 — Exact Removal Preview (Prefix: $normPrefix)" -ForegroundColor Yellow

function Show-PreviewItem {
    param([string]$Label, [string]$Path, [string]$Action)
    $exists = Test-Path -LiteralPath $Path
    $tag = if ($exists) { $Action } else { "NOT PRESENT" }
    Write-Host ("  [{0,-11}] {1,-26} : {2}" -f $tag, $Label, $Path)
}

Show-PreviewItem -Label "Executable Binary" -Path $exePath -Action "WILL REMOVE"
Show-PreviewItem -Label "Install Manifest" -Path $manifestPath -Action "WILL REMOVE"
Show-PreviewItem -Label "Install Directory" -Path $normPrefix -Action "WILL REMOVE"
Show-PreviewItem -Label "Start Menu Shortcut" -Path $shortcutPath -Action "WILL REMOVE"
Show-PreviewItem -Label "HKCU Installed Apps" -Path $uninstallReg -Action "WILL REMOVE"
Show-PreviewItem -Label "HKCU .mwproj Class" -Path "HKCU:\Software\Classes\.mwproj" -Action "WILL REMOVE"
Show-PreviewItem -Label "HKCU HeyHo.Project" -Path "HKCU:\Software\Classes\HeyHo.Project" -Action "WILL REMOVE"
Show-PreviewItem -Label "Cache Directory" -Path $cacheDir -Action "WILL REMOVE"

$currentPath = [Environment]::GetEnvironmentVariable("Path", "User")
$hasPathEntry = $false
if ($currentPath) {
    $entries = @($currentPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries))
    $hasPathEntry = @($entries | Where-Object { $_.TrimEnd("\") -ieq $binDir.TrimEnd("\") }).Count -gt 0
}
$pathTag = if ($hasPathEntry) { "STRIP ENTRY" } else { "NOT PRESENT" }
Write-Host ("  [{0,-11}] {1,-26} : {2}" -f $pathTag, "HKCU User PATH", $binDir)

# STEP 2: Config Disposition
Write-Host ""
Write-Host "Step 2/4 — User Configuration Preference" -ForegroundColor Yellow
$doPurge = [bool]$PurgeConfig
if (-not $PSBoundParameters.ContainsKey("PurgeConfig") -and -not $Yes -and (Test-Path -LiteralPath $configDir)) {
    Write-Host "Found user config directory: $configDir"
    $ans = Read-Host "Purge user config directory as well? (Default: Keep for future reinstalls) [y/N]"
    $doPurge = ($ans -in @("y", "Y", "yes", "YES"))
}
Show-PreviewItem -Label "Config Directory" -Path $configDir -Action $(if ($doPurge) { "WILL PURGE" } else { "WILL KEEP" })
Write-Host ("  [{0,-11}] {1,-26} : {2}" -f "PROTECTED", "User Manuscripts", "All user documents, theses & project folders")
Write-Host ""

# STEP 3: Confirm & Invoke uninstall.ps1
Write-Host ("Step 3/4 — Execute Graceful Uninstaller (" + $(if ($DryRun) { "DRY-RUN" } else { "LIVE" }) + ")") -ForegroundColor Yellow
if (-not $DryRun -and -not $Yes) {
    $confirm = Read-Host "Proceed with graceful uninstall of Hey-Ho from $normPrefix? [y/N]"
    if ($confirm -notin @("y", "Y", "yes", "YES")) {
        Write-Log "Uninstall cancelled by user. Zero files or registry keys were changed."
        exit 0
    }
}

$uninstallerScript = ""
if ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot "uninstall.ps1"))) {
    $uninstallerScript = Join-Path $PSScriptRoot "uninstall.ps1"
} elseif (Test-Path -LiteralPath (Join-Path $normPrefix "uninstall.ps1")) {
    $uninstallerScript = Join-Path $normPrefix "uninstall.ps1"
} else {
    throw "Could not locate uninstall.ps1 (checked script directory and $normPrefix\uninstall.ps1)."
}

$uninstParams = @{
    Prefix = $normPrefix
    Yes    = $true
}
if ($DryRun) { $uninstParams["DryRun"] = $true }
if ($doPurge) { $uninstParams["PurgeConfig"] = $true }

& $uninstallerScript @uninstParams

# STEP 4: Verification
Write-Host ""
Write-Host "Step 4/4 — Post-Uninstall Verification" -ForegroundColor Yellow
if ($DryRun) {
    Write-Log "[dry-run] Verification skipped (zero files or registry keys were removed)."
    exit 0
}

$issues = @()
if (Test-Path -LiteralPath $exePath) { $issues += "Binary still exists: $exePath" }
if (Test-Path -LiteralPath $uninstallReg) { $issues += "HKCU Uninstall key still exists: $uninstallReg" }
$postPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($postPath) {
    $rem = @($postPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $_.TrimEnd("\") -ieq $binDir.TrimEnd("\") })
    if ($rem.Count -gt 0) { $issues += "HKCU User PATH still contains: $binDir" }
}

if ($issues.Count -eq 0) {
    Write-Log "[PASS] Clean removal verified: binary, HKCU Installed Apps key, and User PATH entry are gone."
    Write-Log "Your user documents and manuscripts were untouched."
} else {
    foreach ($iss in $issues) { Write-Log "Warning: $iss" }
    exit 1
}
