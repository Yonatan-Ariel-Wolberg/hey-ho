<#
.SYNOPSIS
    Hey-Ho Installer for Windows (MIT OR Apache-2.0)
.DESCRIPTION
    Installs the pure-Rust (std-only, zero external dependencies) `hey-ho` CLI & Studio binary.
    Tries a prebuilt GitHub Release archive first and cleanly falls back to a local pure-Rust
    source build with `cargo build --release --bin hey-ho`.
.EXAMPLE
    .\install.ps1
.EXAMPLE
    .\install.ps1 -FromSource -Prefix "$env:LOCALAPPDATA\Programs\hey-ho"
#>
[CmdletBinding()]
param(
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\hey-ho"),
    [string]$Version = "latest",
    [string]$Repo = "Yonatan-Ariel-Wolberg/hey-ho",
    [switch]$FromSource
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Log {
    param([string]$Message)
    Write-Host "[hey-ho] $Message" -ForegroundColor Cyan
}

function Get-TargetTriple {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($arch -eq "ARM64") {
        return "aarch64-pc-windows-msvc"
    }
    return "x86_64-pc-windows-msvc"
}

function Install-HeyHoBinary {
    param([string]$SourceExe, [string]$InstallPrefix)
    $binDir = Join-Path $InstallPrefix "bin"
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $destExe = Join-Path $binDir "hey-ho.exe"
    Copy-Item -LiteralPath $SourceExe -Destination $destExe -Force
    Write-Log "Installed binary to $destExe"
    return $destExe
}

function Add-ToUserPath {
    param([string]$BinDir)
    $currentPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $currentPath) {
        $currentPath = ""
    }
    $entries = $currentPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries)
    if ($entries -notcontains $BinDir) {
        $newPath = if ($currentPath.TrimEnd(";") -eq "") { $BinDir } else { "$($currentPath.TrimEnd(';'));$BinDir" }
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        Write-Log "Added $BinDir to User PATH (restart terminal to pick up)."
    }
}

function Try-InstallRelease {
    param([string]$WorkDir, [string]$Target)
    if ($Version -eq "latest") {
        $baseUrl = "https://github.com/$Repo/releases/latest/download"
        $archiveName = "hey-ho-$Target.zip"
    } else {
        $baseUrl = "https://github.com/$Repo/releases/download/$Version"
        $archiveName = "hey-ho-$Version-$Target.zip"
    }

    $assetUrl = "$baseUrl/$archiveName"
    $shaUrl = "$assetUrl.sha256"
    $zipPath = Join-Path $WorkDir $archiveName
    $shaPath = "$zipPath.sha256"

    Write-Log "Checking prebuilt release asset: $assetUrl"
    try {
        Invoke-WebRequest -Uri $assetUrl -OutFile $zipPath -UseBasicParsing
    } catch {
        return $null
    }

    try {
        Invoke-WebRequest -Uri $shaUrl -OutFile $shaPath -UseBasicParsing
        $expected = ((Get-Content -LiteralPath $shaPath -Raw).Trim() -split "\s+")[0].ToLowerInvariant()
        if ($expected) {
            $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch for $archiveName (expected $expected, got $actual)"
            }
            Write-Log "SHA-256 checksum verified."
        }
    } catch {
        if ($_.Exception.Message -like "SHA-256 mismatch*") {
            throw
        }
    }

    $extractDir = Join-Path $WorkDir "extract"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -Path $extractDir -Filter "hey-ho.exe" -Recurse | Select-Object -First 1
    if (-not $exe) {
        return $null
    }
    return (Install-HeyHoBinary -SourceExe $exe.FullName -InstallPrefix $Prefix)
}

function Install-FromSource {
    param([string]$WorkDir)
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "cargo is required to build from source. Install Rust from https://rustup.rs/ first."
    }
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
        throw "git is required to clone https://github.com/$Repo.git."
    }

    $srcDir = Join-Path $WorkDir "src"
    $repoUrl = "https://github.com/$Repo.git"
    Write-Log "Cloning $repoUrl (pure Rust std-only, 0 external crates.io deps)..."
    if ($Version -ne "latest") {
        & git clone --depth 1 --branch $Version $repoUrl $srcDir
    } else {
        & git clone --depth 1 $repoUrl $srcDir
    }
    if ($LASTEXITCODE -ne 0) { throw "git clone failed with exit code $LASTEXITCODE" }

    Write-Log "Building optimized release binary (cargo build --release --bin hey-ho)..."
    Push-Location $srcDir
    try {
        & cargo build --release --bin hey-ho
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }

    $builtExe = Join-Path $srcDir "target\release\hey-ho.exe"
    return (Install-HeyHoBinary -SourceExe $builtExe -InstallPrefix $Prefix)
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hey-ho-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

try {
    $target = Get-TargetTriple
    Write-Log "Detected target: $target"

    $installedExe = $null
    if (-not $FromSource) {
        $installedExe = Try-InstallRelease -WorkDir $workDir -Target $target
    }
    if (-not $installedExe) {
        if (-not $FromSource) {
            Write-Log "No prebuilt release asset found for $target; falling back to pure-Rust source build..."
        }
        $installedExe = Install-FromSource -WorkDir $workDir
    }

    Add-ToUserPath -BinDir (Split-Path -Parent $installedExe)
    $verOut = & $installedExe --version
    Write-Log "Verified: $verOut"
    Write-Log "Quick start: hey-ho serve --port 0"
} finally {
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}
