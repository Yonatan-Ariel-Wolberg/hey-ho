<#
.SYNOPSIS
    Hey-Ho Graceful Per-User Installer for Windows 10/11 (MIT OR Apache-2.0)
.DESCRIPTION
    Installs the pure-Rust (std-only, zero external dependencies) `hey-ho` CLI & Studio binary
    strictly in per-user space (%LOCALAPPDATA%\Programs\hey-ho). NEVER requests UAC Admin rights.
    Registers a clean per-user entry in Windows Settings -> Installed Apps (HKCU Uninstall)
    pointing to a bundled local `uninstall.ps1` for effortless 1-click graceful removal.
.EXAMPLE
    .\install.ps1
.EXAMPLE
    .\install.ps1 -DryRun
.EXAMPLE
    .\install.ps1 -LocalRepo C:\src\hey-ho -StartMenuShortcut
#>
[CmdletBinding()]
param(
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\hey-ho"),
    [string]$Version = "latest",
    [string]$Repo = "Yonatan-Ariel-Wolberg/hey-ho",
    [string]$LocalRepo = "",
    [switch]$FromSource,
    [switch]$NoPath,
    [switch]$StartMenuShortcut,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Log {
    param([string]$Message)
    Write-Host "[hey-ho] $Message" -ForegroundColor Cyan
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

$Prefix = Assert-SafePrefix -Candidate $Prefix
if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
    throw "Invalid -Repo format (expected owner/repo): $Repo"
}
if ($Version -match '[\x00-\x1F\x7F\s]' -or $Version.Contains("..")) {
    throw "Invalid -Version value: $Version"
}
if ($LocalRepo -and ($LocalRepo -match '[\x00-\x1F\x7F]' -or $LocalRepo.Contains('"'))) {
    throw "Invalid -LocalRepo path: control characters or double quotes are not permitted."
}

function Broadcast-EnvChange {
    try {
        $sig = @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
        $type = Add-Type -MemberDefinition $sig -Name "HeyHoWin32Env" -Namespace "HeyHo" -PassThru -ErrorAction SilentlyContinue
        if ($type) {
            $res = [UIntPtr]::Zero
            [void]$type::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 0x0002, 2000, [ref]$res)
        }
    } catch {
        # Non-fatal; new terminals still inherit updated User PATH
    }
}

function Get-TargetTriple {
    if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") {
        return "aarch64-pc-windows-msvc"
    }
    return "x86_64-pc-windows-msvc"
}

function Stop-RunningHeyHo {
    $procs = Get-Process -Name "hey-ho" -ErrorAction SilentlyContinue
    if ($procs) {
        if ($DryRun) {
            Write-Log "[dry-run] Would gracefully stop running hey-ho.exe process(es)."
            return
        }
        Write-Log "Gracefully stopping running hey-ho.exe before upgrade..."
        foreach ($p in $procs) {
            try { $p.CloseMainWindow() | Out-Null } catch {}
        }
        Start-Sleep -Milliseconds 500
        Get-Process -Name "hey-ho" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

function Install-HeyHoBinary {
    param([string]$SourceExe, [string]$InstallPrefix)
    $binDir = Join-Path $InstallPrefix "bin"
    $destExe = Join-Path $binDir "hey-ho.exe"
    if ($DryRun) {
        Write-Log "[dry-run] Would install executable -> $destExe"
        return $destExe
    }
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $tmpExe = Join-Path $binDir (".hey-ho.tmp." + $PID + ".exe")
    Copy-Item -LiteralPath $SourceExe -Destination $tmpExe -Force
    Move-Item -LiteralPath $tmpExe -Destination $destExe -Force
    Write-Log "Installed binary -> $destExe"
    return $destExe
}

function Add-ToUserPath {
    param([string]$BinDir)
    if ($NoPath) {
        Write-Log "Skipping User PATH modification (-NoPath)."
        return
    }
    $currentPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $currentPath) { $currentPath = "" }
    $entries = @($currentPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries))
    $normalized = @($entries | ForEach-Object { $_.TrimEnd("\") })
    if ($normalized -contains $BinDir.TrimEnd("\")) {
        Write-Log "User PATH already contains $BinDir."
        return
    }
    if ($DryRun) {
        Write-Log "[dry-run] Would add $BinDir to HKCU User PATH."
        return
    }
    $newPath = if ($currentPath.TrimEnd(";") -eq "") { $BinDir } else { "$($currentPath.TrimEnd(';'));$BinDir" }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Broadcast-EnvChange
    Write-Log "Added $BinDir to User PATH (per-user HKCU, zero admin rights)."
}

function Install-BundledUninstaller {
    param([string]$InstallPrefix)
    $dest = Join-Path $InstallPrefix "uninstall.ps1"
    if ($DryRun) {
        Write-Log "[dry-run] Would install offline uninstaller -> $dest"
        return $dest
    }
    New-Item -ItemType Directory -Force -Path $InstallPrefix | Out-Null

    $localCandidate = ""
    if ($LocalRepo -and (Test-Path -LiteralPath (Join-Path $LocalRepo "docs\uninstall.ps1"))) {
        $localCandidate = Join-Path $LocalRepo "docs\uninstall.ps1"
    } elseif ($PSScriptRoot -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot "uninstall.ps1"))) {
        $localCandidate = Join-Path $PSScriptRoot "uninstall.ps1"
    }

    if ($localCandidate) {
        Copy-Item -LiteralPath $localCandidate -Destination $dest -Force
    } else {
        $rawUrl = "https://raw.githubusercontent.com/$Repo/main/docs/uninstall.ps1"
        try {
            Invoke-WebRequest -Uri $rawUrl -OutFile $dest -UseBasicParsing
        } catch {
            # Offline fallback minimal uninstaller
            @'
param([string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\hey-ho"))
if ([string]::IsNullOrWhiteSpace($Prefix) -or $Prefix -match '[\x00-\x1F\x7F]' -or $Prefix.Contains('"')) {
    throw "Refusing unsafe prefix"
}
Get-Process -Name "hey-ho" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$binDir = Join-Path $Prefix "bin"
$cur = [Environment]::GetEnvironmentVariable("Path", "User")
if ($cur) {
    $kept = @($cur.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $_.TrimEnd("\") -ine $binDir.TrimEnd("\") })
    [Environment]::SetEnvironmentVariable("Path", ($kept -join ";"), "User")
}
Remove-Item -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HeyHo" -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $Prefix -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "[hey-ho] Uninstalled from $Prefix"
'@ | Set-Content -LiteralPath $dest -Encoding UTF8
        }
    }
    Write-Log "Installed offline uninstaller -> $dest"
    return $dest
}

function Register-PerUserUninstallEntry {
    param([string]$InstallPrefix, [string]$UninstallerPath, [string]$VersionLabel, [string]$ExePath)
    $regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HeyHo"
    if ($DryRun) {
        Write-Log "[dry-run] Would register per-user Windows Installed Apps entry -> $regPath"
        return
    }
    $safeUninst = Assert-SafePrefix -Candidate $UninstallerPath
    $safePrefix = Assert-SafePrefix -Candidate $InstallPrefix
    New-Item -Path $regPath -Force | Out-Null
    $uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$safeUninst`" -Prefix `"$safePrefix`""
    $quietCmd = "$uninstallCmd -Yes"
    Set-ItemProperty -Path $regPath -Name "DisplayName" -Value "Hey-Ho (Pure-Rust Offline Publishing Suite)"
    Set-ItemProperty -Path $regPath -Name "DisplayVersion" -Value $VersionLabel
    Set-ItemProperty -Path $regPath -Name "Publisher" -Value "Yonatan Ariel Wolberg (MIT OR Apache-2.0)"
    Set-ItemProperty -Path $regPath -Name "URLInfoAbout" -Value "https://github.com/$Repo"
    Set-ItemProperty -Path $regPath -Name "InstallLocation" -Value $safePrefix
    Set-ItemProperty -Path $regPath -Name "DisplayIcon" -Value $ExePath
    Set-ItemProperty -Path $regPath -Name "UninstallString" -Value $uninstallCmd
    Set-ItemProperty -Path $regPath -Name "QuietUninstallString" -Value $quietCmd
    Set-ItemProperty -Path $regPath -Name "NoModify" -Value 1 -Type DWord
    Set-ItemProperty -Path $regPath -Name "NoRepair" -Value 1 -Type DWord
    Write-Log "Registered per-user Windows Settings -> Installed Apps entry (graceful 1-click uninstall)."
}

function Install-StartMenuLauncher {
    param([string]$ExePath)
    if (-not $StartMenuShortcut) { return "" }
    $lnkPath = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Hey-Ho Studio.lnk"
    if ($DryRun) {
        Write-Log "[dry-run] Would create Start Menu shortcut -> $lnkPath"
        return $lnkPath
    }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $sc = $shell.CreateShortcut($lnkPath)
        $sc.TargetPath = $ExePath
        $sc.Arguments = "serve --port 0"
        $sc.WorkingDirectory = $env:USERPROFILE
        $sc.Description = "Hey-Ho Pure-Rust Offline Publishing Suite (127.0.0.1)"
        $sc.Save()
        Write-Log "Created Start Menu shortcut -> $lnkPath"
        return $lnkPath
    } catch {
        Write-Log "Warning: could not create Start Menu shortcut ($($_.Exception.Message))."
        return ""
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
        if ($_.Exception.Message -like "SHA-256 mismatch*") { throw }
    }

    $extractDir = Join-Path $WorkDir "extract"
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
    $exe = Get-ChildItem -LiteralPath $extractDir -Filter "hey-ho.exe" -Recurse | Select-Object -First 1
    if (-not $exe) { return $null }
    return (Install-HeyHoBinary -SourceExe $exe.FullName -InstallPrefix $Prefix)
}

function Install-FromLocal {
    param([string]$RepoDir)
    $cargoToml = Join-Path $RepoDir "Cargo.toml"
    if (-not (Test-Path -LiteralPath $cargoToml)) {
        throw "Not a hey-ho repository: $RepoDir"
    }
    $builtExe = Join-Path $RepoDir "target\release\hey-ho.exe"
    if (-not (Test-Path -LiteralPath $builtExe)) {
        if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
            throw "cargo is required to build from local source."
        }
        if ($DryRun) {
            Write-Log "[dry-run] Would run cargo build --release --offline --bin hey-ho in $RepoDir"
        } else {
            Write-Log "Building pure-Rust release binary offline in $RepoDir..."
            Push-Location -LiteralPath $RepoDir
            try {
                & cargo build --release --offline --bin hey-ho
                if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
            } finally { Pop-Location }
        }
    }
    return (Install-HeyHoBinary -SourceExe $builtExe -InstallPrefix $Prefix)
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
    if ($DryRun) {
        Write-Log "[dry-run] Would clone $repoUrl and build with cargo build --release --bin hey-ho"
        return (Install-HeyHoBinary -SourceExe (Join-Path $srcDir "target\release\hey-ho.exe") -InstallPrefix $Prefix)
    }
    Write-Log "Cloning $repoUrl (pure Rust std-only, 0 external crates.io deps)..."
    if ($Version -ne "latest") {
        & git clone --depth 1 --branch $Version -- $repoUrl $srcDir
    } else {
        & git clone --depth 1 -- $repoUrl $srcDir
    }
    if ($LASTEXITCODE -ne 0) { throw "git clone failed with exit code $LASTEXITCODE" }

    Write-Log "Building optimized release binary (cargo build --release --bin hey-ho)..."
    Push-Location -LiteralPath $srcDir
    try {
        & cargo build --release --bin hey-ho
        if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }

    $builtExe = Join-Path $srcDir "target\release\hey-ho.exe"
    return (Install-HeyHoBinary -SourceExe $builtExe -InstallPrefix $Prefix)
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hey-ho-install-" + [System.Guid]::NewGuid().ToString("N"))
if (-not $DryRun) {
    New-Item -ItemType Directory -Force -Path $workDir | Out-Null
}

try {
    $target = Get-TargetTriple
    Write-Log "Detected target: $target (prefix: $Prefix, per-user only, zero UAC)"
    Stop-RunningHeyHo

    $installedExe = $null
    if ($LocalRepo) {
        $installedExe = Install-FromLocal -RepoDir $LocalRepo
    } elseif ($FromSource) {
        $installedExe = Install-FromSource -WorkDir $workDir
    } elseif ($DryRun) {
        Write-Log "[dry-run] Would try prebuilt release for $target, else build from pure-Rust source."
        $installedExe = Install-HeyHoBinary -SourceExe (Join-Path $workDir "hey-ho.exe") -InstallPrefix $Prefix
    } else {
        $installedExe = Try-InstallRelease -WorkDir $workDir -Target $target
        if (-not $installedExe -and $target -eq "aarch64-pc-windows-msvc") {
            Write-Log "No native ARM64 asset found for $Version; trying x86_64-pc-windows-msvc (Windows 11 Prism compatible)..."
            $installedExe = Try-InstallRelease -WorkDir $workDir -Target "x86_64-pc-windows-msvc"
        }
        if (-not $installedExe) {
            Write-Log "No prebuilt release asset found for $target; falling back to pure-Rust source build..."
            $installedExe = Install-FromSource -WorkDir $workDir
        }
    }

    $uninstallerPath = Install-BundledUninstaller -InstallPrefix $Prefix
    Add-ToUserPath -BinDir (Split-Path -Parent $installedExe)
    $shortcutPath = Install-StartMenuLauncher -ExePath $installedExe

    $verStr = "0.1.0"
    if (-not $DryRun -and (Test-Path -LiteralPath $installedExe)) {
        $verOut = (& $installedExe --version | Out-String).Trim()
        Write-Log "Verified: $verOut"
        if ($verOut -match 'hey-ho\s+([0-9]+\.[0-9]+\.[0-9]+)') { $verStr = $Matches[1] }
    }

    Register-PerUserUninstallEntry -InstallPrefix $Prefix -UninstallerPath $uninstallerPath -VersionLabel $verStr -ExePath $installedExe

    $manifestPath = Join-Path $Prefix "install-manifest.json"
    if ($DryRun) {
        Write-Log "[dry-run] Would write install manifest -> $manifestPath"
        Write-Log "Dry-run complete: zero files or registry keys were modified."
    } else {
        $manifestObj = [ordered]@{
            app                = "hey-ho"
            version            = $verStr
            os                 = "Windows"
            prefix             = $Prefix
            binary             = $installedExe
            uninstaller_script = $uninstallerPath
            shortcut           = $shortcutPath
            path_added         = (-not $NoPath)
            installed_at_utc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        }
        $manifestObj | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $manifestPath -Encoding UTF8
        Write-Log "Wrote install manifest -> $manifestPath"
        Write-Log "Install complete! Quick start: hey-ho serve --port 0"
        Write-Log "Graceful uninstall anytime via Windows Settings -> Installed Apps -> Hey-Ho, or: & `"$uninstallerPath`""
    }
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
