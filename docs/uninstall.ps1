<#
.SYNOPSIS
    Hey-Ho Graceful Per-User Uninstaller for Windows 10/11 (MIT OR Apache-2.0)
.DESCRIPTION
    Cleanly removes hey-ho.exe, removes ONLY Hey-Ho's entry from HKCU User PATH,
    removes the HKCU Windows Installed Apps entry and optional Start Menu shortcut,
    and deletes the install folder while strictly preserving all user documents and projects.
    Never touches HKLM or system files; never requires UAC Admin elevation.
    Uses injection-proof Base64-encoded PowerShell deferred cleanup (zero cmd.exe /c).
.EXAMPLE
    .\uninstall.ps1 -DryRun
.EXAMPLE
    .\uninstall.ps1 -Yes
.EXAMPLE
    .\uninstall.ps1 -Yes -PurgeConfig
#>
[CmdletBinding()]
param(
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA "Programs\hey-ho"),
    [switch]$PurgeConfig,
    [switch]$DryRun,
    [switch]$Yes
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
    $blocked = @()
    if ($env:USERPROFILE) { $blocked += $env:USERPROFILE.TrimEnd("\") }
    if ($env:LOCALAPPDATA) { $blocked += $env:LOCALAPPDATA.TrimEnd("\") }
    if ($env:APPDATA) { $blocked += $env:APPDATA.TrimEnd("\") }
    if ($env:SystemRoot) { $blocked += $env:SystemRoot.TrimEnd("\") }
    foreach ($b in $blocked) {
        if ($norm -ieq $b) {
            throw "Refusing unsafe uninstall prefix: $Candidate"
        }
    }
    return $norm
}

function Broadcast-EnvChange {
    try {
        $sig = @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
        $type = Add-Type -MemberDefinition $sig -Name "HeyHoWin32EnvUninst" -Namespace "HeyHo" -PassThru -ErrorAction SilentlyContinue
        if ($type) {
            $res = [UIntPtr]::Zero
            [void]$type::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, "Environment", 0x0002, 2000, [ref]$res)
        }
    } catch {
        # Non-fatal
    }
}

# Injection-proof deferred directory removal: passes UTF-8 Base64 literal path to hidden
# PowerShell via -EncodedCommand (never invokes cmd.exe /c; immune to &, |, ^, %, ;, quotes, spaces).
function Invoke-DeferredSelfCleanup {
    param(
        [Parameter(Mandatory = $true)][string]$TargetDir,
        [Parameter(Mandatory = $true)][string]$ExePath,
        [Parameter(Mandatory = $true)][string]$BinDir
    )
    $dirB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($TargetDir))
    $exeB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($ExePath))
    $binB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($BinDir))

    $cleanupScript = @"
Start-Sleep -Seconds 2
`$exe = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$exeB64'))
`$bin = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$binB64'))
`$dir = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$dirB64'))
if (Test-Path -LiteralPath `$exe) { Remove-Item -LiteralPath `$exe -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath `$bin) { Remove-Item -LiteralPath `$bin -Recurse -Force -ErrorAction SilentlyContinue }
if (Test-Path -LiteralPath `$dir) { Remove-Item -LiteralPath `$dir -Recurse -Force -ErrorAction SilentlyContinue }
"@
    $encodedCmd = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($cleanupScript))
    $psExe = Join-Path $PSHOME "powershell.exe"
    if (-not (Test-Path -LiteralPath $psExe)) {
        $psExe = Join-Path $PSHOME "pwsh.exe"
    }
    if (-not (Test-Path -LiteralPath $psExe)) {
        $psExe = "powershell.exe"
    }
    Start-Process -FilePath $psExe -ArgumentList @(
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle", "Hidden",
        "-EncodedCommand", $encodedCmd
    ) -WindowStyle Hidden -ErrorAction SilentlyContinue
}

$normPrefix = Assert-SafePrefix -Candidate $Prefix

$BinDir = Join-Path $normPrefix "bin"
$ExePath = Join-Path $BinDir "hey-ho.exe"
$manifestPath = Join-Path $normPrefix "install-manifest.json"
$shortcutPath = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Hey-Ho Studio.lnk"
$configDir = Join-Path $env:APPDATA "hey-ho"
$cacheDir = Join-Path $env:LOCALAPPDATA "hey-ho"
$uninstallReg = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\HeyHo"

if (-not $DryRun -and -not $Yes) {
    Write-Host "[hey-ho] This will cleanly uninstall Hey-Ho from: $normPrefix" -ForegroundColor Yellow
    Write-Host "[hey-ho] Your manuscripts, documents, and project folders will NOT be touched."
    if ($PurgeConfig) {
        Write-Host "[hey-ho] -PurgeConfig specified: $configDir and $cacheDir will also be removed."
    }
    $ans = Read-Host "Proceed with graceful uninstall? [y/N]"
    if ($ans -notin @("y", "Y", "yes", "YES")) {
        Write-Log "Uninstall cancelled; nothing was changed."
        exit 0
    }
}

# 1. Gracefully stop any running user hey-ho.exe
$procs = Get-Process -Name "hey-ho" -ErrorAction SilentlyContinue
if ($procs) {
    if ($DryRun) {
        Write-Log "[dry-run] Would gracefully stop running hey-ho.exe process(es)."
    } else {
        Write-Log "Gracefully stopping running hey-ho.exe..."
        foreach ($p in $procs) {
            try { $p.CloseMainWindow() | Out-Null } catch {}
        }
        Start-Sleep -Milliseconds 600
        Get-Process -Name "hey-ho" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    }
}

# 2. Surgically remove ONLY <Prefix>\bin from HKCU User PATH
$currentPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($currentPath) {
    $entries = @($currentPath.Split(";", [System.StringSplitOptions]::RemoveEmptyEntries))
    $filtered = @($entries | Where-Object { $_.TrimEnd("\") -ine $BinDir.TrimEnd("\") })
    if ($filtered.Count -ne $entries.Count) {
        if ($DryRun) {
            Write-Log "[dry-run] Would remove $BinDir from HKCU User PATH (preserving all other entries)."
        } else {
            [Environment]::SetEnvironmentVariable("Path", ($filtered -join ";"), "User")
            Broadcast-EnvChange
            Write-Log "Removed $BinDir from HKCU User PATH."
        }
    }
}

# 3. Remove per-user HKCU Uninstall entry and optional HKCU file associations
foreach ($reg in @(
    $uninstallReg,
    "HKCU:\Software\Classes\.mwproj",
    "HKCU:\Software\Classes\HeyHo.Project"
)) {
    if (Test-Path -LiteralPath $reg) {
        if ($DryRun) {
            Write-Log "[dry-run] Would remove HKCU registry key: $reg"
        } else {
            Remove-Item -LiteralPath $reg -Recurse -Force -ErrorAction SilentlyContinue
            Write-Log "Removed HKCU registry key: $reg"
        }
    }
}

# 4. Remove Start Menu shortcut if present
if (Test-Path -LiteralPath $shortcutPath) {
    if ($DryRun) {
        Write-Log "[dry-run] Would remove Start Menu shortcut: $shortcutPath"
    } else {
        Remove-Item -LiteralPath $shortcutPath -Force -ErrorAction SilentlyContinue
        Write-Log "Removed Start Menu shortcut: $shortcutPath"
    }
}

# 5. Remove cache (and config only when -PurgeConfig is set)
if (Test-Path -LiteralPath $cacheDir) {
    if ($DryRun) {
        Write-Log "[dry-run] Would remove cache directory: $cacheDir"
    } else {
        Remove-Item -LiteralPath $cacheDir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Log "Removed cache directory: $cacheDir"
    }
}

if ($PurgeConfig) {
    if (Test-Path -LiteralPath $configDir) {
        if ($DryRun) {
            Write-Log "[dry-run] Would remove config directory (-PurgeConfig): $configDir"
        } else {
            Remove-Item -LiteralPath $configDir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Log "Removed config directory: $configDir"
        }
    }
} elseif (Test-Path -LiteralPath $configDir) {
    Write-Log "Kept config directory: $configDir (pass -PurgeConfig to delete)."
}

# 6. Remove binary, manifest, and install directory (handling self-deletion safely without cmd.exe)
if (Test-Path -LiteralPath $ExePath) {
    if ($DryRun) {
        Write-Log "[dry-run] Would remove binary: $ExePath"
    } else {
        Remove-Item -LiteralPath $ExePath -Force -ErrorAction SilentlyContinue
        Write-Log "Removed binary: $ExePath"
    }
}

if (Test-Path -LiteralPath $manifestPath) {
    if ($DryRun) {
        Write-Log "[dry-run] Would remove install manifest: $manifestPath"
    } else {
        Remove-Item -LiteralPath $manifestPath -Force -ErrorAction SilentlyContinue
        Write-Log "Removed install manifest: $manifestPath"
    }
}

if (Test-Path -LiteralPath $normPrefix) {
    if ($DryRun) {
        Write-Log "[dry-run] Would remove install folder: $normPrefix"
    } else {
        $selfPath = $MyInvocation.MyCommand.Path
        $runningInsidePrefix = $selfPath -and $selfPath.StartsWith($normPrefix, [System.StringComparison]::OrdinalIgnoreCase)
        if ($runningInsidePrefix) {
            if (Test-Path -LiteralPath $BinDir) {
                Remove-Item -LiteralPath $BinDir -Recurse -Force -ErrorAction SilentlyContinue
            }
            Invoke-DeferredSelfCleanup -TargetDir $normPrefix -ExePath $ExePath -BinDir $BinDir
            Write-Log "Scheduled safe PowerShell deferred cleanup of $normPrefix after script exits."
        } else {
            Remove-Item -LiteralPath $normPrefix -Recurse -Force -ErrorAction SilentlyContinue
            Write-Log "Removed install folder: $normPrefix"
        }
    }
}

if ($DryRun) {
    Write-Log "Dry-run complete: zero files or registry keys were removed."
} else {
    Write-Log "Hey-Ho has been cleanly and gracefully uninstalled. Your user documents were untouched."
}
