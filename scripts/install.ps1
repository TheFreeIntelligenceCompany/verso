#Requires -Version 5.1
<#
.SYNOPSIS
  Install Verso (`verso.exe` and `verso-worker.exe`) on Windows with fail-closed SHA-256 verification.

.EXAMPLE
  irm https://raw.githubusercontent.com/TheFreeIntelligenceCompany/verso/main/scripts/install.ps1 | iex

.EXAMPLE
  .\install.ps1 -Version v0.1.1 -AddToPath
#>
[CmdletBinding()]
param(
    [string]$Version = $env:VERSO_VERSION,
    [string]$InstallDir = $(if ($env:VERSO_INSTALL_DIR) { $env:VERSO_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "verso\bin" }),
    [string]$ReleaseUrl = $(if ($env:VERSO_RELEASE_URL) { $env:VERSO_RELEASE_URL } else { "https://github.com/TheFreeIntelligenceCompany/verso/releases/download" }),
    [string]$ApiUrl = $(if ($env:VERSO_API_URL) { $env:VERSO_API_URL } else { "https://api.github.com/repos/TheFreeIntelligenceCompany/verso/releases/latest" }),
    [switch]$AddToPath,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Enforce TLS 1.2+ on Windows PowerShell 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

function Test-ValidUrl {
    param([string]$Url)
    if ($Url -match '^https://') { return }
    if (($Url -match '^http://|^file://') -and ($env:VERSO_ALLOW_INSECURE_HTTP -eq '1')) { return }
    throw "Refusing non-HTTPS URL '$Url' (set VERSO_ALLOW_INSECURE_HTTP=1 only for local testing)."
}

function Test-ValidTag {
    param([string]$Tag)
    if ([string]::IsNullOrWhiteSpace($Tag) -or $Tag -notmatch '^v[0-9A-Za-z._+-]{1,63}$' -or $Tag.Contains('..')) {
        throw "Invalid release tag '$Tag' (expected e.g. v0.1.1)."
    }
}

$arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($arch -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "Unsupported Windows architecture '$arch' (prebuilt Windows binaries currently target x86_64-pc-windows-msvc)."
}
$target = "x86_64-pc-windows-msvc"

if ([string]::IsNullOrWhiteSpace($Version)) {
    Test-ValidUrl $ApiUrl
    $headers = @{ "Accept" = "application/vnd.github+json"; "User-Agent" = "verso-installer" }
    $release = Invoke-RestMethod -Uri $ApiUrl -Headers $headers -TimeoutSec 30
    $Version = $release.tag_name
}
Test-ValidTag $Version

$archiveDir = "verso-$Version-$target"
$archiveName = "$archiveDir.zip"
$baseTrimmed = $ReleaseUrl.TrimEnd('/')
$archiveUrl = "$baseTrimmed/$Version/$archiveName"
$sumsUrl = "$baseTrimmed/$Version/SHA256SUMS.txt"

Test-ValidUrl $archiveUrl
Test-ValidUrl $sumsUrl

if ($DryRun) {
    Write-Output "Target:      $target"
    Write-Output "Version:     $Version"
    Write-Output "Archive URL: $archiveUrl"
    Write-Output "Sums URL:    $sumsUrl"
    Write-Output "Install dir: $InstallDir"
    exit 0
}

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("verso-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

try {
    $sumsPath = Join-Path $stageDir "SHA256SUMS.txt"
    $zipPath = Join-Path $stageDir $archiveName
    $extractDir = Join-Path $stageDir "extract"

    Write-Host "Downloading $archiveName..."
    Invoke-WebRequest -Uri $sumsUrl -OutFile $sumsPath -UseBasicParsing -TimeoutSec 60
    Invoke-WebRequest -Uri $archiveUrl -OutFile $zipPath -UseBasicParsing -TimeoutSec 300

    $expectedHash = $null
    foreach ($line in Get-Content -Path $sumsPath) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $archiveName) {
                $expectedHash = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expectedHash) {
        throw "Archive '$archiveName' not found in SHA256SUMS.txt."
    }

    $actualHash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for ${archiveName}: expected $expectedHash, got $actualHash."
    }
    Write-Host "Verified SHA-256: $actualHash"

    Expand-Archive -Path $zipPath -DestinationPath $extractDir -Force

    $srcVerso = Join-Path (Join-Path $extractDir $archiveDir) "verso.exe"
    $srcWorker = Join-Path (Join-Path $extractDir $archiveDir) "verso-worker.exe"
    if (-not (Test-Path -LiteralPath $srcVerso -PathType Leaf)) {
        throw "Archive missing '$archiveDir\verso.exe'."
    }
    if (-not (Test-Path -LiteralPath $srcWorker -PathType Leaf)) {
        throw "Archive missing '$archiveDir\verso-worker.exe'."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -LiteralPath $srcVerso -Destination (Join-Path $InstallDir "verso.exe") -Force
    Copy-Item -LiteralPath $srcWorker -Destination (Join-Path $InstallDir "verso-worker.exe") -Force

    $installedVer = & (Join-Path $InstallDir "verso.exe") --version
    Write-Host "Installed $installedVer and verso-worker.exe into $InstallDir"

    if ($AddToPath) {
        $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
        $parts = @()
        if ($userPath) { $parts = $userPath -split ';' | Where-Object { $_ -ne '' } }
        if ($parts -notcontains $InstallDir) {
            $newPath = ($parts + $InstallDir) -join ';'
            [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
            Write-Host "Added $InstallDir to your User PATH (restart your terminal to pick it up)."
        }
    } else {
        Write-Host ""
        Write-Host "Add to PATH for this session:"
        Write-Host "  `$env:PATH = `"$InstallDir;`$env:PATH`""
        Write-Host "Or re-run with -AddToPath to persist in your User PATH."
    }

    Write-Host ""
    Write-Host "Next steps:"
    Write-Host "  verso info"
    Write-Host "  verso run -d . -D -- cmd /C ""echo hello-verso > note.txt"""
}
finally {
    if (Test-Path -LiteralPath $stageDir) {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
