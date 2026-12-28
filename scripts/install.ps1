<#
.SYNOPSIS
    Cross-platform installer for Secrets Sprawl Inventory (`ssi`) on Windows.

.DESCRIPTION
    Downloads the latest prebuilt `ssi.exe` release archive from GitHub Releases,
    verifies its SHA-256 checksum, installs it into $InstallDir (default:
    $env:LOCALAPPDATA\ssi\bin), and adds that directory to the current user's PATH.

    If no prebuilt release exists yet and Cargo is available inside a local checkout
    (or when -FromSource is passed), it builds and installs from source instead.

.EXAMPLE
    irm https://raw.githubusercontent.com/Lasmaroussema/Secret-inventory/main/scripts/install.ps1 | iex

.EXAMPLE
    .\scripts\install.ps1 -FromSource -NoAws
#>
param(
    [string]$Version = $(if ($env:SSI_VERSION) { $env:SSI_VERSION } else { "latest" }),
    [string]$InstallDir = $(if ($env:SSI_INSTALL_DIR) { $env:SSI_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "ssi\bin" }),
    [string]$Repo = $(if ($env:SSI_REPO) { $env:SSI_REPO } else { "Lasmaroussema/Secret-inventory" }),
    [switch]$FromSource = ($env:SSI_FROM_SOURCE -eq "1"),
    [switch]$NoAws = ($env:SSI_NO_AWS -eq "1")
)

$ErrorActionPreference = "Stop"

function Get-TargetTriple {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($arch.ToUpperInvariant()) {
        "AMD64" { return "x86_64-pc-windows-msvc" }
        "ARM64" { return "aarch64-pc-windows-msvc" }
        default { throw "Unsupported Windows architecture: $arch" }
    }
}

function Add-ToUserPath {
    param([string]$Dir)
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if ($userPath) {
        $entries = $userPath -split ";" | Where-Object { $_ -ne "" }
    }
    $alreadyPresent = $entries | Where-Object { $_.TrimEnd("\") -ieq $Dir.TrimEnd("\") }
    if (-not $alreadyPresent) {
        $newUserPath = if ($userPath) { "$userPath;$Dir" } else { $Dir }
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
        Write-Host "Added $Dir to your user PATH. Open a new terminal if 'ssi' is not found."
    }
    if (($env:Path -split ";") -notcontains $Dir) {
        $env:Path = "$env:Path;$Dir"
    }
}

function Write-SourcePrereqs {
    Write-Host ""
    Write-Host "To build from source instead, install:"
    Write-Host "  1. Rust 1.94.1+ (or 1.89+ with -NoAws): winget install Rustlang.Rustup"
    Write-Host "  2. Visual Studio Build Tools 2022 ('Desktop development with C++' workload)"
    Write-Host "  3. CMake (only needed with AWS): winget install Kitware.CMake"
    Write-Host ""
    Write-Host "Then run:"
    if ($NoAws) {
        Write-Host "  cargo install --git https://github.com/$Repo.git --no-default-features"
    } else {
        Write-Host "  cargo install --git https://github.com/$Repo.git"
    }
}

function Find-LocalCheckout {
    if ($PSScriptRoot) {
        $candidate = Split-Path -Parent $PSScriptRoot
        if (Test-Path (Join-Path $candidate "Cargo.toml")) {
            return $candidate
        }
    }
    $cwdCargo = Join-Path (Get-Location) "Cargo.toml"
    if ((Test-Path $cwdCargo) -and (Select-String -Path $cwdCargo -Pattern 'name = "secrets-sprawl-inventory"' -Quiet)) {
        return (Get-Location).Path
    }
    return $null
}

function Install-FromSource {
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-Error "cargo is not installed."
        Write-SourcePrereqs
        exit 1
    }

    $cargoArgs = @("install", "--locked", "--force")
    if ($NoAws) {
        $cargoArgs += "--no-default-features"
    }

    $localRoot = Find-LocalCheckout
    if ($localRoot) {
        Write-Host "Building ssi from local source ($localRoot)..."
        $cargoArgs += @("--path", $localRoot)
    } else {
        Write-Host "Building ssi from https://github.com/$Repo.git..."
        $cargoArgs += @("--git", "https://github.com/$Repo.git")
        if ($Version -ne "latest") {
            $cargoArgs += @("--tag", $Version)
        }
    }

    & cargo @cargoArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    Write-Host "Installed ssi via Cargo. Run 'ssi --version' to verify."
}

function Install-FromRelease {
    $target = Get-TargetTriple
    $archive = "ssi-$target.zip"
    if ($Version -eq "latest") {
        $baseUrl = "https://github.com/$Repo/releases/latest/download"
    } else {
        $baseUrl = "https://github.com/$Repo/releases/download/$Version"
    }

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ssi-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tempDir | Out-Null

    try {
        $archivePath = Join-Path $tempDir $archive
        $sumsPath = Join-Path $tempDir "SHA256SUMS"

        Write-Host "Downloading $archive ($Version)..."
        try {
            Invoke-WebRequest -Uri "$baseUrl/$archive" -OutFile $archivePath -UseBasicParsing
        } catch {
            return $false
        }

        Write-Host "Downloading SHA256SUMS..."
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing

        $expected = $null
        foreach ($line in Get-Content $sumsPath) {
            if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                if ($Matches[2].Trim() -eq $archive) {
                    $expected = $Matches[1].ToLowerInvariant()
                    break
                }
            }
        }
        if (-not $expected) {
            throw "Checksum entry for $archive not found in SHA256SUMS."
        }

        $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($expected -ne $actual) {
            throw "Checksum mismatch for $archive (expected $expected, got $actual)."
        }
        Write-Host "Checksum verified."

        $extractDir = Join-Path $tempDir "extract"
        Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force

        $binary = Join-Path $extractDir "ssi.exe"
        if (-not (Test-Path $binary)) {
            throw "Archive did not contain 'ssi.exe'."
        }

        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
        $dest = Join-Path $InstallDir "ssi.exe"
        Copy-Item -Path $binary -Destination $dest -Force

        Write-Host "Installed ssi to $dest"
        Add-ToUserPath -Dir $InstallDir
        Write-Host "Run 'ssi --version' to verify."
        return $true
    } finally {
        if (Test-Path $tempDir) {
            Remove-Item -Path $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($FromSource) {
    Install-FromSource
    exit 0
}

$installed = Install-FromRelease
if (-not $installed) {
    $target = Get-TargetTriple
    Write-Host ""
    Write-Host "No prebuilt release binary found for $target ($Version)."
    if ((Find-LocalCheckout) -and (Get-Command cargo -ErrorAction SilentlyContinue)) {
        Write-Host "Falling back to building from the local checkout..."
        Install-FromSource
        exit 0
    }
    Write-SourcePrereqs
    exit 1
}
