#Requires -Version 5.1
<#
.SYNOPSIS
  Installs MyDns on Windows (per-user, no administrator needed).

.DESCRIPTION
  Downloads the latest GitHub Release asset (mydns-windows-x86_64-pc-windows-msvc.zip),
  extracts mydns.exe to %LOCALAPPDATA%\Programs\MyDns, and adds that folder to the
  user's PATH (if not already present) so you can run `mydns` from any new
  PowerShell/cmd window afterwards.

  The app itself still needs an Administrator terminal to swap DNS:
    Run PowerShell/cmd as administrator, then:  mydns config.example.toml

.PARAMETER Version
  Release tag to install, e.g. v0.2.0. Default: latest release.

.EXAMPLE
  powershell -c "irm https://raw.githubusercontent.com/EmhaHasyim/mydns/main/install.ps1 | iex"
#>
param(
    [string]$Version = ""
)

$ErrorActionPreference = "Stop"

$Repo       = "EmhaHasyim/mydns"
$AssetName  = "mydns-windows-x86_64-pc-windows-msvc.zip"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\MyDns"

function Get-LatestReleaseTag {
    $headers = @{ "User-Agent" = "mydns-installer" }
    $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
    return $rel.tag_name
}

if (-not $Version) { $Version = Get-LatestReleaseTag }
Write-Host "Installing MyDns $Version ..."

$downloadUrl = "https://github.com/$Repo/releases/download/$Version/$AssetName"
$tmpZip = Join-Path $env:TEMP "mydns-$Version.zip"

Write-Host "Downloading $downloadUrl"
Invoke-WebRequest -Uri $downloadUrl -OutFile $tmpZip -UseBasicParsing

# Extract into a temp staging dir first so a failed download never leaves
# a half-installed folder behind.
$staging = Join-Path $env:TEMP "mydns-staging-$PID"
New-Item -ItemType Directory -Path $staging -Force | Out-Null
try {
    Expand-Archive -Path $tmpZip -DestinationPath $staging -Force
    $exe = Get-ChildItem -Path $staging -Recurse -Filter "mydns.exe" | Select-Object -First 1
    if (-not $exe) { throw "mydns.exe not found inside $AssetName" }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Copy-Item -Path $exe.FullName -Destination (Join-Path $InstallDir "mydns.exe") -Force
    # Sibling files the exe needs at runtime: wintun.dll (VPN mode) and the
    # example configs. Copy them when the release zip contains them.
    foreach ($extra in @("wintun.dll", "masque.example.conf", "config.example.toml")) {
        $found = Get-ChildItem -Path $staging -Recurse -Filter $extra | Select-Object -First 1
        if ($found) { Copy-Item -Path $found.FullName -Destination (Join-Path $InstallDir $extra) -Force }
    }
}
finally {
    Remove-Item -Path $staging -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $tmpZip -Force -ErrorAction SilentlyContinue
}

# Add to user PATH if missing (idempotent).
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (($userPath -split ";") -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable("Path", ($userPath.TrimEnd(";") + ";" + $InstallDir), "User")
    Write-Host "Added $InstallDir to your user PATH."
}

Write-Host ""
Write-Host "MyDns installed to $InstallDir\mydns.exe"
Write-Host "Open a NEW PowerShell/cmd as Administrator, then run:"
Write-Host "  mydns <config.toml>"
Write-Host "(An Administrator terminal is required at run time to swap DNS settings.)"
