<#
.SYNOPSIS
    Builds and packages both Orbsi Windows x64 distributions into dist\:
      1) dist\Orbsi-<version>-x64-portable.zip  (green portable edition with data\ folder)
      2) dist\Orbsi-<version>-x64-setup.exe     (Inno Setup 6 lzma2/ultra64 installer)
      3) dist\SHA256SUMS.txt & dist\release-manifest.json (GitHub Releases metadata)

.EXAMPLE
    .\scripts\package-release.ps1
    .\scripts\package-release.ps1 -SkipBuild
#>
param(
    [switch] $SkipBuild,
    [string] $Iscc = $env:ISCC,
    [string] $OutputDir
)

$ErrorActionPreference = 'Stop'
$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"

$root = Split-Path -Parent $PSScriptRoot
$dist = if ($OutputDir) { [IO.Path]::GetFullPath($OutputDir) } else { Join-Path $root 'dist' }
$deployDir = Join-Path $dist 'Orbsi'

# Read workspace version from root Cargo.toml
$cargoToml = Get-Content (Join-Path $root 'Cargo.toml') -Raw
if ($cargoToml -notmatch '(?m)^version\s*=\s*"(\d+\.\d+\.\d+)"') {
    throw 'Could not parse workspace version from Cargo.toml'
}
$version = $Matches[1]
Write-Host "Packaging Orbsi v$version ..."

if (-not $Iscc) {
    $Iscc = @(
        Get-ChildItem "$env:LOCALAPPDATA\Programs\Inno Setup*\ISCC.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending
        Get-Item "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe" -ErrorAction SilentlyContinue
    ) | Select-Object -First 1 -ExpandProperty FullName
}
if (-not $Iscc -or -not (Test-Path -LiteralPath $Iscc)) {
    throw 'Inno Setup 6 ISCC.exe not found. Install Inno Setup 6 or pass -Iscc.'
}

$engine = Join-Path $root 'target\orbsi-engine\release\orbsi-engine.exe'
if (-not $SkipBuild) {
    Push-Location $root
    try {
        Remove-Item Env:ORBSI_ENGINE_SHA256 -ErrorAction SilentlyContinue
        python scripts/build-engine.py build --release
        if ($LASTEXITCODE -ne 0) { throw "Rust engine build failed" }
        $env:ORBSI_ENGINE_SHA256 = (Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash.ToLowerInvariant()
    } finally { Pop-Location }
    Push-Location $root
    try {
        cargo build --release --locked --workspace
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed ($LASTEXITCODE)" }
    } finally {
        Pop-Location
    }
}

$buildRoot = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
if ($env:CARGO_BUILD_TARGET) { $buildRoot = Join-Path $buildRoot $env:CARGO_BUILD_TARGET }
$releaseDir = Join-Path $buildRoot 'release'
$requiredBins = @('orbsi.exe', 'orbsi-helper.exe', 'orbsi-updater.exe')
foreach ($b in $requiredBins) {
    $p = Join-Path $releaseDir $b
    if (-not (Test-Path -LiteralPath $p)) { throw "Missing release binary: $p" }
}
$coreExe = Join-Path $root 'core\mihomo.exe'
$coreManifest = Join-Path $root 'core\core-manifest.json'
if (-not (Test-Path -LiteralPath $coreExe)) { throw "Missing Mihomo core: $coreExe" }
if (-not (Test-Path -LiteralPath $coreManifest)) { throw "Missing Mihomo manifest: $coreManifest" }
$manifestData = Get-Content -LiteralPath $coreManifest -Raw | ConvertFrom-Json
$actualCoreHash = (Get-FileHash -LiteralPath $coreExe -Algorithm SHA256).Hash.ToLowerInvariant()
$actualCoreSize = (Get-Item -LiteralPath $coreExe).Length
if ($actualCoreHash -ne $manifestData.sha256.ToLowerInvariant() -or $actualCoreSize -ne [int64]$manifestData.size) {
    throw "Mihomo core mismatch against core-manifest.json: expected $($manifestData.sha256) ($($manifestData.size) B), got $actualCoreHash ($actualCoreSize B)"
}
Write-Host ("  [OK] Core SHA  : {0} ({1:N2} MB)" -f $actualCoreHash.Substring(0, 16), ($actualCoreSize / 1MB))

# Clean & stage dist\Orbsi
New-Item -ItemType Directory -Path $dist -Force | Out-Null
if (Test-Path -LiteralPath $deployDir) {
    Remove-Item -LiteralPath $deployDir -Recurse -Force
}
New-Item -ItemType Directory -Path (Join-Path $deployDir 'core') -Force | Out-Null

foreach ($b in $requiredBins) {
    Copy-Item -LiteralPath (Join-Path $releaseDir $b) -Destination (Join-Path $deployDir $b) -Force
}
if (-not $env:ORBSI_ENGINE_SHA256 -or (Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash -ne $env:ORBSI_ENGINE_SHA256) {
    throw 'Rust engine pin missing or stale, rebuild without -SkipBuild.'
}
Copy-Item -LiteralPath $engine -Destination (Join-Path $deployDir 'core\orbsi-engine.exe') -Force
Copy-Item -LiteralPath $coreExe -Destination (Join-Path $deployDir 'core\mihomo.exe') -Force
if (Test-Path -LiteralPath $coreManifest) {
    Copy-Item -LiteralPath $coreManifest -Destination (Join-Path $deployDir 'core\core-manifest.json') -Force
}

# 1. Build Inno Setup 6 Installer (lzma2/ultra64)
$setupName = "Orbsi-$version-x64-setup.exe"
$setupPath = Join-Path $dist $setupName
Remove-Item -LiteralPath $setupPath -ErrorAction SilentlyContinue
& $Iscc /Q "/DAppVersion=$version" "/DSourceDir=$deployDir" "/DOutputDir=$dist" (Join-Path $root 'installer\Orbsi.iss')
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $setupPath)) {
    throw "Inno Setup failed ($LASTEXITCODE)"
}
Write-Host ("  [OK] Installer : {0} ({1:N2} MB)" -f $setupName, ((Get-Item $setupPath).Length / 1MB))

# 2. Build Green Portable ZIP (with data\README.txt portable marker, maximum deflate compression)
$portableName = "Orbsi-$version-x64-portable.zip"
$portablePath = Join-Path $dist $portableName
Remove-Item -LiteralPath $portablePath -ErrorAction SilentlyContinue

$stage = Join-Path ([IO.Path]::GetTempPath()) ("orbsi-portable-stage-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage -Force | Out-Null
try {
    Copy-Item -LiteralPath $deployDir -Destination (Join-Path $stage 'Orbsi') -Recurse
    New-Item -ItemType Directory -Path (Join-Path $stage 'Orbsi\data') -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $root 'installer\portable-data-README.txt') `
        -Destination (Join-Path $stage 'Orbsi\data\README.txt') -Force

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $level = [IO.Compression.CompressionLevel]::Optimal
    [IO.Compression.ZipFile]::CreateFromDirectory($stage, $portablePath, $level, $false)
} finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
Write-Host ("  [OK] Portable  : {0} ({1:N2} MB)" -f $portableName, ((Get-Item $portablePath).Length / 1MB))

# 3. Emit SHA256SUMS.txt & release-manifest.json (GitHub Releases format)
$setupHash = (Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
$setupSize = (Get-Item -LiteralPath $setupPath).Length
$portHash = (Get-FileHash -LiteralPath $portablePath -Algorithm SHA256).Hash.ToLowerInvariant()
$portSize = (Get-Item -LiteralPath $portablePath).Length

$sums = @(
    "$setupHash  $setupName"
    "$portHash  $portableName"
)
Set-Content -LiteralPath (Join-Path $dist 'SHA256SUMS.txt') -Value $sums -Encoding utf8

$manifestObj = [ordered]@{
    tag_name     = "v$version"
    html_url     = "https://github.com/LingCore/Orbsi/releases/tag/v$version"
    published_at = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    body         = "Orbsi v$version 正式发布。"
    assets       = @(
        [ordered]@{
            name                 = $setupName
            browser_download_url = "https://github.com/LingCore/Orbsi/releases/download/v$version/$setupName"
            mirrors              = @()
            size                 = $setupSize
            digest               = "sha256:$setupHash"
        },
        [ordered]@{
            name                 = $portableName
            browser_download_url = "https://github.com/LingCore/Orbsi/releases/download/v$version/$portableName"
            mirrors              = @()
            size                 = $portSize
            digest               = "sha256:$portHash"
        }
    )
}
$manifestJson = $manifestObj | ConvertTo-Json -Depth 6
Set-Content -LiteralPath (Join-Path $dist 'release-manifest.json') -Value $manifestJson -Encoding utf8

$unpackedBytes = (Get-ChildItem -LiteralPath $deployDir -Recurse -File | Measure-Object Length -Sum).Sum
Write-Host ""
Write-Host "=== Orbsi v$version Size Summary ==="
foreach ($f in Get-ChildItem -LiteralPath $deployDir -Recurse -File | Sort-Object Length -Descending) {
    $rel = $f.FullName.Substring($deployDir.Length + 1)
    Write-Host ("  {0,-28} {1,8:N2} MB" -f $rel, ($f.Length / 1MB))
}
Write-Host ("  {0,-28} {1,8:N2} MB" -f "TOTAL UNPACKED", ($unpackedBytes / 1MB))
Write-Host ("  {0,-28} {1,8:N2} MB" -f $portableName, ($portSize / 1MB))
Write-Host ("  {0,-28} {1,8:N2} MB" -f $setupName, ($setupSize / 1MB))
