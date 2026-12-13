[CmdletBinding()]
param(
    [ValidateSet('Debug','Release')][string]$Configuration = 'Release',
    [ValidateSet('standalone','portable','installer','all')][string]$Target = 'installer',
    [switch]$SkipTests,
    [switch]$DevBuild
)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path

$versionFile = Join-Path $root 'VERSION'
if (-not (Test-Path -LiteralPath $versionFile)) {
    throw "VERSION file is missing: $versionFile"
}

$version = (Get-Content -LiteralPath $versionFile -Raw).Trim()
if ($version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Invalid NativeDNS version in VERSION: '$version'"
}

Write-Host "NativeDNS version: $version" -ForegroundColor DarkGray

$configLower = $Configuration.ToLowerInvariant()
$preset = if ($DevBuild) { "windows-dev-$configLower" } else { "windows-$configLower" }
$outDir = if ($DevBuild) { "out/windows/dev-$configLower" } else { "out/windows/$configLower" }
& cmake --preset $preset
if ($LASTEXITCODE) { throw 'Configure failed' }
& cmake --build --preset $preset --parallel
if ($LASTEXITCODE) { throw 'Build failed' }
if (-not $SkipTests) {
    & ctest --preset $preset --output-on-failure
    if ($LASTEXITCODE) { throw 'Tests failed' }
}
$arguments = @{
    Configuration = $Configuration
    BuildDirectory = "build/windows/$preset"
    OutputDirectory = $outDir
    SkipBuild = $true
    SkipArchive = ($Target -in @('standalone','installer'))
    DevBuild = [bool]$DevBuild
}
& (Join-Path $PSScriptRoot 'build-portable.ps1') @arguments
$stageName = if ($DevBuild) { "NativeDNS-$version-dev-windows-x64-portable" } else { "NativeDNS-$version-windows-x64-portable" }
$stage = Join-Path $root "$($arguments.OutputDirectory)/$stageName"
if ($Target -in @('installer','all')) {
    $iscc = $env:INNO_SETUP_ISCC
    if (-not $iscc) { $iscc = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe' }
    if (-not (Test-Path -LiteralPath $iscc)) { throw 'Set INNO_SETUP_ISCC to Inno Setup 6 ISCC.exe' }
    $devArg = if ($DevBuild) { '1' } else { '0' }
    & $iscc "/DStageDir=$stage" "/DOutputDir=$(Join-Path $root 'out/packages')" "/DConfiguration=$Configuration" "/DAppVersion=$version" "/DDevBuild=$devArg" (Join-Path $PSScriptRoot 'NativeDNS.iss')
    if ($LASTEXITCODE) { throw 'Installer build failed' }
}
Write-Output $stage
