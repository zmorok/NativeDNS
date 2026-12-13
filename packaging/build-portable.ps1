[CmdletBinding()]
param(
    [ValidateSet('Debug','Release')][string]$Configuration = 'Release',
    [string]$BuildDirectory = 'build/windows/windows-release',
    [string]$OutputDirectory = 'build/package',
    [switch]$SkipBuild,
    [switch]$SkipArchive,
    [switch]$DevBuild
)
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility -ErrorAction Stop

function Get-Sha256Hex([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { return ([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
        finally { $algorithm.Dispose() }
    }
    finally { $stream.Dispose() }
}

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

$build = [IO.Path]::GetFullPath((Join-Path $root $BuildDirectory))
$output = [IO.Path]::GetFullPath((Join-Path $root $OutputDirectory))
$stageName = if ($DevBuild) { "NativeDNS-$version-dev-windows-x64-portable" } else { "NativeDNS-$version-windows-x64-portable" }
$stage = Join-Path $output $stageName
$outputPrefix = $output.TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
if (-not $stage.StartsWith($outputPrefix,[StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing to clean a staging path outside the package output directory' }
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

if (-not $SkipBuild) {
    cmake --build $build --config $Configuration
    if ($LASTEXITCODE -ne 0) { throw 'NativeDNS build failed' }
}
cmake --install $build --config $Configuration --component Runtime --prefix $stage
if ($LASTEXITCODE -ne 0) { throw 'NativeDNS install failed' }

& (Join-Path $PSScriptRoot 'deploy-windows-runtime.ps1') -PackageDirectory $stage -Configuration $Configuration -DevBuild:$DevBuild
$distributionKind = if ($SkipArchive) { "executable`n" } else { "portable`n" }
[IO.File]::WriteAllText((Join-Path $stage 'bin/distribution'),$distributionKind,[Text.UTF8Encoding]::new($false))
$guiExe = if ($DevBuild) { 'NativeDNS-Dev.exe' } else { 'NativeDNS.exe' }
$serviceExe = if ($DevBuild) { 'bin/NativeDNS-Dev.Service.exe' } else { 'bin/NativeDNS.Service.exe' }
$required = @(
    $guiExe,'Updater.exe',$serviceExe,'bin/NativeDNS.GUI.dll','bin/NativeDNS.CoreHost.dll','bin/NativeDNS.Cli.dll',
    'bin/NativeDNS.Diagnostics.dll','bin/qt.conf','bin/distribution','bin/drivers/WinDivert.dll',
    'bin/drivers/WinDivert64.sys','docs/README.md','docs/licenses/THIRD_PARTY_NOTICES.md',
    'docs/licenses/WinDivert.txt','docs/licenses/curl.txt','docs/licenses/libsodium.txt',
    'docs/licenses/nghttp2.txt','docs/BUILD.md','docs/CONFIG_FORMAT.md','docs/DEPENDENCIES.md'
)
foreach ($relative in $required) {
    $candidate = Join-Path $stage $relative
    if (-not (Test-Path -LiteralPath $candidate)) { throw "Package is missing $relative" }
}

& (Join-Path $PSScriptRoot 'audit-pe.ps1') -PackageDirectory $stage | Out-Null
$hashes = Get-ChildItem -LiteralPath $stage -Recurse -File | Sort-Object FullName | ForEach-Object {
    $relative = $_.FullName.Substring($stage.TrimEnd([IO.Path]::DirectorySeparatorChar).Length + 1)
    '{0}  {1}' -f (Get-Sha256Hex $_.FullName),$relative.Replace('\','/')
}
[IO.File]::WriteAllLines((Join-Path $stage 'docs/SHA256SUMS.txt'),$hashes,[Text.UTF8Encoding]::new($false))

Write-Output $stage
if (-not $SkipArchive) {
    $archive = "$stage.zip"
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
    Compress-Archive -LiteralPath $stage -DestinationPath $archive -CompressionLevel Optimal
    $archiveHash = Get-Sha256Hex $archive
    [IO.File]::WriteAllText("$archive.sha256","$archiveHash  $([IO.Path]::GetFileName($archive))`n",[Text.UTF8Encoding]::new($false))
    Write-Output $archive
}
