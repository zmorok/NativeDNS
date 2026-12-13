[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageDirectory,
    [switch]$DevBuild
)
$ErrorActionPreference = 'Stop'
$package = (Resolve-Path -LiteralPath $PackageDirectory).Path
# Initializes Qt/platform paths without acquiring the GUI singleton, opening
# windows, touching autostart or starting interception.
function Test-Entry([string]$Executable, [string]$Arguments, [string]$Expected) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = Join-Path $package $Executable
    $info.Arguments = $Arguments
    $info.WorkingDirectory = [IO.Path]::GetTempPath()
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    try {
        [void]$process.Start()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(15000)) { $process.Kill(); throw "Package entry timed out: $Executable" }
        $text = $stdout.GetAwaiter().GetResult() + $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0 -or $text -notmatch $Expected) { throw "Package entry failed: $Executable exit=$($process.ExitCode) $text" }
        Write-Output $text.Trim()
    } finally { $process.Dispose() }
}
$guiExe = if ($DevBuild) { 'NativeDNS-Dev.exe' } else { 'NativeDNS.exe' }
$serviceExe = if ($DevBuild) { 'bin\NativeDNS-Dev.Service.exe' } else { 'bin\NativeDNS.Service.exe' }
Test-Entry $guiExe '--layout-check --quiet' 'diagnostics=0'
Test-Entry $guiExe '--diagnostics --layout-check --quiet' 'diagnostics=1'
Test-Entry $guiExe '--core-host --layout-check --quiet' 'driver=.*bin[/\\]drivers'
Test-Entry $serviceExe '--layout-check --quiet' ("root=" + [regex]::Escape($package) + "[\r\n]+driver=.*bin[/\\]drivers")
Test-Entry 'Updater.exe' '--layout-check --quiet' 'NativeDNS Updater'
Write-Output 'Windows GUI normal/Debug, Service launcher, and Updater module loading: PASS'
