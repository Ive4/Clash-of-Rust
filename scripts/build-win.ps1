[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string]$Arch,
    [string]$Proxy = '',
    [string]$MeowSourceDir = '',
    [switch]$SkipResources,
    [switch]$SkipInstaller,
    [switch]$DryRun,
    [switch]$NoInstallToolchain
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $Arch) {
    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    $Arch = if ($osArch -eq [System.Runtime.InteropServices.Architecture]::Arm64) { 'arm64' } else { 'x64' }
}

$pythonExe = $null
$pythonPrefix = @()
if (Get-Command python -ErrorAction SilentlyContinue) {
    $pythonExe = 'python'
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $pythonExe = 'py'
    $pythonPrefix = @('-3')
} else {
    throw 'Python 3 is required to run scripts/windows_gnu.py.'
}

$scriptsDir = Join-Path $repoRoot 'scripts'
if (-not $DryRun -and -not $NoInstallToolchain) {
    $null = Get-Command rustup -ErrorAction Stop
    $rustVersion = (& $pythonExe @pythonPrefix -X utf8 -c "import sys; sys.path.insert(0, sys.argv[1]); import build_inputs; print(build_inputs.tool_versions()['rust'])" $scriptsDir).Trim()
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($rustVersion)) {
        throw 'Failed to read pinned Rust version from scripts/build_inputs.py.'
    }
    $rustTarget = if ($Arch -eq 'arm64') { 'aarch64-pc-windows-gnullvm' } else { 'x86_64-pc-windows-gnullvm' }
    $toolchain = "$rustVersion-$rustTarget"

    $previousErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & rustup which --toolchain $toolchain rustc *> $null
    $toolchainExit = $LASTEXITCODE
    $ErrorActionPreference = $previousErrorAction

    if ($toolchainExit -ne 0) {
        Write-Host "Installing pinned Rust toolchain $toolchain..."
        & rustup toolchain install $toolchain --profile minimal --component clippy --component rustfmt
        if ($LASTEXITCODE -ne 0) {
            exit $LASTEXITCODE
        }
    }
}

$packageArgs = @('package', '--arch', $Arch)
if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
    $packageArgs += @('--proxy', $Proxy)
}
if (-not [string]::IsNullOrWhiteSpace($MeowSourceDir)) {
    $packageArgs += @('--meow-source-dir', $MeowSourceDir)
}
if ($SkipResources) {
    $packageArgs += '--skip-resources'
}
if ($SkipInstaller) {
    $packageArgs += '--skip-installer'
}
if ($DryRun) {
    $packageArgs += '--dry-run'
}

& $pythonExe @pythonPrefix -X utf8 (Join-Path $scriptsDir 'windows_gnu.py') @packageArgs
exit $LASTEXITCODE
