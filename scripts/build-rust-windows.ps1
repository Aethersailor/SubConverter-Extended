param(
    [string]$OutputDirectory = "build/windows-amd64",
    [string]$Version = "dev",
    [string]$Revision = "",
    [string]$BuildDate = ""
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$OutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$names = @('SCE_VERSION','SCE_BUILD_ID','SCE_BUILD_DATE','PCRE2_SYS_STATIC')
$before = @{}
foreach ($name in $names) {
    $before[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
Push-Location -LiteralPath $Root
try {
    if ($Revision -and $Revision -notmatch '^[0-9a-f]{40}$') { throw 'Expected the full source revision' }
    $env:SCE_VERSION = $Version
    $env:SCE_BUILD_ID = if ($Revision) { $Revision.Substring(0,7) } else { '' }
    $env:SCE_BUILD_DATE = $BuildDate
    # A pkg-config lookup on UCRT64 can otherwise introduce a runtime
    # dependency on the PCRE2 DLL installed in the build environment.
    $env:PCRE2_SYS_STATIC = "1"
    $messages = & cargo build --locked --release --target x86_64-pc-windows-gnu -p sce-app -p sce-update --bins --message-format=json-render-diagnostics
    if ($LASTEXITCODE -ne 0) { throw 'Rust Windows build failed' }
    $exe = $messages | ForEach-Object { ConvertFrom-Json -InputObject $_ } |
        Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'subconverter' -and $_.executable } |
        Select-Object -ExpandProperty executable -Last 1
    if (-not $exe) { throw 'Expected the subconverter executable' }
    $updater = $messages | ForEach-Object { ConvertFrom-Json -InputObject $_ } |
        Where-Object { $_.reason -eq 'compiler-artifact' -and $_.target.name -eq 'subconverter-update' -and $_.executable } |
        Select-Object -ExpandProperty executable -Last 1
    if (-not $updater) { throw 'Expected the portable updater' }
    $stage = Join-Path $OutputDirectory "build"
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    Copy-Item -LiteralPath $exe -Destination (Join-Path $stage 'subconverter.exe') -Force
    Copy-Item -LiteralPath $updater -Destination (Join-Path $OutputDirectory 'subconverter-update.exe') -Force
    [IO.File]::WriteAllText((Join-Path $OutputDirectory 'runtime-dlls.txt'), '')
} finally {
    Pop-Location
    foreach ($name in $names) {
        [Environment]::SetEnvironmentVariable($name, $before[$name], 'Process')
    }
}
