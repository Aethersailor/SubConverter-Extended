$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateRoot = "$Root.update"
$OriginalLocation = Get-Location

if ($env:SUBCONVERTER_UPDATE_VALIDATION -eq "1" -or
    $args -ccontains "-f" -or $args -ccontains "--file" -or
    $args -clike "--analyze-policy*") {
  try {
    Set-Location -LiteralPath (Split-Path -Parent $Root)
    & (Join-Path $Root "subconverter.exe") @args
    exit $LASTEXITCODE
  } finally {
    Set-Location -LiteralPath $OriginalLocation.Path
  }
}

if (-not (Test-Path -LiteralPath $StateRoot)) {
  New-Item -ItemType Directory -Path $StateRoot | Out-Null
}
if (-not $env:SUBCONVERTER_RUNTIME_STATE_FILE) {
  $env:SUBCONVERTER_RUNTIME_STATE_FILE = Join-Path $StateRoot "runtime.json"
}

function Invoke-UpdateCommand([string]$Command) {
  $ShellPath = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
  Set-Location -LiteralPath (Split-Path -Parent $Root)
  & $ShellPath -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "update.ps1") $Command | Out-Host
  return [int]$LASTEXITCODE
}

function Enter-CurrentLauncher {
  $ShellPath = [System.Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
  Set-Location -LiteralPath (Split-Path -Parent $Root)
  & $ShellPath -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "start.ps1")
  exit $LASTEXITCODE
}

function Invoke-UpdateRecovery {
  $RecoveryResult = Invoke-UpdateCommand "recover"
  if ($RecoveryResult -eq 10) {
    Enter-CurrentLauncher
  }
  if ($RecoveryResult -ne 0) {
    throw "Portable update recovery failed; refusing to start from an uncertain root."
  }
}

if ($args.Count -eq 0) {
  Invoke-UpdateRecovery
  if ($env:SUBCONVERTER_SKIP_AUTO_UPDATE -ne "1") {
    $AutomaticResult = Invoke-UpdateCommand "auto"
    if ($AutomaticResult -eq 10) {
      Enter-CurrentLauncher
    }
    if ($AutomaticResult -ne 0) {
      if (Test-Path -LiteralPath (Join-Path $StateRoot "pending.json")) {
        Invoke-UpdateRecovery
      }
      Write-Warning "Automatic update failed; starting the currently validated portable version."
    }
  }
}

try {
  Set-Location -LiteralPath (Split-Path -Parent $Root)
  & (Join-Path $Root "subconverter.exe") --portable-start @args
  exit $LASTEXITCODE
} finally {
  if (Test-Path -LiteralPath $OriginalLocation.Path) {
    Set-Location -LiteralPath $OriginalLocation.Path
  }
}
