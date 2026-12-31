$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateRoot = "$Root.update"
$OriginalLocation = Get-Location
$OriginalDirectory = [Environment]::CurrentDirectory
$PreviousPortableRoot = $env:SUBCONVERTER_PORTABLE_ROOT
$PreviousPortableRuntime = $env:SUBCONVERTER_PORTABLE_RUNTIME
$PreviousProgram = $env:SUBCONVERTER_PROGRAM_DIR
$PreviousStateFile = $env:SUBCONVERTER_RUNTIME_STATE_FILE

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

function Join-RootPath([string]$Path) {
  if ([System.IO.Path]::IsPathRooted($Path)) {
    return $Path
  }
  return Join-Path $Root $Path
}

function New-ConfigFromExample([string]$Target) {
  $TargetPath = Join-RootPath $Target
  $PrefDir = Split-Path -Parent $TargetPath
  if ($PrefDir) {
    New-Item -ItemType Directory -Path $PrefDir -Force | Out-Null
  }

  $Extension = [System.IO.Path]::GetExtension($TargetPath).ToLowerInvariant()
  $ExampleName = switch ($Extension) {
    ".yml" { "pref.example.yml"; break }
    ".yaml" { "pref.example.yml"; break }
    ".ini" { "pref.example.ini"; break }
    default { "pref.example.toml"; break }
  }

  $Example = Join-Path $Root "base\$ExampleName"
  if (Test-Path -LiteralPath $Example) {
    Copy-Item -LiteralPath $Example -Destination $TargetPath
    return $TargetPath
  }

  throw "Cannot create configuration file '$TargetPath'. Missing '$Example'."
}

function Resolve-PrefPath {
  if ($env:PREF_PATH) {
    $Target = Join-RootPath $env:PREF_PATH
    if (-not (Test-Path -LiteralPath $Target)) {
      return New-ConfigFromExample $Target
    }
    return $Target
  }

  foreach ($Name in @("pref.toml", "pref.yml", "pref.ini")) {
    $Candidate = Join-Path $Root "base\$Name"
    if (Test-Path -LiteralPath $Candidate) {
      return $Candidate
    }
  }

  foreach ($Pair in @(
    @{ Example = "pref.example.toml"; Target = "pref.toml" },
    @{ Example = "pref.example.yml"; Target = "pref.yml" },
    @{ Example = "pref.example.ini"; Target = "pref.ini" }
  )) {
    $Example = Join-Path $Root ("base\" + $Pair.Example)
    if (Test-Path -LiteralPath $Example) {
      $Target = Join-Path $Root ("base\" + $Pair.Target)
      Copy-Item -LiteralPath $Example -Destination $Target
      return $Target
    }
  }

  throw "No configuration file found. Expected base\pref.toml, base\pref.yml, or base\pref.ini."
}

try {
  if ($env:SUBCONVERTER_UPDATE_VALIDATION -ne "1") {
    # Set-Location alone leaves the process holding the old root open.
    [Environment]::CurrentDirectory = Split-Path -Parent $Root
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
  Set-Location -LiteralPath $Root
  $PrefPath = Resolve-PrefPath
  $Program = $Root
  $env:SUBCONVERTER_PORTABLE_ROOT = $Root
  $env:SUBCONVERTER_PORTABLE_RUNTIME = "1"
  if ($env:SUBCONVERTER_UPDATE_VALIDATION -ne "1" -and (Test-Path -LiteralPath (Join-Path $StateRoot 'active.json'))) {
    $PreviousEncoding = [Console]::OutputEncoding
    try {
      [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
      $Program = & (Join-Path $Root "subconverter-update.exe") program-path
    } finally {
      [Console]::OutputEncoding = $PreviousEncoding
    }
    if ($LASTEXITCODE -ne 0 -or $Program -isnot [string] -or -not [IO.Path]::IsPathRooted($Program)) {
      throw "Invalid portable program directory."
    }
  } elseif (Test-Path -LiteralPath (Join-Path $Root 'SCE-RUNTIME\subconverter.exe') -PathType Leaf) {
    $Program = Join-Path $Root 'SCE-RUNTIME'
  }
  $env:SUBCONVERTER_PROGRAM_DIR = $Program
  $Service = Join-Path $Program 'subconverter.exe'
  if ($Program -eq $Root -and (Test-Path -LiteralPath (Join-Path $Root 'sce-origin.exe') -PathType Leaf)) {
    $Service = Join-Path $Root 'sce-origin.exe'
  }
  & $Service -f $PrefPath
  exit $LASTEXITCODE
} finally {
  if ([IO.Directory]::Exists($OriginalDirectory)) {
    [Environment]::CurrentDirectory = $OriginalDirectory
  }
  $env:SUBCONVERTER_PORTABLE_ROOT = $PreviousPortableRoot
  $env:SUBCONVERTER_PORTABLE_RUNTIME = $PreviousPortableRuntime
  $env:SUBCONVERTER_PROGRAM_DIR = $PreviousProgram
  $env:SUBCONVERTER_RUNTIME_STATE_FILE = $PreviousStateFile
  if (Test-Path -LiteralPath $OriginalLocation.Path) {
    Set-Location -LiteralPath $OriginalLocation.Path
  }
}
