$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateRoot = "$Root.update"
$OriginalLocation = Get-Location
$OriginalDirectory = [Environment]::CurrentDirectory
$Validation = $env:SCE_UPDATE_VALIDATION
if (!$Validation) { $Validation = $env:SUBCONVERTER_UPDATE_VALIDATION }
$SkipAutoUpdate = $env:SCE_SKIP_AUTO_UPDATE
if (!$SkipAutoUpdate) { $SkipAutoUpdate = $env:SUBCONVERTER_SKIP_AUTO_UPDATE }

if (-not (Test-Path -LiteralPath $StateRoot)) {
  New-Item -ItemType Directory -Path $StateRoot | Out-Null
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
  if ($Validation -ne "1") {
    # Set-Location alone leaves the process holding the old root open.
    [Environment]::CurrentDirectory = Split-Path -Parent $Root
    Invoke-UpdateRecovery
    if ($SkipAutoUpdate -ne "1") {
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
  # Direct invocation and the scripts must select the same runtime.
  & (Join-Path $Root 'sce.exe') -f $PrefPath
  exit $LASTEXITCODE
} finally {
  if ([IO.Directory]::Exists($OriginalDirectory)) {
    [Environment]::CurrentDirectory = $OriginalDirectory
  }
  if (Test-Path -LiteralPath $OriginalLocation.Path) {
    Set-Location -LiteralPath $OriginalLocation.Path
  }
}
