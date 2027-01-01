$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$StateRoot = "$Root.update"
$SourceUpdater = Join-Path $Root "sce-update.exe"
$Worker = Join-Path $StateRoot "sce-update-worker.exe"
$WorkerTemporary = Join-Path $StateRoot (".sce-update-worker-{0}.exe" -f $PID)

if (Test-Path -LiteralPath $StateRoot) {
  $StateItem = Get-Item -LiteralPath $StateRoot -Force
  if (-not $StateItem.PSIsContainer -or
      ($StateItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "The persistent updater path must be a real directory: $StateRoot"
  }
} else {
  New-Item -ItemType Directory -Path $StateRoot | Out-Null
}

if (-not (Test-Path -LiteralPath $SourceUpdater -PathType Leaf)) {
  throw "The packaged updater is missing: $SourceUpdater"
}

Copy-Item -LiteralPath $SourceUpdater -Destination $WorkerTemporary -Force
Move-Item -LiteralPath $WorkerTemporary -Destination $Worker -Force

$EscapedRoot = $Root.Replace("'", "''")
$RecoveryScript = @"
`$ErrorActionPreference = 'Stop'
`$env:SCE_PORTABLE_ROOT = '$EscapedRoot'
Set-Location -LiteralPath '$($StateRoot.Replace("'", "''"))'
& '.\sce-update-worker.exe' recover
exit `$LASTEXITCODE
"@
Set-Content -LiteralPath (Join-Path $StateRoot "recover.ps1") -Value $RecoveryScript -Encoding UTF8

$PreviousRoot = $env:SCE_PORTABLE_ROOT
$PreviousLocation = Get-Location
$PreviousDirectory = [Environment]::CurrentDirectory
try {
  $env:SCE_PORTABLE_ROOT = $Root
  $Parent = Split-Path -Parent $Root
  Set-Location -LiteralPath $Parent
  $Validation = $env:SCE_UPDATE_VALIDATION
  if (!$Validation) { $Validation = $env:SUBCONVERTER_UPDATE_VALIDATION }
  if ($Validation -ne "1") {
    [Environment]::CurrentDirectory = $Parent
  }
  & $Worker @args
  $Result = $LASTEXITCODE
} finally {
  if ([IO.Directory]::Exists($PreviousDirectory)) {
    [Environment]::CurrentDirectory = $PreviousDirectory
  }
  if (Test-Path -LiteralPath $PreviousLocation.Path) {
    Set-Location -LiteralPath $PreviousLocation.Path
  }
  if ($null -eq $PreviousRoot) {
    Remove-Item Env:SCE_PORTABLE_ROOT -ErrorAction SilentlyContinue
  } else {
    $env:SCE_PORTABLE_ROOT = $PreviousRoot
  }
  Remove-Item -LiteralPath $WorkerTemporary -Force -ErrorAction SilentlyContinue
}

exit $Result
