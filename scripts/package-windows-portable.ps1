param(
  [Parameter(Mandatory = $true)]
  [string]$Version,

  [Parameter(Mandatory = $true)]
  [string]$Revision,

  [Parameter(Mandatory = $true)]
  [string]$BuildDate,

  [string]$BuildRoot = "build/windows-amd64"
)

$ErrorActionPreference = "Stop"

$Root = (Resolve-Path ".").Path
$BuildRootPath = Join-Path $Root $BuildRoot
$PackageDir = Join-Path $Root "SubConverter-Extended"
$ProgramDir = Join-Path $PackageDir "SCE-RUNTIME"
$ZipPath = Join-Path $Root "SubConverter-Extended-$Version-windows-amd64.zip"
$ExePath = Join-Path $BuildRootPath "build/subconverter.exe"
$UpdaterPath = Join-Path $BuildRootPath "subconverter-update.exe"
$DllListPath = Join-Path $BuildRootPath "runtime-dlls.txt"
$TemplateDir = Join-Path $Root "scripts/templates"

foreach ($RequiredFile in @($ExePath, $UpdaterPath, $DllListPath)) {
  if (-not (Test-Path -LiteralPath $RequiredFile -PathType Leaf)) {
    throw "Required Windows build output is missing: $RequiredFile"
  }
}

Remove-Item -LiteralPath $PackageDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $ZipPath -Force -ErrorAction SilentlyContinue

New-Item -ItemType Directory -Path $PackageDir | Out-Null
New-Item -ItemType Directory -Path $ProgramDir | Out-Null
Set-Content -LiteralPath (Join-Path $ProgramDir "PORTABLE-LAYOUT") -Value '1' -Encoding Ascii
# Keep the stable launchers independent of the active executable and DLLs.
Copy-Item -LiteralPath $UpdaterPath -Destination (Join-Path $PackageDir "subconverter.exe")
Copy-Item -LiteralPath $UpdaterPath -Destination (Join-Path $PackageDir "subconverter-update.exe")
Copy-Item -LiteralPath $ExePath, $UpdaterPath -Destination $ProgramDir
function Invoke-PackagePython {
  & python @args
  if ($LASTEXITCODE -ne 0 -and (Get-Command py -ErrorAction SilentlyContinue)) {
    & py -3 @args
  }
  if ($LASTEXITCODE -ne 0) { throw "Package preparation failed: $($args[0])" }
}
Invoke-PackagePython "scripts/ci/stage_base.py" (Join-Path $PackageDir "base") "--portable"
Copy-Item -LiteralPath (Join-Path $PackageDir "base") -Destination $ProgramDir -Recurse
Copy-Item -LiteralPath (Join-Path $PackageDir "BASE-RESOURCES.json") -Destination $ProgramDir
Copy-Item -LiteralPath (Join-Path $Root "bridge/cmd/portable-updater/base-v1.16.1.json") `
  -Destination (Join-Path $ProgramDir "BASE-V1.16.1.json")

$IdentityArgs = @(
  "scripts/ci/write_build_info.py",
  "write",
  "--path", (Join-Path $PackageDir "BUILD-INFO.json"),
  "--version", $Version,
  "--revision", $Revision,
  "--build-date", $BuildDate
)
if ($Version -eq "dev") {
  $IdentityArgs += "--allow-dev"
}
Invoke-PackagePython @IdentityArgs
Copy-Item -LiteralPath (Join-Path $PackageDir "BUILD-INFO.json") -Destination $ProgramDir

Get-Content -LiteralPath $DllListPath | ForEach-Object {
  if ($_ -and (Test-Path -LiteralPath $_ -PathType Leaf)) {
    Copy-Item -LiteralPath $_ -Destination $ProgramDir -Force
  }
}

$Templates = @{
  "windows-start.bat" = "start.bat"
  "windows-start.ps1" = "start.ps1"
  "windows-update.bat" = "update.bat"
  "windows-update.ps1" = "update.ps1"
  "portable-update-readme-windows.txt" = "UPDATE-README.txt"
}
foreach ($Entry in $Templates.GetEnumerator()) {
  Copy-Item -LiteralPath (Join-Path $TemplateDir $Entry.Key) `
    -Destination (Join-Path $PackageDir $Entry.Value) -Force
}

Set-Content -LiteralPath (Join-Path $PackageDir "README-Windows.txt") -Encoding ASCII -Value @'
SubConverter-Extended Windows portable package

Start the program with start.bat or start.ps1.

Configuration priority:
1. PREF_PATH environment variable
2. base\pref.toml
3. base\pref.yml
4. base\pref.ini

On first start, if no user configuration exists, the launcher creates one from
the matching example file. The default generated file is base\pref.toml from
base\pref.example.toml.

Existing configuration files are never overwritten by the launcher. To keep a
custom configuration outside this directory, set PREF_PATH to the target file
before starting the launcher.

See UPDATE-README.txt for stable Release checks, automatic installation,
rollback, proxy selection, persistent state, and interrupted-update recovery.
'@

Compress-Archive -Path $PackageDir -DestinationPath $ZipPath -Force
