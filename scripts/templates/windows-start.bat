@echo off
goto run
for %%I in ("%~dp0.") do set "ROOT=%%~fI"
set "STATE_ROOT=%ROOT%.update"
if not exist "%STATE_ROOT%" mkdir "%STATE_ROOT%" >nul 2>nul
if not defined SUBCONVERTER_RUNTIME_STATE_FILE set "SUBCONVERTER_RUNTIME_STATE_FILE=%STATE_ROOT%\runtime.json"

if "%SUBCONVERTER_UPDATE_VALIDATION%"=="1" goto after_updates
cd /d "%ROOT%\.." || exit /b 1
call "%ROOT%\update.bat" recover
set "UPDATE_RESULT=%ERRORLEVEL%"
if "%UPDATE_RESULT%"=="10" goto reenter
if not "%UPDATE_RESULT%"=="0" (
  echo Portable update recovery failed; refusing to start from an uncertain root.
  exit /b %UPDATE_RESULT%
)

if "%SUBCONVERTER_SKIP_AUTO_UPDATE%"=="1" goto after_updates
call "%ROOT%\update.bat" auto
set "UPDATE_RESULT=%ERRORLEVEL%"
rem New sessions jump to :run. Old cmd.exe sessions resume after recover
rem or auto at byte 400 or 716 in this replacement file. Keep those offsets.
if not "%UPDATE_RESULT%"=="0" if not "%UPDATE_RESULT%"=="10" (
  echo Automatic update failed; starting the currently validated portable version.
)
set "SUBCONVERTER_SKIP_AUTO_UPDATE=1"

:after_updates
:reenter
:run
setlocal
if not defined SCE_UPDATE_VALIDATION set "SCE_UPDATE_VALIDATION=%SUBCONVERTER_UPDATE_VALIDATION%"
rem A double-click leaves cmd holding the installation directory open.
if not "%SCE_UPDATE_VALIDATION%"=="1" (
  pushd "%~dp0.." || exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1"
set "EXITCODE=%ERRORLEVEL%"
if not "%SCE_UPDATE_VALIDATION%"=="1" popd
exit /b %EXITCODE%
