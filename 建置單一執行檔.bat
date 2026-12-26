@echo off
chcp 65001 >nul
setlocal
set "APP_DIR=%~dp0"
set "NO_PAUSE=0"
if /i "%~1"=="--no-pause" set "NO_PAUSE=1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $dir=$env:APP_DIR; $vd=Join-Path $dir 'vendor\windivert'; $x64=Join-Path $vd 'x64'; $dll=Join-Path $x64 'WinDivert.dll'; $sys=Join-Path $x64 'WinDivert64.sys'; $dllHash='C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'; $sysHash='8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'; if (-not (Test-Path $dll) -or -not (Test-Path $sys)) { New-Item -ItemType Directory -Path $x64 -Force | Out-Null; $z=Join-Path $vd 'WinDivert-2.2.2-A.zip'; $ext=Join-Path $vd 'WinDivert-2.2.2-A'; try { Invoke-WebRequest -Uri 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile $z -UseBasicParsing; Expand-Archive -Path $z -DestinationPath $vd -Force; Copy-Item (Join-Path $ext 'x64\WinDivert.dll') $dll -Force; Copy-Item (Join-Path $ext 'x64\WinDivert64.sys') $sys -Force; Copy-Item (Join-Path $ext 'LICENSE') (Join-Path $vd 'LICENSE') -Force } finally { if (Test-Path $ext) { Remove-Item $ext -Recurse -Force }; if (Test-Path $z) { Remove-Item $z -Force } } }; $gotDll=(Get-FileHash -Algorithm SHA256 -Path $dll).Hash; $gotSys=(Get-FileHash -Algorithm SHA256 -Path $sys).Hash; if ($gotDll -ne $dllHash -or $gotSys -ne $sysHash) { throw 'WinDivert SHA-256 verification failed' }"
if errorlevel 1 (
  echo WinDivert verification failed
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
pushd "%APP_DIR%"
cargo test
if errorlevel 1 (
  popd
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
cargo build --release --bin netramp
if errorlevel 1 (
  popd
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
cargo build --release --bin NetRampApp --features portable
if errorlevel 1 (
  popd
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
popd
if not exist "%APP_DIR%dist" mkdir "%APP_DIR%dist"
copy /y "%APP_DIR%target\release\netramp.exe" "%APP_DIR%dist\netramp.exe"
if errorlevel 1 (
  echo Copy netramp.exe to dist failed
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
copy /y "%APP_DIR%target\release\NetRampApp.exe" "%APP_DIR%dist\網路匝道.exe"
if errorlevel 1 (
  echo Copy to dist failed
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
copy /y "%APP_DIR%dist\網路匝道.exe" "%USERPROFILE%\Desktop\網路匝道.exe"
if errorlevel 1 (
  echo Copy to Desktop failed
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
echo OK: %APP_DIR%dist\netramp.exe
echo OK: %APP_DIR%dist\網路匝道.exe
echo OK: %USERPROFILE%\Desktop\網路匝道.exe
if "%NO_PAUSE%"=="0" pause
exit /b 0
