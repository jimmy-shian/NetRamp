@echo off
chcp 65001 >nul
setlocal
set "APP_DIR=%~dp0"
set "NO_PAUSE=0"
if /i "%~1"=="--no-pause" set "NO_PAUSE=1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir='%APP_DIR%'; $dll=Join-Path $dir 'vendor\windivert\x64\WinDivert.dll'; $sys=Join-Path $dir 'vendor\windivert\x64\WinDivert64.sys'; if (-not (Test-Path $dll) -or -not (Test-Path $sys)) { $vd=Join-Path $dir 'vendor\windivert'; New-Item -ItemType Directory -Path (Join-Path $vd 'x64') -Force | Out-Null; $z=Join-Path $vd 'WinDivert-2.2.2-A.zip'; Invoke-WebRequest -Uri 'https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip' -OutFile $z -UseBasicParsing; Expand-Archive -Path $z -DestinationPath $vd -Force; Copy-Item (Join-Path $vd 'WinDivert-2.2.2-A\x64\WinDivert.dll') $dll -Force; Copy-Item (Join-Path $vd 'WinDivert-2.2.2-A\x64\WinDivert64.sys') $sys -Force; Copy-Item (Join-Path $vd 'WinDivert-2.2.2-A\LICENSE') (Join-Path $vd 'LICENSE') -Force; Remove-Item (Join-Path $vd 'WinDivert-2.2.2-A') -Recurse -Force; Remove-Item $z -Force }"
if errorlevel 1 (
  echo WinDivert download failed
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
cargo build --release --bin NetRampApp --features portable
if errorlevel 1 (
  popd
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
popd
if not exist "%APP_DIR%dist" mkdir "%APP_DIR%dist"
copy /y "%APP_DIR%target\release\NetRampApp.exe" "%APP_DIR%dist\網路匝道.exe" >nul
if errorlevel 1 (
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
copy /y "%APP_DIR%dist\網路匝道.exe" "%USERPROFILE%\Desktop\網路匝道.exe" >nul
if errorlevel 1 (
  if "%NO_PAUSE%"=="0" pause
  exit /b 1
)
echo OK: %APP_DIR%dist\網路匝道.exe
echo OK: %USERPROFILE%\Desktop\網路匝道.exe
if "%NO_PAUSE%"=="0" pause
exit /b 0
