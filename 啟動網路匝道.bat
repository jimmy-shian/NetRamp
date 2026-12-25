@echo off
chcp 65001 >nul
set "APP_DIR=%~dp0"
set "EXE=%APP_DIR%target\release\netramp.exe"
if not exist "%EXE%" (
  pushd "%APP_DIR%"
  cargo build --release
  if errorlevel 1 (
    popd
    pause
    exit /b 1
  )
  popd
)
net session >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -Command "Start-Process -FilePath '%EXE%' -ArgumentList 'run','--mode','windivert','--upload-kbps','1800' -WorkingDirectory '%APP_DIR%' -Verb RunAs"
  exit /b 0
)
start "" "%EXE%" run --mode windivert --upload-kbps 1800
exit /b 0
