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
start "" "%EXE%" run --upload-kbps 1800
exit /b 0
