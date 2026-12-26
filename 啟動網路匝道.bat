@echo off
chcp 65001 >nul
setlocal
set "APP_DIR=%~dp0"
set "APP=%APP_DIR%dist\網路匝道.exe"
if exist "%APP%" goto launch
call "%APP_DIR%建置單一執行檔.bat" --no-pause
if errorlevel 1 (
  pause
  exit /b 1
)
:launch
start "" "%APP%"
if errorlevel 1 (
  echo Failed to start %APP%
  pause
  exit /b 1
)
exit /b 0
