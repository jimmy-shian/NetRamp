@echo off
chcp 65001 >nul
set "APP_DIR=%~dp0"
set "APP=%APP_DIR%dist\網路匝道.exe"
if not exist "%APP%" (
  call "%APP_DIR%建置單一執行檔.bat" --no-pause
  if errorlevel 1 (
    pause
    exit /b 1
  )
)
start "" "%APP%"
exit /b 0
