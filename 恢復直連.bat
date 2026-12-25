@echo off
chcp 65001 >nul
set "EXE=%~dp0target\release\netramp.exe"
if exist "%EXE%" (
  "%EXE%" stop >nul 2>&1
  "%EXE%" clear-proxy
) else (
  powershell -NoProfile -Command "foreach($k in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'){[Environment]::SetEnvironmentVariable($k,$null,'User')}"
)
pause
exit /b 0
