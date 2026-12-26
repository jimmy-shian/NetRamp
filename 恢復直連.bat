@echo off
chcp 65001 >nul
setlocal
set "ADDR=%~1"
if "%ADDR%"=="" set "ADDR=127.0.0.1:18888"
set "EXE="
if exist "%~dp0target\release\netramp.exe" set "EXE=%~dp0target\release\netramp.exe"
if not defined EXE if exist "%~dp0dist\netramp.exe" set "EXE=%~dp0dist\netramp.exe"
if defined EXE (
  "%EXE%" stop --addr "%ADDR%"
  "%EXE%" clear-proxy --addr "%ADDR%"
  set "RC=%errorlevel%"
  pause
  exit /b %RC%
)
powershell -NoProfile -Command "$ErrorActionPreference='Stop'; $target='http://' + $env:ADDR; foreach($k in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY'){ $v=[Environment]::GetEnvironmentVariable($k,'User'); if($v -eq $target){ [Environment]::SetEnvironmentVariable($k,$null,'User'); Write-Output ('Cleared ' + $k) } }"
set "RC=%errorlevel%"
pause
exit /b %RC%
