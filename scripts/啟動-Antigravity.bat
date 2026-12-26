@echo off
setlocal
if "%NETRAMP_ADDR%"=="" set "NETRAMP_ADDR=127.0.0.1:18888"
set "HTTP_PROXY=http://%NETRAMP_ADDR%"
set "HTTPS_PROXY=http://%NETRAMP_ADDR%"
set "ALL_PROXY=http://%NETRAMP_ADDR%"
set "NO_PROXY=localhost,127.0.0.1,::1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
set "TARGET=%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe"
if not exist "%TARGET%" (
  echo Missing: %TARGET%
  exit /b 1
)
start "" "%TARGET%" --proxy-server=http://%NETRAMP_ADDR%
exit /b %errorlevel%
