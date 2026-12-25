@echo off
chcp 65001 >nul
set "HTTP_PROXY=http://127.0.0.1:18888"
set "HTTPS_PROXY=http://127.0.0.1:18888"
set "ALL_PROXY=http://127.0.0.1:18888"
set "NO_PROXY=localhost,127.0.0.1,::1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12"
start "" "C:\Users\botsz\AppData\Local\Programs\Antigravity\Antigravity.exe" --proxy-server=http://127.0.0.1:18888
