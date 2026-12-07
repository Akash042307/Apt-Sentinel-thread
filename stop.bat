@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title APT Sentinel - Stop Services

echo Stopping APT Sentinel background services...

for /f "tokens=5" %%P in ('netstat -ano ^| findstr /R ":8000 .*LISTENING"') do (
    echo [STOP] Killing Backend PID %%P (port 8000)
    taskkill /PID %%P /T /F >nul 2>&1
)

for /f "tokens=5" %%P in ('netstat -ano ^| findstr /R ":5173 .*LISTENING"') do (
    echo [STOP] Killing Frontend PID %%P (port 5173)
    taskkill /PID %%P /T /F >nul 2>&1
)

powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*real_permission_network_agent.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1

echo [OK] All APT Sentinel processes stopped.
pause
exit /b 0
