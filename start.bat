@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title APT Sentinel - Launcher

echo ========================================================
echo   APT SENTINEL - Security Operations Platform Launcher
echo ========================================================
echo.

REM 1. Prefer local virtual environment if present, then locate Python
if exist ".venv\Scripts\python.exe" set "PATH=%~dp0.venv\Scripts;%PATH%"
if exist "venv\Scripts\python.exe" set "PATH=%~dp0venv\Scripts;%PATH%"

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python was not found in PATH or .venv.
    echo Please install Python 3.11+ and re-run start.bat.
    pause
    exit /b 1
)

REM 2. Locate Node / npm / npx
where npm.cmd >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Node.js / npm was not found in PATH.
    echo Please install Node.js LTS and re-run start.bat.
    pause
    exit /b 1
)

REM 3. Install frontend dependencies if node_modules is missing
if not exist "node_modules" (
    echo [SETUP] Installing frontend dependencies via npm install...
    call npm.cmd install
    if errorlevel 1 (
        echo [ERROR] npm install failed.
        pause
        exit /b 1
    )
)

REM 4. Start FastAPI Backend on port 8000 if not already listening
netstat -ano | findstr /R ":8000 .*LISTENING" >nul 2>&1
if errorlevel 1 (
    echo [START] Launching FastAPI Backend on http://127.0.0.1:8000 ...
    start "APT Sentinel Backend - 8000" cmd /k python -m uvicorn app.main:app --app-dir backend --host 0.0.0.0 --port 8000
) else (
    echo [OK] FastAPI Backend already listening on port 8000.
)

REM 5. Start Vite Frontend on port 5173 if not already listening
netstat -ano | findstr /R ":5173 .*LISTENING" >nul 2>&1
if errorlevel 1 (
    echo [START] Launching Vite Frontend on http://127.0.0.1:5173 ...
    start "APT Sentinel Frontend - 5173" cmd /k npx.cmd vite --host 127.0.0.1 --port 5173
) else (
    echo [OK] Vite Frontend already listening on port 5173.
)

REM 6. Start Windows Permission & Network Endpoint Agent if not already running
powershell -NoProfile -Command "if (Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*real_permission_network_agent.py*' }) { exit 0 } else { exit 1 }" >nul 2>&1
if errorlevel 1 (
    if exist "backend\agent\real_permission_network_agent.py" (
        echo [START] Launching Windows Endpoint Network Agent...
        start "APT Sentinel Endpoint Agent" cmd /k python backend\agent\real_permission_network_agent.py --server http://127.0.0.1:8000
    )
) else (
    echo [OK] Windows Endpoint Network Agent already running.
)

REM 7. Wait for backend and frontend to become reachable before opening browser
echo.
echo Waiting for Backend (:8000) and Frontend (:5173) to become ready...
powershell -NoProfile -Command "$deadline = (Get-Date).AddSeconds(20); while ((Get-Date) -lt $deadline) { $b = $false; $f = $false; try { $r1 = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:8000/api/health; if ($r1.StatusCode -eq 200) { $b = $true } } catch {}; try { $r2 = Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 http://127.0.0.1:5173/; if ($r2.StatusCode -eq 200) { $f = $true } } catch {}; if ($b -and $f) { exit 0 }; Start-Sleep -Milliseconds 500 }" >nul 2>&1

if /I not "%~1"=="--no-browser" start "" "http://127.0.0.1:5173/"

echo.
echo ========================================================
echo   APT Sentinel is running!
echo   Frontend UI : http://127.0.0.1:5173/
echo   Backend API : http://127.0.0.1:8000/api/health
echo   API Docs    : http://127.0.0.1:8000/docs
echo.
echo   To stop all services later, run stop.bat
echo ========================================================
echo.
if /I "%~1"=="--no-browser" exit /b 0
if /I "%~1"=="--no-pause" exit /b 0
pause
exit /b 0
