@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title APT Sentinel - Device Installer

echo ========================================================
echo   APT SENTINEL - Windows Device Setup ^& Installer
echo ========================================================
echo.

REM 1. Check Python 3.11+
where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python 3.11+ was not found in PATH.
    echo Download from: https://www.python.org/downloads/windows/
    echo IMPORTANT: Check "Add Python to PATH" during installation.
    pause
    exit /b 1
)

for /f "tokens=*" %%V in ('python --version 2^>^&1') do echo [OK] Detected %%V

REM 2. Check Node.js / npm
where npm.cmd >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Node.js / npm was not found in PATH.
    echo Download Node.js LTS from: https://nodejs.org/
    pause
    exit /b 1
)

for /f "tokens=*" %%N in ('node -v 2^>^&1') do echo [OK] Detected Node.js %%N

if /I "%~1"=="--check" (
    echo [OK] Pre-flight dependency check passed.
    exit /b 0
)

REM 3. Create isolated Python virtual environment (.venv) if missing
if not exist ".venv\Scripts\python.exe" (
    echo.
    echo [1/4] Creating Python virtual environment .venv ...
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create .venv virtual environment.
        pause
        exit /b 1
    )
) else (
    echo.
    echo [1/4] Existing .venv detected. Reusing virtual environment.
)

REM 4. Install Python backend & endpoint agent dependencies
echo [2/4] Installing Python dependencies from backend\requirements.txt ...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r backend\requirements.txt
if errorlevel 1 (
    echo [ERROR] pip install failed. Check internet connection and try again.
    pause
    exit /b 1
)

REM 5. Install Node.js frontend packages
echo.
echo [3/4] Installing frontend packages via npm install ...
call npm.cmd install
if errorlevel 1 (
    echo [ERROR] npm install failed. Check internet connection and try again.
    pause
    exit /b 1
)

REM 6. Initialize local SQLite database, schema columns, roles, and baseline feeds
echo.
echo [4/4] Initializing local database and default SOC roles ...
".venv\Scripts\python.exe" -c "import sys; sys.path.insert(0, 'backend'); from app.core.database import Base, engine, SessionLocal, ensure_schema_columns; from app.services.seed_service import ensure_seed_data; Base.metadata.create_all(bind=engine); ensure_schema_columns(); db=SessionLocal(); ensure_seed_data(db); db.close(); print('[OK] Database & roles initialized cleanly.')"
if errorlevel 1 (
    echo [ERROR] Database initialization failed.
    pause
    exit /b 1
)

echo.
echo ========================================================
echo   Installation Complete!
echo.
echo   Next step: Double-click start.bat to launch APT Sentinel.
echo   (Use stop.bat anytime to stop all services cleanly.)
echo ========================================================
echo.
pause
exit /b 0
