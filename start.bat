@echo off
title Multi-Cloud Network Monitor Launcher
echo ===================================================
echo   Starting Multi-Cloud Network Monitor (Local)
echo ===================================================

cd /d "%~dp0"

if not exist "backend\.venv" (
    echo [1/3] Creating Python virtual environment...
    python -m venv backend\.venv
    if errorlevel 1 (
        echo Failed to create Python virtual environment. Ensure Python 3 is installed and on PATH.
        pause
        exit /b 1
    )
)

echo [2/3] Installing backend dependencies...
call backend\.venv\Scripts\activate.bat
pip install -q -r backend\requirements.txt
if errorlevel 1 (
    echo Failed to install backend dependencies.
    pause
    exit /b 1
)

echo [3/3] Starting FastAPI Backend on http://127.0.0.1:8000 ...
start "OCI-NetMonitor-API" cmd /c "cd /d %~dp0backend && .venv\Scripts\python.exe -m uvicorn main:app --host 127.0.0.1 --port 8000"

timeout /t 3 /nobreak >nul
echo Opening UI in default browser...
start "" "http://127.0.0.1:8000"

echo.
echo App is running at http://127.0.0.1:8000
echo Close the OCI-NetMonitor-API window to stop the server.
pause
