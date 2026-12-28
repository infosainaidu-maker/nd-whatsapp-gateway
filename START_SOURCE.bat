@echo off
title ND WhatsApp Gateway (Source V28)
cd /d "%~dp0"

echo ================================================================
echo   ND WhatsApp Gateway - Starting from Source (EXE-like mode)
echo ================================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    pause
    exit /b 1
)

python -c "import playwright, dotenv, openpyxl, PIL" >nul 2>&1
if errorlevel 1 (
    echo [INFO] Installing missing dependencies from requirements.txt...
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 1
    )
)

echo [INFO] Launching ND WhatsApp Gateway at http://localhost:8787 ...
python app.py
if errorlevel 1 pause
