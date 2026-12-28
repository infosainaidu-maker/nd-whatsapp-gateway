@echo off
title ND WhatsApp Gateway - Install Windows Auto-Start
echo ================================================================
echo  Installing ND WhatsApp Gateway Windows Background Auto-Start
echo ================================================================
set "SCRIPT_DIR=%~dp0"
set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v19.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v18.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v17.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v15.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v14.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v13.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v12.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v11.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v10.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v9.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v8.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v7.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v6.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v5.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v4.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v3.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway_v2.exe"
if not exist "%EXE_PATH%" set "EXE_PATH=%SCRIPT_DIR%..\exe\NDWhatsAppGateway.exe"

if exist "%EXE_PATH%" (
    echo Using executable: %EXE_PATH%
    schtasks /Create /F /TN "NDWhatsAppGateway" /SC ONLOGON /TR "\"%EXE_PATH%\"" /RL LIMITED
) else (
    echo Using Python source: %SCRIPT_DIR%app.py
    schtasks /Create /F /TN "NDWhatsAppGateway" /SC ONLOGON /TR "python \"%SCRIPT_DIR%app.py\"" /RL LIMITED
)

echo.
echo [DONE] Gateway will now start automatically whenever you sign in to Windows.
echo NOTE: For 24/7 operation EVEN WHEN YOUR PC IS POWERED OFF, deploy to a cloud VPS
echo       using source\Dockerfile or source\docker-compose.yml (see DEPLOYMENT_24x7.md).
pause
