@echo off
title Spidown - Diagnostic-First Windows Debloater
cd /d "%~dp0"
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] Python 3 was not found in PATH. Please install Python 3.10+ or run Spidown.ps1.
    pause
    exit /b 1
)
python backend\server.py
pause
