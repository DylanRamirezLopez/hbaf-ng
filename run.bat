@echo off
title HBAF NG v3.0 — Hybrid Binary Analysis Framework
setlocal enabledelayedexpansion

:: ──────────────────────────────────────────────────────────────────────
:: HBAF NG — One-Click Launcher for Windows
:: ──────────────────────────────────────────────────────────────────────
::   Double-click        → launches full GUI at http://localhost:8765
::   Drop .exe on me     → runs full analysis + opens report
::   Command line flags  → --gui (default) | --cli <binary> | --help
:: ──────────────────────────────────────────────────────────────────────

:: Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found. Install Python 3.8+ from python.org
    echo         Make sure to check "Add Python to PATH"
    pause
    exit /b 1
)

for /f "tokens=2" %%v in ('python --version 2^>nul') do set pyver=%%v

:: Parse arguments
set "mode=gui"
set "target="
set "outdir=hbaf_ng_output"

:parse
if "%~1"=="--help" (
    echo.
    echo  HBAF NG v3.0 — Hybrid Binary Analysis Framework
    echo.
    echo  USAGE:
    echo    run.bat                     Launch GUI at http://localhost:8765
    echo    run.bat sample.exe         Full analysis on dropped file
    echo    run.bat --cli sample.exe   CLI mode (no GUI)
    echo    run.bat --help             Show this help
    echo.
    pause
    exit /b 0
)
if "%~1"=="--gui" set "mode=gui" & shift & goto parse
if "%~1"=="--cli" set "mode=cli" & shift & goto parse
if not "%~1"=="" (
    set "target=%~1"
    if "%mode%"=="gui" set "mode=cli"
)
shift
if not "%~1"=="" goto parse

:: ── MODE: GUI ────────────────────────────────────────────────────────
if "%mode%"=="gui" (
    echo [HBAF NG v3.0] Python %pyver%
    echo [HBAF NG v3.0] Launching Desktop Application...
    echo.
    python -m hbaf_ng.desktop
    if errorlevel 1 (
        echo.
        echo [ERROR] Desktop app failed to start.
        echo   Try: pip install customtkinter
        echo   Or:  python -m hbaf_ng.desktop
        echo.
        pause
    )
    exit /b 0
)

:: ── MODE: CLI (binary dropped) ──────────────────────────────────────
if "%target%"=="" (
    echo [ERROR] No target specified.
    pause
    exit /b 1
)
if not exist "%target%" (
    echo [ERROR] File not found: %target%
    pause
    exit /b 1
)

for /f "skip=1 tokens=2-4 delims=/- " %%a in ('echo %date%') do set "d=%%a-%%b-%%c"
for /f "tokens=1-2 delims=:." %%a in ("%time: =0%") do set "t=%%a-%%b"
set "outdir=hbaf_ng_output_%d%_%t%"

echo [HBAF NG v3.0] Python %pyver%
echo [HBAF NG v3.0] Target: %target%
echo [HBAF NG v3.0] Output: %outdir%
echo.

python -u "%~dp0run.py" "%target%" -o "%outdir%"

set "report=%outdir%\FINAL_REPORT.html"
if exist "%report%" (
    start "" "%report%"
)

echo.
echo  ═══════════════════════════════════════════════════════════════
echo   Analysis complete. Report: %report%
echo  ═══════════════════════════════════════════════════════════════
pause
exit /b 0
