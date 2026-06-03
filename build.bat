@echo off
title Building HBAF NG — Standalone .exe
setlocal enabledelayedexpansion

echo ═══════════════════════════════════════════════════════════════
echo  Building HBAF NG v3.0 — Standalone Executable
echo ═══════════════════════════════════════════════════════════════
echo.

:: Ensure we're in the right directory
cd /d "%~dp0"

:: Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found.
    pause
    exit /b 1
)

:: Check PyInstaller
python -m PyInstaller --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Installing PyInstaller...
    pip install pyinstaller
)

:: Clean previous builds
if exist "dist" rmdir /s /q "dist" 2>nul
if exist "build" rmdir /s /q "build" 2>nul
if exist "*.spec" del "*.spec" 2>nul

echo [INFO] Compiling... (this may take 2-5 minutes)
echo.

:: Build the executable
python -m PyInstaller ^
    --onefile ^
    --windowed ^
    --name "HBAF_NG_v3" ^
    --icon NUL ^
    --add-data "hbaf_ng;hbaf_ng" ^
    --hidden-import pefile ^
    --hidden-import capstone ^
    --hidden-import customtkinter ^
    --hidden-import yara ^
    --hidden-import r2pipe ^
    --hidden-import lief ^
    --hidden-import angr ^
    --hidden-import claripy ^
    --hidden-import sklearn ^
    --hidden-import pandas ^
    --hidden-import numpy ^
    --hidden-import faiss ^
    --hidden-import sentence_transformers ^
    --hidden-import torch ^
    --hidden-import torch_geometric ^
    --hidden-import fastapi ^
    --hidden-import uvicorn ^
    --hidden-import websockets ^
    --hidden-import aiohttp ^
    --hidden-import web3 ^
    --hidden-import frida ^
    --hidden-import lief ^
    --hidden-import asyncio ^
    --collect-all hbaf_ng ^
    --noconfirm ^
    build_entry.py

if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Build failed.
    pause
    exit /b 1
)

:: Move to output folder
set "outdir=HBAF_NG_v3"
if exist "%outdir%" rmdir /s /q "%outdir%" 2>nul
mkdir "%outdir%" 2>nul

move "dist\HBAF_NG_v3.exe" "%outdir%\" >nul 2>&1

:: Copy support files
copy "run.bat" "%outdir%\" >nul 2>&1
copy "start.py" "%outdir%\" >nul 2>&1

:: Clean build artifacts
rmdir /s /q "dist" 2>nul
rmdir /s /q "build" 2>nul
if exist "*.spec" del "*.spec" 2>nul

echo.
echo ═══════════════════════════════════════════════════════════════
echo  BUILD COMPLETE!
echo.
echo  Output: %outdir%\HBAF_NG_v3.exe
echo  Size:   
dir "%outdir%\HBAF_NG_v3.exe" | find "HBAF_NG_v3.exe"
echo.
echo  Double-click HBAF_NG_v3.exe to run
echo  (No Python installation required)
echo ═══════════════════════════════════════════════════════════════
pause
