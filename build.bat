@echo off
REM ============================================================
REM  FileRescue - Build Script for Portable Windows .exe
REM  Run this on a Windows machine with Python 3.10+ installed
REM ============================================================

echo.
echo  ============================================
echo   FileRescue - Portable Build Script
echo  ============================================
echo.

REM Check Python
python --version 2>nul
if errorlevel 1 (
    echo [ERROR] Python not found. Install Python 3.10+ from https://python.org
    pause
    exit /b 1
)

REM Install PyInstaller
echo [1/3] Installing PyInstaller...
python -m pip install pyinstaller --quiet --upgrade

if errorlevel 1 (
    echo [ERROR] Failed to install PyInstaller.
    pause
    exit /b 1
)

REM Build the executable
echo [2/3] Building portable executable...
echo.

python -m PyInstaller ^
    --onefile ^
    --windowed ^
    --name "FileRescue" ^
    --add-data "README.md;." ^
    --uac-admin ^
    --icon=NONE ^
    --clean ^
    --noconfirm ^
    undelete.py

if errorlevel 1 (
    echo.
    echo [ERROR] Build failed. Check the output above.
    pause
    exit /b 1
)

echo.
echo [3/3] Build successful!
echo.
echo  ============================================
echo   Output: dist\FileRescue.exe
echo  ============================================
echo.
echo  The .exe is fully portable - copy it to a
echo  USB drive and run on any Windows 10/11 PC.
echo  No Python installation required on target.
echo.
echo  IMPORTANT: Always right-click and
echo  "Run as administrator" for the scan to work.
echo  ============================================
echo.

pause
