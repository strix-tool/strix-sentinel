@echo off
setlocal
title SENTINEL Launcher
cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo.
    echo  [!] Python was not found on this computer.
    echo  Install Python 3.10+ from https://www.python.org/downloads/
    echo  and tick "Add python.exe to PATH". Nothing else is needed.
    echo.
    pause
    exit /b 1
)

python -c "import sys" >nul 2>nul
if errorlevel 1 (
    echo.
    echo  [!] "python" points to the Microsoft Store stub.
    echo  Install Python from python.org with "Add to PATH" ticked.
    echo.
    pause
    exit /b 1
)

where pythonw >nul 2>nul
if errorlevel 1 (
    start "" python sentinel.py
) else (
    start "" pythonw sentinel.py
)
exit /b 0
