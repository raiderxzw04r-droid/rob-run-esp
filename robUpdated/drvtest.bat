@echo off
setlocal
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title drvtest

where python >nul 2>&1
if errorlevel 1 (
    echo.
    echo Python is not installed, or not on PATH.
    echo Install the 64-bit build from https://www.python.org/downloads/windows/
    echo and tick "Add python.exe to PATH" in the installer.
    goto done
)

python drvtest.py

:done
echo.
pause