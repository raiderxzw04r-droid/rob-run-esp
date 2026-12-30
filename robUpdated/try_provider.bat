@echo off
setlocal
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title try one provider
set /p P=Provider number: 
echo.
echo Mapping with provider %P% ...
KDU.exe -prv %P% -map build\rrmem.sys
echo.
python devcheck.py
echo.
pause