@echo off
setlocal
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title ROB RUN driver loader
echo === ROB RUN driver loader ===
echo.

set SYS=build\rrmem.sys
if not exist "%SYS%" set SYS=rrmem.sys

python devcheck.py > "%TEMP%\rr1.txt" 2>&1
findstr /c:"DEVICE_OK" "%TEMP%\rr1.txt" >nul
if not errorlevel 1 (
    echo Driver is already loaded.
    goto done
)

if not exist "%SYS%" goto nobuild
if not exist KDU.exe goto nodl

powershell -NoProfile -Command "Unblock-File -Path '.\KDU.exe','.\%SYS%'" >nul 2>&1

for %%P in (1 20 53 48 22 45 50 51 0 16) do call :try %%P
goto failed

:try
echo.
echo Mapping with provider %1 ...
KDU.exe -prv %1 -map "%SYS%"
timeout /t 1 >nul
python devcheck.py > "%TEMP%\rr1.txt" 2>&1
findstr /c:"DEVICE_OK" "%TEMP%\rr1.txt" >nul
if not errorlevel 1 (
    echo.
    echo Driver loaded with provider %1. Run drvtest.bat next.
    goto done
)
exit /b

:failed
echo.
echo No provider worked. Run:  KDU.exe -list
echo Send me the lines above and I will pick a different provider.
goto done

:nobuild
echo rrmem.sys is missing - run build_driver.bat first.
goto done

:nodl
echo KDU.exe is missing from:
echo   %CD%
echo Download it from https://github.com/hfiref0x/KDU/releases
echo and put KDU.exe and drv64.dll in this folder.

:done
echo.
pause