@echo off
setlocal
net session >nul 2>&1
if errorlevel 1 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
cd /d "%~dp0"
title install rrmem
echo === install rrmem ===
echo.

set SYS=%CD%\build\rrmem.sys
if not exist "%SYS%" goto nobuild

bcdedit /enum | findstr /i "testsigning" | findstr /i "Yes" >nul
if errorlevel 1 (
    echo Test signing is off. Turning it on now.
    bcdedit /set testsigning on
    echo.
    echo REBOOT, then run install_driver.bat again.
    echo.
    pause
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sign_driver.ps1"
if errorlevel 1 goto signfail

sc stop rrmem >nul 2>&1
sc delete rrmem >nul 2>&1
sc create rrmem type= kernel start= demand binPath= "%SYS%" >nul
if errorlevel 1 goto scfail

sc start rrmem
timeout /t 1 >nul
python devcheck.py > "%TEMP%\rr2.txt" 2>&1
type "%TEMP%\rr2.txt"
findstr /c:"DEVICE_OK" "%TEMP%\rr2.txt" >nul
if not errorlevel 1 (
    echo.
    echo Driver running. Run drvtest.bat next.
    goto done
)
echo.
echo Installed, but the device did not open - see the lines above.
goto done

:signfail
echo Signing failed.
goto done
:scfail
echo sc create failed.
goto done
:nobuild
echo build\rrmem.sys is missing - run build_driver.bat first.

:done
echo.
pause