@echo off
cd /d "%~dp0"
if not exist RTCore64.sys (echo RTCore64.sys is not in this folder & pause & exit /b 1)
sc query RTCore64 >nul 2>&1
if errorlevel 1 (
    sc create RTCore64 type= kernel start= demand binPath= "%~dp0RTCore64.sys"
    if errorlevel 1 (
        echo.
        echo create failed - if it says 1072, reboot and run this again.
        pause & exit /b 1
    )
) else (
    echo service already present, starting it
)
sc start RTCore64
sc query RTCore64
pause