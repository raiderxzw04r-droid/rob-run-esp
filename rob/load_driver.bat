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

python devcheck.py > "%TEMP%\rt1.txt" 2>&1
findstr /c:"DEVICE_OK" "%TEMP%\rt1.txt" >nul
if not errorlevel 1 (
    echo Something is already on \\.\RTCore64 - testing it.
    python rtcheck.py > "%TEMP%\rc.txt" 2>&1
    type "%TEMP%\rc.txt"
    findstr /c:"READ_OK" "%TEMP%\rc.txt" >nul
    if not errorlevel 1 (
        echo.
        echo Driver works. Run drvtest.bat next.
        goto done
    )
    echo.
    echo It is loaded but my two guesses did not match. Run diag2.bat instead.
    goto done
)

if not exist kdu.exe goto nodl
if not exist RTCore64.sys goto nodl
powershell -NoProfile -Command "Unblock-File -Path '.\kdu.exe','.\drv64.dll','.\RTCore64.sys'" >nul 2>&1

echo Mapping with provider 0 ...
kdu.exe -prv 0 -map RTCore64.sys
timeout /t 1 >nul
python devcheck.py > "%TEMP%\d.txt" 2>&1
findstr /c:"DEVICE_OK" "%TEMP%\d.txt" >nul
if not errorlevel 1 goto verify

echo Provider 0 did not take. Trying provider 16 ...
kdu.exe -prv 16 -map RTCore64.sys
timeout /t 1 >nul
python devcheck.py > "%TEMP%\d.txt" 2>&1
findstr /c:"DEVICE_OK" "%TEMP%\d.txt" >nul
if not errorlevel 1 goto verify

echo Provider 16 did not take. Trying provider 6 ...
kdu.exe -prv 6 -map RTCore64.sys
timeout /t 1 >nul
python devcheck.py > "%TEMP%\d.txt" 2>&1
findstr /c:"DEVICE_OK" "%TEMP%\d.txt" >nul
if not errorlevel 1 goto verify
goto failed

:verify
echo.
python rtcheck.py > "%TEMP%\rc.txt" 2>&1
type "%TEMP%\rc.txt"
findstr /c:"READ_OK" "%TEMP%\rc.txt" >nul
if not errorlevel 1 (
    echo.
    echo Driver works. Run drvtest.bat next.
    goto done
)
echo.
echo Device opened but reads fail - run diag2.bat.
goto done

:failed
echo.
echo All three providers failed. Run:  kdu.exe -list
goto done

:nodl
echo Missing kdu.exe or RTCore64.sys in:
echo   %CD%

:done
echo.
pause