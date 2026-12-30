@echo off
sc stop PROCEXP152 >nul 2>&1
sc delete PROCEXP152 >nul 2>&1
del /f /q "%SystemRoot%\system32\drivers\PROCEXP152.sys" >nul 2>&1
echo cleaned
pause