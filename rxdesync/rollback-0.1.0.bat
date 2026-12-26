@echo off
setlocal EnableExtensions
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "BACKUP=%SCRIPT_DIR%\backups\rxdesync-0.1.0-alpha.lua"
set "TARGET=%SCRIPT_DIR%\lua\rxdesync.lua"

if not exist "%BACKUP%" (
    echo [ERROR] Backup not found: %BACKUP%
    pause
    exit /b 1
)
copy /Y "%BACKUP%" "%TARGET%" >nul
if errorlevel 1 (
    echo [ERROR] Failed to restore %TARGET%
    pause
    exit /b 1
)
echo [OK] Restored lua\rxdesync.lua from 0.1.0-alpha backup.
if /I not "%~1"=="--silent" pause
exit /b 0
