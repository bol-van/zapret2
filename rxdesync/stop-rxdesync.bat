@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

set "SILENT=0"
if /I "%~1"=="--silent" set "SILENT=1"

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"

if "%SILENT%"=="0" (
    echo ============================================================================
    echo  RXDESYNC - Safe Stop and Rollback
    echo ============================================================================
)

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator privileges are required to stop/remove WinDivert service.
    if "%SILENT%"=="0" pause
    exit /b 1
)

:: 1. Locate our expected winws2 directory to avoid touching foreign WinDivert installations
if defined WINWS2_EXE if exist "%WINWS2_EXE%" set "WINWS2=%WINWS2_EXE%"
if not defined WINWS2 if exist "%SCRIPT_DIR%\..\..\work\winws2-release\winws2.exe" (
    for %%I in ("%SCRIPT_DIR%\..\..\work\winws2-release\winws2.exe") do set "WINWS2=%%~fI"
)
if not defined WINWS2 if exist "%USERPROFILE%\Desktop\zapret2\bin\winws2.exe" (
    set "WINWS2=%USERPROFILE%\Desktop\zapret2\bin\winws2.exe"
)
if defined WINWS2 for %%I in ("%WINWS2%") do set "EXPECTED_SYS=%%~dpIWinDivert64.sys"

:: 2. Terminate winws2.exe if running
tasklist /FI "IMAGENAME eq winws2.exe" 2>nul | find /I "winws2.exe" >nul
if not errorlevel 1 (
    if "%SILENT%"=="0" echo [INFO] Stopping winws2.exe...
    taskkill /F /IM winws2.exe >nul 2>&1
    timeout /t 1 /nobreak >nul
) else (
    if "%SILENT%"=="0" echo [INFO] No running winws2.exe process found.
)

:: 3. Safely remove WinDivert service ONLY if it points to our expected driver path
sc.exe query WinDivert >nul 2>&1
if errorlevel 1 (
    if "%SILENT%"=="0" echo [OK] WinDivert service is not registered.
    goto :done
)

set "REG_IMG="
for /f "tokens=2,*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Services\WinDivert" /v ImagePath 2^>nul ^| find /I "ImagePath"') do (
    set "REG_IMG=%%B"
)
set "REG_IMG=!REG_IMG:\??\=!"

if defined EXPECTED_SYS (
    if /I "!REG_IMG!"=="!EXPECTED_SYS!" (
        if "%SILENT%"=="0" echo [INFO] Removing temporary WinDivert service ^(!REG_IMG!^)...
        sc.exe stop WinDivert >nul 2>&1
        sc.exe delete WinDivert >nul 2>&1
        if "%SILENT%"=="0" echo [OK] Temporary WinDivert service removed.
    ) else (
        echo [WARN] WinDivert service points to a different path: !REG_IMG!
        echo        Leaving it untouched to avoid breaking another network filter.
    )
) else (
    echo [WARN] Could not verify expected WinDivert64.sys path; leaving WinDivert service untouched.
)

:done
if "%SILENT%"=="0" (
    echo.
    echo [DONE] Rollback check complete. No permanent Windows settings were modified.
    pause
)
exit /b 0
