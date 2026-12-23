@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "LUA_MOD=%SCRIPT_DIR%\lua\rxdesync.lua"
set "LOG_DIR=%SCRIPT_DIR%\logs"
set "LAB_PORT=%RXDESYNC_PORT%"
if "%LAB_PORT%"=="" set "LAB_PORT=18443"
set "LAB_MODE=%RXDESYNC_MODE%"
if "%LAB_MODE%"=="" set "LAB_MODE=observe"
set "LAB_CUTOFF=%RXDESYNC_CUTOFF%"
if "%LAB_CUTOFF%"=="" set "LAB_CUTOFF=handshake"

echo ============================================================================
echo  RXDESYNC 0.1.0-alpha - Local Loopback Stand (127.0.0.1:%LAB_PORT%)
echo ============================================================================

:: 1. Administrator check
net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator privileges are required for WinDivert.
    echo         Right-click this file and choose "Run as administrator".
    goto :fail
)

:: 2. Locate winws2.exe
if defined WINWS2_EXE if exist "%WINWS2_EXE%" set "WINWS2=%WINWS2_EXE%"
if not defined WINWS2 if exist "%SCRIPT_DIR%\..\..\work\winws2-release\winws2.exe" (
    for %%I in ("%SCRIPT_DIR%\..\..\work\winws2-release\winws2.exe") do set "WINWS2=%%~fI"
)
if not defined WINWS2 if exist "%USERPROFILE%\Desktop\zapret2\bin\winws2.exe" (
    set "WINWS2=%USERPROFILE%\Desktop\zapret2\bin\winws2.exe"
)
if not defined WINWS2 (
    echo [ERROR] winws2.exe not found.
    echo         Set WINWS2_EXE environment variable or place winws2.exe in ..\..\work\winws2-release\
    goto :fail
)
for %%I in ("%WINWS2%") do set "WINWS2_DIR=%%~dpI"

:: 3. Check WinDivert and Lua dependencies
if not exist "%WINWS2_DIR%WinDivert.dll" (
    echo [ERROR] Missing WinDivert.dll next to %WINWS2%
    goto :fail
)
if not exist "%WINWS2_DIR%WinDivert64.sys" (
    echo [ERROR] Missing WinDivert64.sys next to %WINWS2%
    goto :fail
)
if not exist "%LUA_MOD%" (
    echo [ERROR] Missing Lua module: %LUA_MOD%
    goto :fail
)

:: 4. Check winws2 lua_compat_ver 6 compatibility
"%WINWS2%" --version > "%TEMP%\rxdesync_ver.tmp" 2>&1
findstr /C:"lua_compat_ver 6" "%TEMP%\rxdesync_ver.tmp" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Incompatible winws2 version. Expected lua_compat_ver 6:
    type "%TEMP%\rxdesync_ver.tmp"
    del /q "%TEMP%\rxdesync_ver.tmp" >nul 2>&1
    goto :fail
)
echo [OK] winws2 version:
type "%TEMP%\rxdesync_ver.tmp"
del /q "%TEMP%\rxdesync_ver.tmp" >nul 2>&1

:: 5. Conflict check (existing winws2 or foreign WinDivert service)
tasklist /FI "IMAGENAME eq winws2.exe" 2>nul | find /I "winws2.exe" >nul
if not errorlevel 1 (
    echo [ERROR] Another winws2.exe instance is already running.
    echo         Run stop-rxdesync.bat or stop the existing filter first to avoid conflicts.
    goto :fail
)
sc.exe query WinDivert >nul 2>&1
if not errorlevel 1 (
    echo [ERROR] WinDivert service is already registered by another tool.
    echo         Refusing to interfere with an active network filter.
    goto :fail
)

if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"
set "LUA_POSIX=%LUA_MOD:\=/%"
set "WF_FILTER=loopback and tcp and ip and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and (tcp.SrcPort == %LAB_PORT% or tcp.DstPort == %LAB_PORT%)"

echo [INFO] Scope: LOCAL LOOPBACK ONLY (127.0.0.1:%LAB_PORT%). System HTTPS traffic is NOT intercepted.
echo [INFO] Strategy: rxdesync:mode=%LAB_MODE%:cutoff=%LAB_CUTOFF%:debug=1
echo [INFO] Press Ctrl+C to stop, or run stop-rxdesync.bat from another Administrator prompt.
echo.

pushd "%WINWS2_DIR%"
"%WINWS2%" --wf-raw="%WF_FILTER%" --filter-tcp=%LAB_PORT% --in-range=a --out-range=a --lua-init="@%LUA_POSIX%" --lua-desync=rxdesync:mode=%LAB_MODE%:cutoff=%LAB_CUTOFF%:debug=1
set "RC=%ERRORLEVEL%"
popd

echo.
echo [INFO] winws2 exited with code %RC%. Cleaning up temporary WinDivert service...
call "%SCRIPT_DIR%\stop-rxdesync.bat" --silent
if not "%RC%"=="0" goto :fail
exit /b 0

:fail
echo.
echo [FAILED] Startup aborted or exited with error. Review messages above.
pause
exit /b 1
