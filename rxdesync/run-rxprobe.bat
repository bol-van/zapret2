@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "LUA_MOD=%SCRIPT_DIR%\lua\rxprobe.lua"
set "LAB_PORT=%RXDESYNC_PORT%"
if "%LAB_PORT%"=="" set "LAB_PORT=18443"

echo ============================================================================
echo  rxprobe 0.2.0-alpha - Local Loopback Stand (127.0.0.1:%LAB_PORT%)
echo ============================================================================

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator privileges are required for WinDivert.
    goto :fail
)

if defined WINWS2_EXE if exist "%WINWS2_EXE%" set "WINWS2=%WINWS2_EXE%"
if not defined WINWS2 if exist "%SCRIPT_DIR%\..\..\work\winws2-release\winws2.exe" (
    for %%I in ("%SCRIPT_DIR%\..\..\work\winws2-release\winws2.exe") do set "WINWS2=%%~fI"
)
if not defined WINWS2 if exist "%USERPROFILE%\Desktop\zapret2\bin\winws2.exe" (
    set "WINWS2=%USERPROFILE%\Desktop\zapret2\bin\winws2.exe"
)
if not defined WINWS2 (
    echo [ERROR] winws2.exe not found. Set WINWS2_EXE or place binary in ..\..\work\winws2-release\
    goto :fail
)
for %%I in ("%WINWS2%") do set "WINWS2_DIR=%%~dpI"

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

"%WINWS2%" --version > "%TEMP%\rxprobe_ver.tmp" 2>&1
findstr /C:"lua_compat_ver 6" "%TEMP%\rxprobe_ver.tmp" >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Incompatible winws2 version. Expected lua_compat_ver 6:
    type "%TEMP%\rxprobe_ver.tmp"
    del /q "%TEMP%\rxprobe_ver.tmp" >nul 2>&1
    goto :fail
)
echo [OK] winws2 version:
type "%TEMP%\rxprobe_ver.tmp"
del /q "%TEMP%\rxprobe_ver.tmp" >nul 2>&1

tasklist /FI "IMAGENAME eq winws2.exe" 2>nul | find /I "winws2.exe" >nul
if not errorlevel 1 (
    echo [ERROR] Another winws2.exe instance is already running.
    goto :fail
)
sc.exe query WinDivert >nul 2>&1
if not errorlevel 1 (
    echo [ERROR] WinDivert service is already registered by another tool.
    goto :fail
)

set "LUA_POSIX=%LUA_MOD:\=/%"
set "WF_FILTER=loopback and tcp and ip and ip.SrcAddr == 127.0.0.1 and ip.DstAddr == 127.0.0.1 and (tcp.SrcPort == %LAB_PORT% or tcp.DstPort == %LAB_PORT%)"

echo [INFO] Scope: LOCAL LOOPBACK ONLY (127.0.0.1:%LAB_PORT%).
echo [INFO] Press Ctrl+C to stop, or run stop-rxdesync.bat.
echo.

pushd "%WINWS2_DIR%"
"%WINWS2%" --wf-raw="%WF_FILTER%" --filter-tcp=%LAB_PORT% --in-range=a --out-range=a --lua-init="@%LUA_POSIX%" --lua-desync=rxprobe
set "RC=%ERRORLEVEL%"
popd

call "%SCRIPT_DIR%\stop-rxdesync.bat" --silent
if not "%RC%"=="0" goto :fail
exit /b 0

:fail
echo.
pause
exit /b 1
