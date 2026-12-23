@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul

set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "LOG_DIR=%SCRIPT_DIR%\logs"

echo ============================================================================
echo  RXDESYNC - Local Automated Lab Test and Benchmark Runner
echo ============================================================================

net session >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Administrator privileges are required for WinDivert tests.
    goto :fail
)

where python >nul 2>&1
if errorlevel 1 (
    echo [ERROR] Python is not in PATH.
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

set "OPENSSL_BIN="
if exist "C:\Program Files\Git\usr\bin\openssl.exe" set "OPENSSL_BIN=C:\Program Files\Git\usr\bin\openssl.exe"
if not defined OPENSSL_BIN (
    for /f "delims=" %%O in ('where openssl 2^>nul') do if not defined OPENSSL_BIN set "OPENSSL_BIN=%%O"
)
if not defined OPENSSL_BIN (
    echo [ERROR] openssl.exe not found in Git for Windows or PATH.
    goto :fail
)

if not exist "%LOG_DIR%" mkdir "%LOG_DIR%"

echo [INFO] winws2 : %WINWS2%
echo [INFO] openssl: %OPENSSL_BIN%
echo [INFO] Running full lab tests and comparative benchmark (3 runs x 64 MiB)...
echo.

python "%SCRIPT_DIR%\tests\benchmark.py" --winws2 "%WINWS2%" --openssl "%OPENSSL_BIN%" --runs 3 --mib 64 --out "%LOG_DIR%\test_local_report.json"
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
    echo.
    echo [ERROR] Local test suite exited with code %RC%.
    goto :fail
)

echo.
echo [PASS] All local tests completed. Report saved to:
echo        %LOG_DIR%\test_local_report.json
if /I not "%~1"=="--no-pause" pause
exit /b 0

:fail
echo.
if /I not "%~1"=="--no-pause" pause
exit /b 1
