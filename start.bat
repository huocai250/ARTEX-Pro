@echo off
rem ARTEX guard launcher (Windows).
rem
rem Usage:
rem   start.bat                   run in foreground (Ctrl-C stops)
rem   start.bat -addr :9000      extra arguments are passed to artex
rem
rem It only runs artex.exe and restarts it based on the exit code:
rem   0       normal stop             -> exit
rem   75      restart requested       -> rerun immediately
rem   other   crash                   -> rerun with backoff (1..60 seconds)
rem
rem Download, SHA-256 verification and replacement are handled by artex.exe.
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "ARTEX_HOME_DIR=%~dp0.."
if exist "%ARTEX_HOME_DIR%\artex.env.cmd" call "%ARTEX_HOME_DIR%\artex.env.cmd"
if exist "%ARTEX_HOME_DIR%\config.json" set "ARTEX_CONFIG=%ARTEX_HOME_DIR%\config.json"
if not defined ARTEX_DB_PORT set "ARTEX_DB_PORT=15432"
if not defined ARTEX_BIND set "ARTEX_BIND=127.0.0.1"
if not defined ARTEX_HTTP_PORT set "ARTEX_HTTP_PORT=8787"
if not defined ARTEX_PROXY_PORT set "ARTEX_PROXY_PORT=8788"
for %%D in (postgres\bin zap sqlmap ffuf nuclei python python\bin) do (
	if exist "%~dp0tools\%%D" set "PATH=%~dp0tools\%%D;%PATH%"
)
if exist "%~dp0tools\jre\bin" (
	set "JAVA_HOME=%~dp0tools\jre"
	set "PATH=%~dp0tools\jre\bin;%PATH%"
)
if not defined ARTEX_PG_DSN if exist "%~dp0tools\postgres\bin\pg_ctl.exe" if exist "%ARTEX_HOME_DIR%\data\pgdata\PG_VERSION" if exist "%ARTEX_HOME_DIR%\config.json" (
	"%~dp0tools\postgres\bin\pg_ctl.exe" -D "%ARTEX_HOME_DIR%\data\pgdata" status >nul 2>&1
	if errorlevel 1 (
		"%~dp0tools\postgres\bin\pg_ctl.exe" -D "%ARTEX_HOME_DIR%\data\pgdata" -l "%ARTEX_HOME_DIR%\postgres.log" -o "-h 127.0.0.1 -p %ARTEX_DB_PORT%" -w -t 60 start >nul
		if errorlevel 1 echo [artex] WARNING: bundled PostgreSQL failed to start; see postgres.log 1>&2
	)
)
set "ARTEX_ARGS=%*"
echo !ARTEX_ARGS! | findstr /i /c:"-addr" >nul || set "ARTEX_ARGS=!ARTEX_ARGS! -addr %ARTEX_BIND%:%ARTEX_HTTP_PORT%"
echo !ARTEX_ARGS! | findstr /i /c:"-proxy" >nul || set "ARTEX_ARGS=!ARTEX_ARGS! -proxy 127.0.0.1:%ARTEX_PROXY_PORT%"
echo !ARTEX_ARGS! | findstr /i /c:"-data" >nul || set "ARTEX_ARGS=!ARTEX_ARGS! -data "%ARTEX_HOME_DIR%\data""

set "BIN=artex.exe"
if not exist "%BIN%" (
	echo [artex] executable not found: %BIN% 1>&2
	exit /b 1
)

set "RESTART_CODE=75"
set "MAX_DELAY=60"
set /a delay=1

:loop
"%BIN%" !ARTEX_ARGS!
set "code=!ERRORLEVEL!"

if "!code!"=="0" (
	echo [artex] exited normally
	exit /b 0
)

if "!code!"=="%RESTART_CODE%" (
	rem Update or rollback requested. The new version is applied on next start.
	echo [artex] restart requested
	set /a delay=1
	goto loop
)

echo [artex] exited with code !code!; retrying in !delay!s 1>&2
rem timeout may fail without a console; use ping as a fallback timer.
set /a pings=!delay!+1
ping -n !pings! 127.0.0.1 >nul 2>&1
set /a delay=!delay!*2
if !delay! gtr %MAX_DELAY% set /a delay=%MAX_DELAY%
goto loop
