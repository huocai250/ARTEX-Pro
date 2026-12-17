@echo off
chcp 65001 >nul 2>&1
setlocal
set "ARTEX_RAW=%ARTEX_RAW_BASE%"
if not defined ARTEX_RAW set "ARTEX_RAW=https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main"
where powershell >nul 2>nul
if errorlevel 1 (
  echo [x] 未找到 Windows PowerShell，请使用 Windows 10/11 后重试。
  pause
  exit /b 1
)
echo [*] 获取 ARTEX-Pro 一键安装脚本...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ProgressPreference='SilentlyContinue'; $p=Join-Path $env:TEMP ('artex-get-'+[Guid]::NewGuid().ToString('N')+'.ps1'); try { Invoke-WebRequest -UseBasicParsing '%ARTEX_RAW%/get.ps1' -OutFile $p; & $p } finally { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }"
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
  echo.
  echo [x] 安装未完成，退出码 %RC%。请查看上方错误信息。
  pause
)
exit /b %RC%
