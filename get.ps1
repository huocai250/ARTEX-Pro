# ARTEX-Pro 全平台懒人安装器（Windows 10/11 x64；ARM64 使用系统 x64 仿真运行 amd64 包）。
# 默认安装完整版：ARTEX + 便携 PostgreSQL + ZAP/JRE/MCP + sqlmap + ffuf + nuclei。
# 用法：irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex
# 可用 ARTEX_* 环境变量覆盖配置：ARTEX_BUNDLE=full|lite、ARTEX_HOME、ARTEX_VERSION 等。
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { Write-Verbose "TLS 1.2: $($_.Exception.Message)" }

function Write-Info([string]$Message) { Write-Host "[*] $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Warn([string]$Message) { Write-Host "[!] $Message" -ForegroundColor Yellow }

$RepoOwner = if ($env:ARTEX_REPO_OWNER) { $env:ARTEX_REPO_OWNER } else { 'huocai250' }
$RepoName = if ($env:ARTEX_REPO_NAME) { $env:ARTEX_REPO_NAME } else { 'ARTEX-Pro' }
$Version = if ($env:ARTEX_VERSION) { $env:ARTEX_VERSION } else { '0.3.21' }
$Bundle = if ($env:ARTEX_BUNDLE) { $env:ARTEX_BUNDLE } else { 'full' }
$InstallHome = if ($env:ARTEX_HOME) { [IO.Path]::GetFullPath($env:ARTEX_HOME) } else { Join-Path $env:LOCALAPPDATA 'ARTEX-Pro' }
$BindAddr = if ($env:ARTEX_BIND) { $env:ARTEX_BIND } else { '127.0.0.1' }
$HttpPort = if ($env:ARTEX_HTTP_PORT) { $env:ARTEX_HTTP_PORT } else { '8787' }
$ProxyPort = if ($env:ARTEX_PROXY_PORT) { $env:ARTEX_PROXY_PORT } else { '8788' }
$DbPort = if ($env:ARTEX_DB_PORT) { $env:ARTEX_DB_PORT } else { '15432' }
$DbDsn = if ($env:ARTEX_PG_DSN) { $env:ARTEX_PG_DSN } else { '' }
$NoStart = ($env:ARTEX_NO_START -eq '1')
$NoAutostart = ($env:ARTEX_NO_AUTOSTART -eq '1')
$Foreground = ($env:ARTEX_FOREGROUND -eq '1')

$argv = @($args)
for ($i = 0; $i -lt $argv.Count; $i++) {
    switch -Regex ($argv[$i]) {
        '^(-h|--help|-Help)$' {
            Write-Host 'ARTEX-Pro 懒人安装器（Windows）'
            Write-Host '环境变量：ARTEX_VERSION、ARTEX_HOME、ARTEX_BUNDLE=full|lite、ARTEX_PG_DSN、'
            Write-Host 'ARTEX_HTTP_PORT、ARTEX_PROXY_PORT、ARTEX_DB_PORT、ARTEX_BIND、ARTEX_NO_START=1、'
            Write-Host 'ARTEX_NO_AUTOSTART=1、ARTEX_FOREGROUND=1、ARTEX_DOWNLOAD_BASE。'
            exit 0
        }
        '^(-Full|--full)$' { $Bundle = 'full'; continue }
        '^(-Lite|--lite|--no-tools|-NoTools)$' { $Bundle = 'lite'; continue }
        '^(-NoStart|--no-start)$' { $NoStart = $true; continue }
        '^(-NoAutostart|--no-autostart)$' { $NoAutostart = $true; continue }
        '^(-Foreground|--foreground)$' { $Foreground = $true; continue }
        '^(-Version|--version)$' { $Version = [string]$argv[++$i]; continue }
        '^(-Dir|--dir)$' { $InstallHome = [IO.Path]::GetFullPath([string]$argv[++$i]); continue }
        '^(-Dsn|--db-dsn)$' { $DbDsn = [string]$argv[++$i]; continue }
        default { throw "未知参数：$($argv[$i])" }
    }
}

if ($Bundle -notin @('full', 'lite')) { throw 'ARTEX_BUNDLE 只能是 full 或 lite' }
foreach ($p in @($HttpPort, $ProxyPort, $DbPort)) {
    $parsed = 0
    if (-not [int]::TryParse([string]$p, [ref]$parsed) -or $parsed -lt 1 -or $parsed -gt 65535) { throw "端口无效：$p" }
}
if ($Version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$') { throw "版本不符合规则：正式版 X.Y.Z，测试版 X.Y.Z-rc.N" }
$osArch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$arch = switch ($osArch) {
    'X64' { 'amd64' }
    'Arm64' { Write-Warn 'Windows ARM64 将使用 amd64 完整包（需系统启用 x64 仿真）'; 'amd64' }
    default { throw "不支持的 CPU 架构：$osArch（支持 x64、ARM64）" }
}

$tag = "v$Version"
$asset = "artex-pro-$Version-$Bundle-windows-$arch.zip"
$downloadBase = if ($env:ARTEX_DOWNLOAD_BASE) { $env:ARTEX_DOWNLOAD_BASE.TrimEnd('/') } else { "https://github.com/$RepoOwner/$RepoName/releases/download/$tag" }

$app = Join-Path $InstallHome 'app'
$dataDir = Join-Path $InstallHome 'data'
$configPath = Join-Path $InstallHome 'config.json'
$envFile = Join-Path $InstallHome 'artex.env.cmd'
$logPath = Join-Path $InstallHome 'artex.log'
$pgData = Join-Path $dataDir 'pgdata'
$pgLog = Join-Path $InstallHome 'postgres.log'
if ($Bundle -eq 'lite' -and -not $DbDsn -and -not (Test-Path -LiteralPath $configPath)) {
    throw '极简版不含内置数据库，请设置 ARTEX_PG_DSN 或保留 config.json；零依赖部署请使用默认完整版'
}

New-Item -ItemType Directory -Path $InstallHome -Force | Out-Null
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("artex-install-" + [Guid]::NewGuid().ToString('N'))

function Save-RemoteFile([string]$Uri, [string]$OutFile) {
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        try {
            Invoke-WebRequest -UseBasicParsing -Uri $Uri -OutFile $OutFile -TimeoutSec 1800
            return
        } catch {
            if ($attempt -eq 4) { throw }
            Start-Sleep -Seconds 2
        }
    }
}
function Write-Utf8NoBom([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}
function Restrict-File([string]$Path) {
    try {
        & icacls.exe $Path /inheritance:r /grant:r "${env:USERNAME}:(F)" | Out-Null
        if ($LASTEXITCODE -ne 0) { Write-Warn "无法收紧文件权限，请手动保护：$Path" }
    } catch { Write-Warn "无法收紧文件权限，请手动保护：$Path" }
}
function Stop-TreeProcess([string]$ExePath) {
    Get-Process -Name 'artex' -ErrorAction SilentlyContinue | ForEach-Object {
        try { if ($_.Path -and ($_.Path -ieq $ExePath)) { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } } catch { Write-Warn "停止旧进程失败：$($_.Exception.Message)" }
    }
}
function Get-RandomHex([int]$Bytes) {
    $buffer = New-Object byte[] $Bytes
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    ($buffer | ForEach-Object { $_.ToString('x2') }) -join ''
}
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$([IO.Path]::GetFileName($Exe)) 执行失败（退出码 $LASTEXITCODE）" }
}

try {
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    Write-Info "下载 ARTEX-Pro $Version $Bundle 版（windows/$arch）"
    Save-RemoteFile "$downloadBase/$asset" (Join-Path $tmp $asset)
    Save-RemoteFile "$downloadBase/SHA256SUMS" (Join-Path $tmp 'SHA256SUMS')
    $sums = Get-Content -LiteralPath (Join-Path $tmp 'SHA256SUMS') -Encoding ASCII
    $pattern = '^\s*([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($asset) + '\s*$'
    $line = $sums | Where-Object { $_ -match $pattern } | Select-Object -First 1
    if (-not $line -or ($line -notmatch $pattern)) { throw "SHA256SUMS 中未找到 $asset 的校验值" }
    $expected = $Matches[1].ToLowerInvariant()
    $actual = (Get-FileHash -LiteralPath (Join-Path $tmp $asset) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "SHA-256 校验失败：$asset" }
    Write-Ok 'SHA-256 校验通过'

    $extract = Join-Path $tmp 'extract'
    Expand-Archive -LiteralPath (Join-Path $tmp $asset) -DestinationPath $extract -Force
    $root = Join-Path $extract 'artex'
    if (-not (Test-Path -LiteralPath (Join-Path $root 'artex.exe'))) { throw '安装包结构异常：缺少 artex.exe' }

    # 停止旧服务及便携 PostgreSQL，确保可安全替换 app 目录。
    Stop-TreeProcess (Join-Path $app 'artex.exe')
    $oldPgCtl = Join-Path $app 'tools\postgres\bin\pg_ctl.exe'
    if ((Test-Path -LiteralPath (Join-Path $pgData 'PG_VERSION')) -and (Test-Path -LiteralPath $oldPgCtl)) {
        & $oldPgCtl -D $pgData stop -m fast -w -t 30 | Out-Null
    }
    if (Get-Process -Name 'postgres' -ErrorAction SilentlyContinue) {
        Get-CimInstance Win32_Process -Filter "Name='postgres.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -and $_.ExecutablePath.StartsWith($app, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    }

    $newApp = Join-Path $InstallHome '.app.new'
    $oldApp = Join-Path $InstallHome '.app.old'
    if (Test-Path -LiteralPath $newApp) { Remove-Item -LiteralPath $newApp -Recurse -Force }
    if (Test-Path -LiteralPath $oldApp) { Remove-Item -LiteralPath $oldApp -Recurse -Force }
    Move-Item -LiteralPath $root -Destination $newApp
    if (Test-Path -LiteralPath $app) { Move-Item -LiteralPath $app -Destination $oldApp }
    try {
        Move-Item -LiteralPath $newApp -Destination $app
    } catch {
        if ((Test-Path -LiteralPath $oldApp) -and -not (Test-Path -LiteralPath $app)) { Move-Item -LiteralPath $oldApp -Destination $app }
        throw "安装新版本失败：$($_.Exception.Message)"
    }
    if (Test-Path -LiteralPath $oldApp) { Remove-Item -LiteralPath $oldApp -Recurse -Force }
    Write-Ok "程序已安装到 $app"

    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    $envLines = @(
        '@echo off',
        "set `"ARTEX_DB_PORT=$DbPort`"",
        "set `"ARTEX_BIND=$BindAddr`"",
        "set `"ARTEX_HTTP_PORT=$HttpPort`"",
        "set `"ARTEX_PROXY_PORT=$ProxyPort`""
    )
    if ($DbDsn) { $envLines += "set `"ARTEX_PG_DSN=$DbDsn`"" }
    if ($Bundle -eq 'full' -and (Test-Path -LiteralPath (Join-Path $app 'tools\zap\zap.bat'))) {
        $envLines += 'set "ARTEX_ZAP_ENABLED=true"'
        $envLines += "set `"ARTEX_ZAP_PATH=$(Join-Path $app 'tools\zap\zap.bat')`""
    } else {
        $envLines += 'set "ARTEX_ZAP_ENABLED=false"'
    }
    Write-Utf8NoBom $envFile (($envLines -join "`r`n") + "`r`n")
    Restrict-File $envFile
    Write-Utf8NoBom (Join-Path $InstallHome '.version') "$Version`r`n"

    $pgBin = Join-Path $app 'tools\postgres\bin'
    $env:Path = "$pgBin;$env:Path"
    if ($DbDsn) {
        Write-Info '使用 ARTEX_PG_DSN 指定的外部 PostgreSQL'
    } elseif (Test-Path -LiteralPath $configPath) {
        Write-Info "保留已有数据库配置 $configPath"
    } else {
        $initdb = Join-Path $pgBin 'initdb.exe'
        $pgCtl = Join-Path $pgBin 'pg_ctl.exe'
        $pgIsReady = Join-Path $pgBin 'pg_isready.exe'
        if (-not (Test-Path -LiteralPath $initdb) -or -not (Test-Path -LiteralPath $pgCtl)) { throw '完整版缺少内置 PostgreSQL 二进制' }
        $password = $null
        $passwordFile = Join-Path $tmp 'pgpass.txt'
        if (-not (Test-Path -LiteralPath (Join-Path $pgData 'PG_VERSION'))) {
            if ((Test-Path -LiteralPath $pgData) -and (Get-ChildItem -LiteralPath $pgData -Force -ErrorAction SilentlyContinue | Select-Object -First 1)) {
                throw "检测到非空但未初始化的 $pgData；请备份后清理，或复用已有 config.json/PG_DSN"
            }
            New-Item -ItemType Directory -Path $pgData -Force | Out-Null
            $password = Get-RandomHex 24
            Write-Utf8NoBom $passwordFile ($password + "`r`n")
            Restrict-File $passwordFile
            Write-Info '初始化本地 PostgreSQL 数据目录（首次运行，约 10-30 秒）'
            Invoke-Native $initdb @('-D', $pgData, '-U', 'artex', '--auth-host=scram-sha-256', '--auth-local=trust', '--encoding=UTF8', '--locale=C', "--pwfile=$passwordFile") | Out-Null
            Remove-Item -LiteralPath $passwordFile -Force -ErrorAction SilentlyContinue
            $configObj = [ordered]@{ database = [ordered]@{ host = '127.0.0.1'; port = [int]$DbPort; user = 'artex'; password = $password; dbname = 'artex'; sslmode = 'disable' } }
            Write-Utf8NoBom $configPath ($configObj | ConvertTo-Json -Depth 5)
            Restrict-File $configPath
            Write-Ok "已生成本地数据库配置 $configPath（请勿公开此文件）"
        }
        & $pgCtl -D $pgData status | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Info "启动内置 PostgreSQL（127.0.0.1:$DbPort）"
            # 独立启动 pg_ctl：数据库后台进程会继承管道句柄，重定向输出会让安装器一直等不到 EOF。
            $startProc = Start-Process -FilePath $pgCtl -ArgumentList @(
                'start', '-D', "`"$pgData`"", '-l', "`"$pgLog`"",
                '-o', "`"-h 127.0.0.1 -p $DbPort`"", '-w', '-t', '60'
            ) -WindowStyle Hidden -PassThru
            if (-not $startProc.WaitForExit(70000)) {
                throw "启动内置 PostgreSQL 超时；查看 $pgLog"
            }
            if ($startProc.ExitCode -ne 0) {
                throw "启动内置 PostgreSQL 失败（退出码 $($startProc.ExitCode)）；查看 $pgLog"
            }
        }
        $readyDb = $false
        for ($n = 0; $n -lt 30; $n++) {
            if (Test-Path -LiteralPath $pgIsReady) {
                & $pgIsReady -h 127.0.0.1 -p $DbPort -U artex -d artex | Out-Null
                if ($LASTEXITCODE -eq 0) { $readyDb = $true; break }
            } else {
                # 精简 Windows 便携包不附带 pg_isready.exe，退回到本地端口就绪探测。
                $client = New-Object System.Net.Sockets.TcpClient
                try {
                    $client.Connect('127.0.0.1', [int]$DbPort)
                    $readyDb = $client.Connected
                } catch [System.Net.Sockets.SocketException] {
                    $readyDb = $false
                } finally {
                    $client.Dispose()
                }
                if ($readyDb) { break }
            }
            Start-Sleep -Seconds 1
        }
        if (-not $readyDb) { throw "PostgreSQL 未就绪；查看 $pgLog" }
        Write-Ok "内置 PostgreSQL 已就绪（数据库 artex，仅监听 127.0.0.1:$DbPort）"
    }

    $startBat = Join-Path $app 'start.bat'
    if (-not (Test-Path -LiteralPath $startBat)) { throw '安装包缺少 start.bat' }

    if ($NoAutostart -or $NoStart) {
        Write-Info '按参数跳过注册开机自启'
    } else {
        $taskName = 'ARTEX-Pro'
        $tr = "cmd.exe /d /c `"`"$startBat`"`""
        & schtasks.exe /Create /TN $taskName /TR $tr /SC ONLOGON /RL LIMITED /F | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warn '计划任务注册失败，改用当前用户启动文件夹实现登录自启'
            $startup = [Environment]::GetFolderPath('Startup')
            if ($startup) {
                New-Item -ItemType Directory -Path $startup -Force | Out-Null
                Write-Utf8NoBom (Join-Path $startup 'ARTEX-Pro.cmd') "@echo off`r`nstart `"ARTEX-Pro`" /min cmd.exe /d /c `"`"$startBat`"`"`r`n"
            }
        } else { Write-Ok '已注册登录自启动任务 ARTEX-Pro' }
    }

    $shell = New-Object -ComObject WScript.Shell
    foreach ($folder in @([Environment]::GetFolderPath('Desktop'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs'))) {
        try {
            if ($folder -and (Test-Path -LiteralPath $folder)) {
                $shortcut = $shell.CreateShortcut((Join-Path $folder 'ARTEX-Pro.lnk'))
                $shortcut.TargetPath = $startBat
                $shortcut.WorkingDirectory = $app
                $shortcut.WindowStyle = 7
                $shortcut.Description = 'ARTEX-Pro 安全测试平台'
                $shortcut.Save()
            }
        } catch { Write-Warn "创建快捷方式失败（$folder）：$($_.Exception.Message)" }
    }

    if ($NoStart) {
        Write-Ok '安装与配置完成（未启动）'
        Write-Host "手动启动：$startBat"
        exit 0
    }
    if ($Foreground) {
        Write-Info '前台启动 ARTEX-Pro（Ctrl-C 停止）'
        & $startBat
        exit $LASTEXITCODE
    }

    Write-Info '启动 ARTEX-Pro'
    Start-Process -FilePath 'cmd.exe' -ArgumentList '/d', '/c', "`"$startBat`"" -WindowStyle Hidden
    $healthHost = if ($BindAddr -in @('0.0.0.0', '::')) { '127.0.0.1' } else { $BindAddr }
    $healthy = $false
    for ($n = 0; $n -lt 120; $n++) {
        try {
            $health = Invoke-RestMethod -UseBasicParsing -Uri "http://${healthHost}:$HttpPort/api/health" -TimeoutSec 3
            if ($health -and $health.ok) { $healthy = $true; break }
        } catch { Start-Sleep -Seconds 1 }
    }
    if (-not $healthy) {
        Write-Warn '健康检查失败；最近 ARTEX 日志：'
        if (Test-Path -LiteralPath $logPath) { Get-Content -LiteralPath $logPath -Tail 50 -ErrorAction SilentlyContinue | Out-Host }
        if (Test-Path -LiteralPath $pgLog) { Write-Warn 'PostgreSQL 日志：'; Get-Content -LiteralPath $pgLog -Tail 30 -ErrorAction SilentlyContinue | Out-Host }
        throw 'ARTEX-Pro 未能在预期时间内启动'
    }

    Write-Ok "ARTEX-Pro $Version $Bundle 版已启动"
    Write-Host "  初始化管理员：http://127.0.0.1:$HttpPort/setup"
    Write-Host "  访问地址：    http://127.0.0.1:$HttpPort"
    Write-Host "  安装目录：    $InstallHome"
    Write-Host "  重启命令：    $startBat"
    Write-Host "  日志文件：    $logPath"
    if ($Bundle -eq 'full') { Write-Host '  已内置：      ZAP + JRE + MCP、sqlmap、ffuf、nuclei、PostgreSQL' }
} finally {
    if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
}
