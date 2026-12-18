# ARTEX-Pro 修改版一键安装器：Windows 10/11 x64 原生二进制 + Docker PostgreSQL。
# 用法：irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex
# 可通过 ARTEX_* 环境变量覆盖配置，详见 README.md。
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    Write-Verbose "无法显式启用 TLS 1.2：$($_.Exception.Message)"
}

$RepoOwner = if ($env:ARTEX_REPO_OWNER) { $env:ARTEX_REPO_OWNER } else { 'huocai250' }
$RepoName = if ($env:ARTEX_REPO_NAME) { $env:ARTEX_REPO_NAME } else { 'ARTEX-Pro' }
$Version = if ($env:ARTEX_VERSION) { $env:ARTEX_VERSION } else { '' }
$InstallHome = if ($env:ARTEX_HOME) { [IO.Path]::GetFullPath($env:ARTEX_HOME) } else { Join-Path $env:LOCALAPPDATA 'ARTEX-Pro' }
$BindAddr = if ($env:ARTEX_BIND) { $env:ARTEX_BIND } else { '127.0.0.1' }
$HttpPort = if ($env:ARTEX_HTTP_PORT) { $env:ARTEX_HTTP_PORT } else { '8787' }
$ProxyPort = if ($env:ARTEX_PROXY_PORT) { $env:ARTEX_PROXY_PORT } else { '8788' }
$DbPort = if ($env:ARTEX_DB_PORT) { $env:ARTEX_DB_PORT } else { '15432' }
$PgContainer = if ($env:ARTEX_PG_CONTAINER) { $env:ARTEX_PG_CONTAINER } else { 'artex-pro-pg' }
$PgVolume = if ($env:ARTEX_PG_VOLUME) { $env:ARTEX_PG_VOLUME } else { 'artex-pro-pgdata' }
$PgImage = if ($env:ARTEX_POSTGRES_IMAGE) { $env:ARTEX_POSTGRES_IMAGE } else { 'postgres:16-alpine' }
$DbDsn = if ($env:ARTEX_PG_DSN) { $env:ARTEX_PG_DSN } else { '' }
$NoStart = ($env:ARTEX_NO_START -eq '1')
$Foreground = ($env:ARTEX_FOREGROUND -eq '1')

function Write-Info([string]$Message) { Write-Host "[*] $Message" -ForegroundColor Cyan }
function Write-Ok([string]$Message) { Write-Host "[+] $Message" -ForegroundColor Green }
function Write-Warn([string]$Message) { Write-Host "[!] $Message" -ForegroundColor Yellow }

if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -notmatch '^(AMD64|x86_64)$') {
    throw '当前 Release 仅支持 Windows x64（amd64）。'
}
foreach ($portText in @($HttpPort, $ProxyPort, $DbPort)) {
    $parsedPort = 0
    if (-not [int]::TryParse($portText, [ref]$parsedPort) -or $parsedPort -lt 1 -or $parsedPort -gt 65535) {
        throw "端口无效：$portText"
    }
}
$HttpPortNum = [int]$HttpPort
$ProxyPortNum = [int]$ProxyPort
$DbPortNum = [int]$DbPort

$LatestUri = "https://api.github.com/repos/$RepoOwner/$RepoName/releases/latest"
if (-not $Version) {
    Write-Info '查询最新 Release'
    try {
        $release = Invoke-RestMethod -Uri $LatestUri -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'artex-pro-installer' } -TimeoutSec 60
    } catch {
        throw "无法查询最新 Release：$($_.Exception.Message)。请检查网络，或设置 ARTEX_VERSION 后重试。"
    }
    $Version = [string]$release.tag_name
    if (-not $Version) { throw '无法解析最新 Release 标签。' }
}
if ($Version -notmatch '^v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$') {
    throw "版本标签 $Version 不符合规则：正式版 X.Y.Z，测试版 X.Y.Z-rc.N（N 为正整数）。"
}
$VersionNumber = $Version.TrimStart('v')
$Asset = "artex-$VersionNumber-windows-amd64.zip"
$DownloadBase = if ($env:ARTEX_DOWNLOAD_BASE) { $env:ARTEX_DOWNLOAD_BASE.TrimEnd('/') } else { "https://github.com/$RepoOwner/$RepoName/releases/download/$Version" }
$ZipUri = "$DownloadBase/$Asset"
$SumsUri = "$DownloadBase/SHA256SUMS"

$TempRoot = Join-Path ([IO.Path]::GetTempPath()) ("artex-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null
try {
    $ZipPath = Join-Path $TempRoot $Asset
    $SumsPath = Join-Path $TempRoot 'SHA256SUMS'
    Write-Info "下载 $Asset"
    Invoke-WebRequest -UseBasicParsing -Uri $ZipUri -OutFile $ZipPath -Headers @{ 'User-Agent' = 'artex-pro-installer' } -TimeoutSec 900
    Invoke-WebRequest -UseBasicParsing -Uri $SumsUri -OutFile $SumsPath -Headers @{ 'User-Agent' = 'artex-pro-installer' } -TimeoutSec 120

    $expected = ''
    foreach ($line in (Get-Content -LiteralPath $SumsPath)) {
        if ($line -match '^([0-9a-fA-F]{64})\s+\*?(.+?)\s*$') {
            if ($Matches[2] -eq $Asset) { $expected = $Matches[1].ToLowerInvariant(); break }
        }
    }
    if (-not $expected) { throw "SHA256SUMS 中未找到 $Asset 的有效校验值。" }
    $actual = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { throw "SHA-256 校验失败：$Asset" }
    Write-Ok 'SHA-256 校验通过'

    $ExtractDir = Join-Path $TempRoot 'extract'
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $ExtractDir -Force
    $PackageDir = Join-Path $ExtractDir "artex-$VersionNumber-windows-amd64"
    if (-not (Test-Path -LiteralPath $PackageDir)) {
        $PackageDir = (Get-ChildItem -LiteralPath $ExtractDir -Directory | Select-Object -First 1).FullName
    }
    if (-not $PackageDir -or -not (Test-Path -LiteralPath (Join-Path $PackageDir 'start.bat')) -or -not (Test-Path -LiteralPath (Join-Path $PackageDir 'artex.exe'))) {
        throw 'Release 压缩包结构异常。'
    }

    New-Item -ItemType Directory -Path $InstallHome -Force | Out-Null
    $AppDir = Join-Path $InstallHome 'app'
    $NewApp = Join-Path $InstallHome '.app.new'
    $OldApp = Join-Path $InstallHome '.app.old'
    foreach ($stale in @($NewApp, $OldApp)) {
        if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Recurse -Force }
    }
    Move-Item -LiteralPath $PackageDir -Destination $NewApp
    if (Test-Path -LiteralPath $AppDir) { Move-Item -LiteralPath $AppDir -Destination $OldApp }
    try {
        Move-Item -LiteralPath $NewApp -Destination $AppDir
    } catch {
        if ((Test-Path -LiteralPath $OldApp) -and (-not (Test-Path -LiteralPath $AppDir))) {
            Move-Item -LiteralPath $OldApp -Destination $AppDir
        }
        throw "安装新版本失败，已尝试恢复旧版本：$($_.Exception.Message)"
    }
    if (Test-Path -LiteralPath $OldApp) { Remove-Item -LiteralPath $OldApp -Recurse -Force }
    Get-ChildItem -LiteralPath $AppDir -Recurse -File | Unblock-File
    Write-Ok "程序已安装到 $AppDir"

    $DataDir = Join-Path $InstallHome 'data'
    $ConfigPath = Join-Path $InstallHome 'config.json'
    $LogPath = Join-Path $InstallHome 'artex.log'
    $PidFile = Join-Path $InstallHome 'artex.pid'
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $InstallHome '.version'), "$Version`n", (New-Object System.Text.UTF8Encoding($false)))

    if (-not $DbDsn -and -not (Test-Path -LiteralPath $ConfigPath)) {
        $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
        if (-not $dockerCmd) {
            throw '未检测到 Docker。请安装并启动 Docker Desktop 后重试，或设置 ARTEX_PG_DSN 使用已有 PostgreSQL。'
        }
        & docker info *> $null
        if ($LASTEXITCODE -ne 0) {
            throw 'Docker 未运行或当前用户无权访问。请启动 Docker Desktop，或设置 ARTEX_PG_DSN 使用已有 PostgreSQL。'
        }

        $existing = & docker container inspect $PgContainer 2>$null
        $containerExists = ($LASTEXITCODE -eq 0)
        $DbPassword = ''
        if ($containerExists) {
            $label = (& docker inspect --format '{{ index .Config.Labels "com.artex-pro.installer" }}' $PgContainer).Trim()
            if ($label -ne '1') {
                throw "容器 $PgContainer 已存在且不是本安装器创建的；请设置 ARTEX_PG_CONTAINER 换名或手动处理。"
            }
            $running = (& docker inspect --format '{{.State.Running}}' $PgContainer).Trim()
            if ($running -ne 'true') {
                & docker start $PgContainer | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "无法启动已有数据库容器 $PgContainer。" }
            }
            foreach ($line in (& docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' $PgContainer)) {
                if ($line -like 'POSTGRES_PASSWORD=*') { $DbPassword = $line.Substring('POSTGRES_PASSWORD='.Length); break }
            }
            if (-not $DbPassword) { throw "无法从已有容器 $PgContainer 读取数据库密码；请恢复 config.json 或手动配置。" }
            Write-Info "复用本地数据库容器 $PgContainer"
        } else {
            $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
            try {
                $bytes = New-Object byte[] 24
                $rng.GetBytes($bytes)
                $DbPassword = -join ($bytes | ForEach-Object { $_.ToString('x2') })
            } finally {
                $rng.Dispose()
            }
            & docker volume create $PgVolume | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "创建数据库卷 $PgVolume 失败。" }
            Write-Info "启动本地 PostgreSQL 容器 $PgContainer（仅监听 127.0.0.1:$DbPort）"
            & docker run -d --name $PgContainer --label 'com.artex-pro.installer=1' --restart unless-stopped `
                -p "127.0.0.1:${DbPort}:5432" `
                -e 'POSTGRES_USER=artex' -e "POSTGRES_PASSWORD=$DbPassword" -e 'POSTGRES_DB=artex' `
                -v "${PgVolume}:/var/lib/postgresql/data" $PgImage | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "启动 PostgreSQL 容器失败（端口 $DbPort 可能被占用，可设置 ARTEX_DB_PORT 更换）。" }
        }

        $DbReady = $false
        for ($i = 0; $i -lt 60; $i++) {
            & docker exec $PgContainer pg_isready -U artex -d artex *> $null
            if ($LASTEXITCODE -eq 0) { $DbReady = $true; break }
            Start-Sleep -Seconds 1
        }
        if (-not $DbReady) { throw "PostgreSQL 未在预期时间内就绪；查看：docker logs $PgContainer" }

        $ConfigObject = [ordered]@{
            database = [ordered]@{
                host = '127.0.0.1'; port = $DbPortNum; user = 'artex'; password = $DbPassword; dbname = 'artex'; sslmode = 'disable'
            }
        }
        $ConfigJson = $ConfigObject | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText($ConfigPath, $ConfigJson, (New-Object System.Text.UTF8Encoding($false)))
        & icacls $ConfigPath /inheritance:r /grant:r "${env:USERNAME}:(F)" *> $null
        if ($LASTEXITCODE -ne 0) { Write-Warn '未能收紧 config.json 的访问权限，请手动限制为仅当前用户可读。' }
        Write-Ok "已生成本地数据库配置 $ConfigPath（请勿公开此文件）"
    } elseif ($DbDsn) {
        Write-Info '使用 ARTEX_PG_DSN 指定的外部 PostgreSQL'
    } else {
        Write-Info "保留已有配置 $ConfigPath"
    }

    if (-not $DbDsn -and (Test-Path -LiteralPath $ConfigPath)) { $env:ARTEX_CONFIG = $ConfigPath }
    $StartBat = Join-Path $AppDir 'start.bat'
    $Manual = "`$env:ARTEX_CONFIG='$ConfigPath'; Set-Location '$AppDir'; .\start.bat -addr '${BindAddr}:${HttpPort}' -proxy '127.0.0.1:${ProxyPort}' -data '$DataDir'"

    if ($NoStart) {
        Write-Ok '安装完成（未启动）'
        Write-Host "手动启动：$Manual"
        return
    }

    if ($Foreground) {
        Write-Info '前台启动 ARTEX-Pro（Ctrl-C 停止）'
        Push-Location $AppDir
        try {
            & $StartBat -addr "${BindAddr}:${HttpPort}" -proxy "127.0.0.1:${ProxyPort}" -data $DataDir
        } finally {
            Pop-Location
        }
        return
    }

    $OldPid = 0
    if (Test-Path -LiteralPath $PidFile) {
        $pidText = (Get-Content -LiteralPath $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        [void][int]::TryParse([string]$pidText, [ref]$OldPid)
    }
    if ($OldPid -gt 0) {
        $oldProc = Get-Process -Id $OldPid -ErrorAction SilentlyContinue
        if ($oldProc) {
            if ($env:ARTEX_RESTART -eq '1') {
                Write-Info "停止旧进程树 $OldPid"
                & taskkill /PID $OldPid /T /F *> $null
            } else {
                Write-Warn "检测到已由本安装器启动的进程 PID $OldPid 仍在运行；本次仅更新文件、不重复启动。"
                Write-Warn '设置 ARTEX_RESTART=1 后重跑可重启，或手动停止后重新运行 start.bat。'
                return
            }
        }
    }

    Write-Info '后台启动 ARTEX-Pro'
    $CmdLine = '/d /c ""{0}" -addr {1}:{2} -proxy 127.0.0.1:{3} -data "{4}" >> "{5}" 2>&1"' -f $StartBat, $BindAddr, $HttpPort, $ProxyPort, $DataDir, $LogPath
    $Launcher = Start-Process -FilePath $env:ComSpec -ArgumentList $CmdLine -WorkingDirectory $AppDir -WindowStyle Hidden -PassThru
    [IO.File]::WriteAllText($PidFile, "$($Launcher.Id)`n", (New-Object System.Text.UTF8Encoding($false)))

    $HealthUrl = "http://127.0.0.1:$HttpPort/api/health"
    $Ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Uri $HealthUrl -TimeoutSec 2
            if ($resp.StatusCode -eq 200) { $Ready = $true; break }
        } catch {
            $pollError = $_.Exception.Message
            if ($pollError) { Write-Verbose "等待健康检查：$pollError" }
        }
        Start-Sleep -Seconds 1
    }
    if (-not $Ready) {
        & taskkill /PID $Launcher.Id /T /F *> $null
        if (Test-Path -LiteralPath $LogPath) {
            Write-Warn '健康检查失败；最近日志：'
            Get-Content -LiteralPath $LogPath -Tail 40 | Write-Host
        }
        throw 'ARTEX-Pro 未能启动，请检查日志（常见原因：端口被占用或模型/数据库配置问题）。'
    }

    Write-Ok "ARTEX-Pro $Version 已启动"
    Write-Host "  初始化管理员：http://127.0.0.1:$HttpPort/setup"
    Write-Host "  访问地址：    http://127.0.0.1:$HttpPort"
    Write-Host "  安装目录：    $InstallHome"
    Write-Host "  数据目录：    $DataDir"
    Write-Host "  日志文件：    $LogPath"
    Write-Host "  停止服务：    taskkill /PID $($Launcher.Id) /T /F"
    Write-Warn '原生二进制包不含 ZAP、sqlmap、ffuf、nuclei；需要这些工具请另行安装或使用容器环境。'
    try {
        Start-Process "http://127.0.0.1:$HttpPort/setup"
    } catch {
        Write-Warn "未能自动打开浏览器，请手动访问 http://127.0.0.1:$HttpPort/setup"
    }
} finally {
    if (Test-Path -LiteralPath $TempRoot) { Remove-Item -LiteralPath $TempRoot -Recurse -Force }
}
