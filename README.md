<h1 align="center">ARTEX-Pro（huocai250 修改版）</h1>

<p align="center">AI 驱动的自主渗透测试系统 · Go 后端 + Next.js 内嵌前端 + PostgreSQL</p>

<p align="center">
<a href="https://github.com/huocai250/ARTEX-Pro/releases/tag/v0.3.20-huocai.2">下载 v0.3.20-huocai.2</a> ·
<a href="https://github.com/huocai250/ARTEX-Pro/issues">问题反馈</a> ·
<a href="https://github.com/wpsec/ARTEX-Pro">上游项目</a>
</p>

> 本项目是基于 [wpsec/ARTEX-Pro](https://github.com/wpsec/ARTEX-Pro)（其源码继承自 Autumn-27 的原始 ARTEX）继续修改的独立发行版，由 **huocai250** 维护。本仓库不是上游官方发行渠道，也不代表原作者或原项目背书。项目来源与许可证见 [NOTICE.md](NOTICE.md)。

本修改版适合在**明确授权的渗透测试、红队演练、安全教学与自有靶场**中使用。它移除了上游默认的人工审批、操作约束和命令拦截等底层限制，Agent 的工具调用、文件读写、网络访问、任务范围扩展与自动辅助会直接执行；请自行控制访问权限和使用范围。

---

## 一、本修改版包含什么

### 1. 开放的自主执行链

- 移除上游默认的 `guard/intercept` 人工审批门、操作约束注入、任务代理强制校验与命令拦截限制。
- Agent 可自主创建和执行意图、调用 Bash/HTTP/浏览器工具、读写文件、扩展任务资产和范围，并在发现新事实或漏洞后继续规划后续利用链。
- 任务调度、探索图、资产图、流量录制代理、报告、MCP、LLM 配置和人工对话等主体功能保留。

### 2. AI 自动辅助

设置页提供「AI 自动辅助」开关，配置对新一轮规划生效：

| 开关 | 默认 | 内置行为 |
| --- | --- | --- |
| `auto_surface_enabled` 自动攻击面 | 开启 | 对任务已登记资产发送少量低影响 GET（每任务最多 2 轮、每轮最多 5 个 URL、5 秒超时、不跟随跳转、只取最多 2048 字节正文片段）作为规划参考。 |
| `auto_advisor_enabled` 自动参谋 | 开启 | 使用独立模型调用给出最多 4 条验证假设（每任务最多 2 次、冷却约 260 秒、单次 20 秒超时）；仅进入参考上下文，不直接调用工具，不写入漏洞事实。 |
| `auto_chain_enabled` 自动续跳 | 关闭 | 在新漏洞触发器产生时，自动派生最多 3 条继续验证/利用链的意图，并尽量关联来源事实。 |

这些次数与超时是控制模型开销和上下文的内置保护，不是人工审批。详见 [自动辅助说明](docs/2026-12-17-自动辅助.md)。

### 3. 跨平台 Release 与一键安装器

- 预编译 **Linux amd64 / arm64、macOS amd64 / arm64（Intel / Apple Silicon）、Windows amd64** 五个平台的原生程序包，内嵌 Next.js 前端、`skills/` 与启动脚本，运行时不要求安装 Go 或 Node.js。
- 提供 `get.sh`（Linux / macOS）和 `get.ps1` / `get.cmd`（Windows x64）一键安装器：自动查询本仓库最新 Release、下载对应包、用 `SHA256SUMS` 校验、解压并保留数据目录升级；可自动用 Docker 启动本机 PostgreSQL，也可连接已有 PostgreSQL。
- 应用内「设置 → 版本与更新」的检查更新、一键更新与安装器使用同一个固定发布源 **huocai250/ARTEX-Pro**（设置卡片会显示更新源），不读取上游 `wpsec` 仓库；支持识别并比较 `v0.3.20-huocai.N` 修订版本。
- Release 同时发布 `SHA256SUMS` 与 Kali 完整工具包。

### 4. 带完整安全工具链的 Kali 离线部署包

另在 Release 中提供 `artex-pro-kali-oneclick-0.3.20.tar.gz`，适合希望在一个镜像内直接使用 ZAP、sqlmap、ffuf、nuclei 的使用者。它在本地旧运行时镜像之上离线补齐并验证：

| 工具 | 版本 | 位置 / 说明 |
| --- | --- | --- |
| OpenJDK 无头运行时 | 17.0.21.1 | ZAP 运行依赖，随包离线提供 `java17-debs.tar.gz` |
| OWASP ZAP | 2.17.0 | `/opt/zap`，含 MCP Integration 0.5.0 等插件；可通过内置 ZAP MCP 使用 |
| sqlmap | 1.10.11（`1.10.11#stable`） | `/usr/local/bin/sqlmap` |
| ffuf | 2.3.0 | `/usr/local/bin/ffuf` |
| nuclei | 3.11.1 | `/usr/local/bin/nuclei`，随包带官方 nuclei-templates |

离线工具层由 [`Dockerfile.kali`](Dockerfile.kali) 构建，使用 `tools.tar.gz` 与 `java17-debs.tar.gz`（两者已包含在 Kali 一键 tar.gz 中，不放进 Git 仓库）。详细步骤、变量与验证记录见 [Kali 离线工具包部署说明](docs/2026-12-18-Kali离线工具包.md)。

> **原生 Release zip 不含 ZAP、sqlmap、ffuf、nuclei**。需要完整工具链请使用 Kali 完整部署包，或在标准 Dockerfile/自行维护的容器中安装这些可选工具。

---

## 二、安装方式总览

| 系统 / 场景 | 推荐方式 | 需要预先准备 |
| --- | --- | --- |
| Windows 10/11 x64 | `get.ps1` / `get.cmd` 一键安装 | 已启动的 Docker Desktop（自动创建 PostgreSQL 容器），或自备 PostgreSQL 并设置 `ARTEX_PG_DSN` |
| Linux x86_64 / arm64 | `get.sh` 一键安装 | `curl`、`unzip`（或 `python3`）；Docker Engine 或自备 PostgreSQL |
| macOS Intel / Apple Silicon | `get.sh` 一键安装 | `curl`、`unzip`（或 `python3`）；Docker Desktop/Colima 等可用 Docker，或自备 PostgreSQL |
| 已有 PostgreSQL，不想用 Docker | 任一原生一键安装器 + `ARTEX_PG_DSN`，或手动解压 Release | 可访问的 PostgreSQL 数据库与账号 |
| Kali，想开箱使用 ZAP/sqlmap/ffuf/nuclei | Release 中的 `artex-pro-kali-oneclick-0.3.20.tar.gz` | Kali amd64、普通用户 + `sudo`、初始 apt/npm 网络 |
| 二次开发 / 自定义构建 | 按本文「从源码构建」自行编译 | Go 1.26.11+、Node.js 20+、npm、Docker Compose（构建镜像时） |

安装完成后打开 `http://127.0.0.1:8787/setup` 设置管理员密码，再在「LLM 配置」填写模型 API Key。

### 安装器做了什么

`get.sh` / `get.ps1` 执行以下流程：

1. 未指定 `ARTEX_VERSION` 时查询 `huocai250/ARTEX-Pro` 最新 Release，按当前系统与 CPU 架构选择 zip。
2. 下载 zip 与 `SHA256SUMS`，校验文件长度和 SHA-256；不匹配立即中止。
3. 解压到安装目录下的 `app/`，保留已有 `data/` 与 `config.json`；旧 `app/` 先移到临时备份，替换失败时回滚。
4. 如果未设置 `ARTEX_PG_DSN` 且没有已有 `config.json`：检查 Docker，创建仅监听 `127.0.0.1:15432` 的 `postgres:16-alpine` 容器 `artex-pro-pg`，生成随机数据库密码并写入仅当前用户可读的 `config.json`。已有容器由本安装器创建时复用其密码，重复运行不会重新生成密码。
5. 启动原生 `artex`（默认仅监听 `127.0.0.1:8787`，流量录制代理 `127.0.0.1:8788`），轮询 `/api/health`，就绪后打开或提示 `/setup`。

默认安装目录：Linux/macOS 为 `~/.artex-pro`，Windows 为 `%LOCALAPPDATA%\ARTEX-Pro`。

> 安装器使用 Docker 只负责启动 PostgreSQL，并不会安装 Docker 本身。Windows 需要 Docker Desktop；Linux 需要可用的 Docker Engine 且当前用户可运行 `docker`（或 `sudo -n docker`）。没有 Docker 时请使用已有 PostgreSQL。

---

## 三、一键安装

### 1. Linux / macOS

```bash
curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash
```

固定版本、换安装目录或使用其他端口：

```bash
# 以管道方式传环境变量时，把变量放在 bash 前
curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | \
  ARTEX_VERSION=v0.3.20-huocai.2 ARTEX_HOME="$HOME/artex-pro" \
  ARTEX_HTTP_PORT=8787 ARTEX_PROXY_PORT=8788 bash
```

也可以先下载再执行，查看 `--help`：

```bash
curl -fL -o get.sh https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh
bash get.sh --help
bash get.sh --version v0.3.20-huocai.2 --dir "$HOME/artex-pro"
```

支持的命令行参数：`--version`、`--dir`、`--http-port`、`--proxy-port`、`--db-port`、`--db-dsn`、`--no-start`、`--foreground`、`--help`。

### 2. Windows 10/11 x64

**PowerShell 一键脚本**（推荐）：

```powershell
irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex
```

指定版本或端口：

```powershell
$env:ARTEX_VERSION = 'v0.3.20-huocai.2'
$env:ARTEX_HOME = 'D:\Tools\ARTEX-Pro'
$env:ARTEX_HTTP_PORT = '8787'
irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex
```

**命令提示符 / 双击包装脚本**：

```powershell
Invoke-WebRequest -UseBasicParsing `
  https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.cmd -OutFile "$HOME\Downloads\get.cmd"
& "$HOME\Downloads\get.cmd"
```

`get.cmd` 使用系统自带的 Windows PowerShell 下载并执行 `get.ps1`，失败时暂停显示错误。需要在图形界面中自动打开浏览器时使用 `get.ps1`（或先手动访问 `/setup`）。Windows 安装器只接受 PowerShell 语法，不支持 Linux 版位置参数形式。

### 3. 使用已有 PostgreSQL（任一系统）

先准备数据库和账号，再设置 DSN。设置 DSN 后安装器不会创建本地 Docker 数据库，也不会写入包含该库密码的 `config.json`。

Linux / macOS：

```bash
ARTEX_PG_DSN='postgres://artex:你的密码@127.0.0.1:5432/artex?sslmode=disable' \
  bash get.sh --version v0.3.20-huocai.2
```

Windows PowerShell：

```powershell
$env:ARTEX_PG_DSN = 'postgres://artex:你的密码@127.0.0.1:5432/artex?sslmode=disable'
irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex
```

数据库需提前创建且账号有建表、读写权限。连接串中包含密码时请勿写入脚本、命令历史或 Issue。

### 4. 常用环境变量

Linux/macOS 的 `get.sh` 与 Windows 的 `get.ps1` 使用相同的环境变量名（Windows 不支持的环境变量会被忽略）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ARTEX_VERSION` | 最新 Release 标签 | 固定版本，如 `v0.3.20-huocai.2` |
| `ARTEX_HOME` | `~/.artex-pro` / `%LOCALAPPDATA%\ARTEX-Pro` | 安装根目录，含 `app/`、`data/`、`config.json`、`artex.log`、`artex.pid` |
| `ARTEX_BIND` | `127.0.0.1` | HTTP 监听地址；仅本机使用不要改成 `0.0.0.0` |
| `ARTEX_HTTP_PORT` | `8787` | Web/API 端口 |
| `ARTEX_PROXY_PORT` | `8788` | 流量录制代理端口（仅监听 `127.0.0.1`） |
| `ARTEX_DB_PORT` | `15432` | 本地 Docker PostgreSQL 映射端口（仅监听 `127.0.0.1`） |
| `ARTEX_PG_DSN` | 空 | 已有 PostgreSQL 连接串；设置后跳过 Docker 数据库配置 |
| `ARTEX_PG_CONTAINER` | `artex-pro-pg` | 本地数据库容器名 |
| `ARTEX_PG_VOLUME` | `artex-pro-pgdata` | 本地数据库数据卷名 |
| `ARTEX_POSTGRES_IMAGE` | `postgres:16-alpine` | 本地数据库镜像 |
| `ARTEX_NO_START` | `0` | 设为 `1` 只下载安装，不启动服务 |
| `ARTEX_FOREGROUND` | `0` | 设为 `1` 前台运行，便于看日志（Linux/macOS；Windows 也可用） |
| `ARTEX_RESTART` | `0` | 设为 `1` 重装后重启本安装器记录的旧进程；默认只更新文件不重启 |
| `ARTEX_DOWNLOAD_BASE` | GitHub Release 下载地址 | 镜像/内网下载基址；`SHA256SUMS` 也从该地址读取 |
| `ARTEX_REPO_OWNER` / `ARTEX_REPO_NAME` | `huocai250` / `ARTEX-Pro` | 查询最新 Release 时使用的仓库（`get.sh` 支持，`get.ps1` 支持前两项） |

示例：仅安装不启动、装好后手工配置：

```bash
ARTEX_NO_START=1 ARTEX_HOME="$HOME/artex-pro" bash get.sh --version v0.3.20-huocai.2
```

安装后首次运行管理员设置前，健康检查接口 `/api/health` 即可返回 200，不代表已设置管理员密码。

---

## 四、手动安装 Release 二进制

Release 页面：[v0.3.20-huocai.2](https://github.com/huocai250/ARTEX-Pro/releases/tag/v0.3.20-huocai.2)。对应文件：

| 系统 | 架构 | 文件名 |
| --- | --- | --- |
| Linux | x86_64 / amd64 | `artex-0.3.20-huocai.2-linux-amd64.zip` |
| Linux | arm64 / aarch64 | `artex-0.3.20-huocai.2-linux-arm64.zip` |
| macOS | Intel / amd64 | `artex-0.3.20-huocai.2-darwin-amd64.zip` |
| macOS | Apple Silicon / arm64 | `artex-0.3.20-huocai.2-darwin-arm64.zip` |
| Windows | x64 / amd64 | `artex-0.3.20-huocai.2-windows-amd64.zip` |

下载地址格式为 `https://github.com/huocai250/ARTEX-Pro/releases/download/v0.3.20-huocai.2/<文件名>`，同目录 `SHA256SUMS` 提供全部文件的 SHA-256。每个 zip 内有一级同名目录，包含 `artex`（Windows 为 `artex.exe`）、`start.sh` / `start.bat`、`skills/`、`config.example.json` 等。

### 1. 准备 PostgreSQL

原生程序必须连接 PostgreSQL。可以使用：

- 任何可访问的 PostgreSQL 14+（推荐 16）；先在数据库中创建 `artex` 用户与 `artex` 数据库并授权；
- 或只启动一个 PostgreSQL 容器：

```bash
docker run -d --name artex-pro-pg \
  -p 127.0.0.1:15432:5432 \
  -e POSTGRES_USER=artex -e POSTGRES_DB=artex -e POSTGRES_PASSWORD='请替换为随机强密码' \
  -v artex-pro-pgdata:/var/lib/postgresql/data --restart unless-stopped postgres:16-alpine
```

连接串示例：`postgres://artex:密码@127.0.0.1:15432/artex?sslmode=disable`。也可以复制 `config.example.json` 为 `config.json`，删除其中示例 `skill_dir`（或改为实际 `skills/` 路径），并在 `database` 填入相同字段。`ARTEX_PG_DSN` 优先于 `config.json`。含密码的配置和 DSN 不要提交或外发。

### 2. 解压并启动

**Linux x86_64 示例：**

```bash
curl -fLO https://github.com/huocai250/ARTEX-Pro/releases/download/v0.3.20-huocai.2/artex-0.3.20-huocai.2-linux-amd64.zip
unzip artex-0.3.20-huocai.2-linux-amd64.zip
cd artex-0.3.20-huocai.2-linux-amd64
export ARTEX_PG_DSN='postgres://artex:密码@127.0.0.1:15432/artex?sslmode=disable'
./start.sh -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 -data "$PWD/data"
```

**macOS Apple Silicon 示例：** 将上面 zip 换为 `artex-0.3.20-huocai.2-darwin-arm64.zip`，解压后 `cd artex-0.3.20-huocai.2-darwin-arm64`，其余命令相同；Intel Mac 使用 `darwin-amd64`。若 Gatekeeper 阻止首次运行，在「系统设置 → 隐私与安全性」中允许该文件，或从源码自行签名构建。

**Windows x64（PowerShell）：**

```powershell
$tag = 'v0.3.20-huocai.2'
$file = 'artex-0.3.20-huocai.2-windows-amd64.zip'
Invoke-WebRequest -UseBasicParsing "https://github.com/huocai250/ARTEX-Pro/releases/download/$tag/$file" -OutFile $file
Expand-Archive -LiteralPath $file -DestinationPath .
Set-Location '.\artex-0.3.20-huocai.2-windows-amd64'
$env:ARTEX_PG_DSN = 'postgres://artex:密码@127.0.0.1:15432/artex?sslmode=disable'
.\start.bat -addr 127.0.0.1:8787 -proxy 127.0.0.1:8788 -data "$PWD\data"
```

启动后打开 `http://127.0.0.1:8787/setup`。`start.sh` / `start.bat` 会守护进程，后续升级二进制后按页面提示重启；`artex` 自身参数：`-addr` 控制 HTTP 监听，`-proxy` 控制流量录制代理（传空字符串可关闭），`-data` 控制数据目录，默认在程序旁 `data/`。配置查找顺序：环境变量 `ARTEX_CONFIG` → 当前目录 `config.json` → 可执行文件旁 `config.json`。

---

## 五、Kali 完整工具链部署包

需要 ZAP、sqlmap、ffuf、nuclei 的用户可直接从 Release 下载约 380 MB 的完整 tar.gz：

```bash
tag='v0.3.20-huocai.2'
curl -fLO "https://github.com/huocai250/ARTEX-Pro/releases/download/$tag/artex-pro-kali-oneclick-0.3.20.tar.gz"
tar -xzf artex-pro-kali-oneclick-0.3.20.tar.gz
cd artex-pro-kali-oneclick-0.3.20
sudo apt-get update && sudo apt-get install -y curl ca-certificates
bash install-kali.sh
```

（脚本会自行检测并补齐 curl 等基础工具；上面先安装 curl 只是为了下载 tar 包。）脚本会准备 Docker/Compose、Go 与 Node 工具链（或按环境复用离线缓存），构建并启动 `artex-pro-artex-1` 与 `artex-pro-postgres-1`。服务地址 `http://<Kali-IP>:8787`，首次设置 `/setup`。若已有本机旧基础镜像 `ruoji6/artex:latest`，使用 `Dockerfile.kali` 离线添加 Java 17 与 ZAP 2.17 + MCP 0.5.0、sqlmap、ffuf、nuclei 及模板，不重新拉取重型基础镜像；工具层构建无需访问 Debian/GitHub 下载上述组件。详见 [Kali 离线工具包部署说明](docs/2026-12-18-Kali离线工具包.md)。

标准仓库 [`Dockerfile`](Dockerfile) 仍用于从上游多阶段基础镜像构建自带 ZAP、ffuf、sqlmap、wafw00f 的镜像，不包含 nuclei；[`Dockerfile.kali`](Dockerfile.kali) 展示了补齐上述四种工具及其离线依赖的已验证写法。本修改版当前对外的一键安装主路径是上文的原生二进制安装器；完整 Docker 容器部署依赖较大外部镜像，未在本环境重新验证。

---

## 六、从源码构建

需要 Go 1.26.11+、Node.js 20+（推荐 22）、npm、Docker（构建容器镜像时需要）。版本号在根目录 [VERSION](VERSION)，本次修改版发行标签为 `v0.3.20-huocai.2`。

```bash
# 1. 编译前端静态资源并同步给 Go embed
cd web
npm ci
npm run build:static
cd ..
rm -rf server/webui/dist
cp -r web/out server/webui/dist

# 2. 编译当前平台的 Linux/本机原生程序（示例为 linux/amd64；本机 Windows/macOS 开发可直接 go build）
ARTEX_SKIP_FRONTEND=1 ARTEX_BUILD_VERSION=v0.3.20-huocai.2 ./build.sh --target linux/amd64 --no-compress
# 或开发时直接运行（Linux/macOS）：go run ./cmd/artex

# 3. 交叉打包全部 Release zip（Linux 环境）
ARTEX_SKIP_FRONTEND=1 ARTEX_BUILD_VERSION=v0.3.20-huocai.2 ARTEX_COMPRESS=0 ARTEX_PACKAGE=1 ./build.sh --release
```

`build.sh --release` 产出 `dist/artex-<版本>-<系统>-<架构>.zip` 与 `dist/SHA256SUMS`。本次 `v0.3.20-huocai.2` 的五个 zip 在 Kali Linux 上使用 Go 1.26.11 交叉编译生成并逐一确认 ELF/Mach-O/PE 格式与校验值。

如需本地运行测试：

```bash
# 后端（需先准备 ARTEX_PG_DSN 或 config.json）
go run ./cmd/artex

# 前端开发服务器（代理 /api 到后端）
cd web && npm run dev

# 定向测试示例
go test ./agent -run 'TestAutoSurface|TestAutoAdvisor|TestAutoChain' -count=1
```

`.github/workflows/release.yml` 仅保留手动 `workflow_dispatch` 构建二进制与 Release，不再自动向原作者 GHCR 推送镜像。

---

## 七、配置与日常维护

### LLM 配置

首次登录后在「系统设置 → LLM 配置」填写模型 API Key、Base URL、模型等，或通过环境变量/容器 `.env` 设置 `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`、`ARTEX_LLM_PROVIDER`、`ARTEX_LLM_MODEL`、`ARTEX_LLM_BASE_URL`、`ARTEX_LLM_PROXY`。未配置模型时引擎保持 idle，`/api/health` 仍可返回正常。

### 安装目录（一键安装器）

| 路径 | 内容 |
| --- | --- |
| `app/` | 可执行文件、内嵌前端、`skills/`、`start.sh` / `start.bat`；升级时整体替换 |
| `data/` | 任务/工作区数据、`jwt.key` 等，升级保留 |
| `config.json` | 自动生成的本地数据库连接配置，含随机密码，权限 0600（Windows 仅当前用户 ACL），勿提交或公开 |
| `artex.log` / `artex.pid` | 后台启动时的日志与进程号（Linux/macOS 以及 Windows 隐藏启动） |
| `.version` | 已安装 Release 版本 |

重复运行一键安装器默认更新文件但不重启尚在运行的旧进程（避免无提示中断任务）；设置 `ARTEX_RESTART=1` 后重跑会停止本安装器记录的进程并重新启动。Linux/macOS 可用 `kill "$(cat ~/.artex-pro/artex.pid)"` 停止后台进程；Windows 用日志/提示中的 PID 执行 `taskkill /PID <PID> /T /F`。

### 反向代理（HTTPS / 只开放 443）

前端与 API/SSE 由同一个后端端口提供，默认 SSE 同源，无需构建 `NEXT_PUBLIC_SSE_BASE`。SSE 是长连接，反代必须关闭缓冲（Nginx 示例）：

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate ...;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

仅当页面与 SSE 需要不同来源时才在构建期设置 `NEXT_PUBLIC_SSE_BASE`。不要把未加访问控制的管理端口直接暴露到公网；远程使用时建议 SSH 隧道。

### 常见问题

- **安装时提示缺少 Docker / Docker 不可用**：启动 Docker Desktop/Engine，确保当前用户可执行 `docker info`；或改用 `ARTEX_PG_DSN` 指向已有 PostgreSQL。
- **端口被占用**：设置 `ARTEX_HTTP_PORT`、`ARTEX_PROXY_PORT`、`ARTEX_DB_PORT` 为未占用端口后重跑；已有配置时脚本保留原 `config.json`（其中包含 DB 端口），如更改了数据库端口需手工同步配置文件，或换 `ARTEX_PG_CONTAINER`/清理测试容器后初始化。
- **启动后 `/api/health` 200 但页面要求设置**：这是首次使用，访问 `/setup` 创建管理员；LLM 可在登录后配置。
- **原生包找不到 ZAP/sqlmap/ffuf/nuclei**：原生 zip 有意不打包这些可选工具；请使用 Kali 工具链部署包或自行在容器中安装。
- **Windows 脚本无法加载**：确认是 Windows 10/11 x64 与自带 Windows PowerShell；不要用 32 位 PowerShell 在 32 位进程下运行 `get.ps1`。`get.cmd` 会显示失败信息并暂停。
- **macOS Gatekeeper 提示未验证开发者**：本版二进制未做 Apple 公证，按系统提示允许或自行从源码构建并签名。
- **安装器更新后没有重启**：这是默认策略；设置 `ARTEX_RESTART=1` 再运行，或手动停止旧进程后重新运行安装器/启动脚本。
- **应用内检查更新显示上游或无更新**：`v0.3.20-huocai.1` 的更新检查仍有旧发布源且不能比较带 `-huocai.N` 后缀的版本，无法通过旧版自身修复；请重新运行一键安装器升级到包含修复的 `v0.3.20-huocai.2` 或更高版本。修复后检查与下载均指向 `huocai250/ARTEX-Pro`，其中原生安装版本可用页面一键更新；Kali Docker 部署请用新 tar 重建镜像。

---

## 八、系统技术架构

ARTEX-Pro 是 LLM 多 Agent 驱动的自主渗透系统：Go 单体后端（内嵌 Next.js 前端）+ PostgreSQL，Agent 能力由 `norma` SDK 提供。核心是**双图架构**：资产图记录“目标是什么”，探索图记录“思考与推进过程”。

| 层 | 职责 |
| --- | --- |
| 前端 | Next.js 静态导出，`go:embed` 内嵌单二进制；仪表盘、任务、探索链路、覆盖图、流量、会话与设置 |
| server | REST `/api/*`、JWT 鉴权、SSE；Manager 管理任务、引擎与 DB store 生命周期 |
| engine | 每任务一个 plannerLoop + N 个 worker goroutine；意图领取、超时、暂停与 drain |
| agent | goals / planner / worker / mainagent 与自动辅助；ToolSet 暴露资产图、探索图与工具 |
| db | PostgreSQL 双图持久化（pgx）；启动时幂等建表/迁移 |
| 支撑 | 记录型 MITM 代理、DNS/HTTP 补全、MCP、Skills、记忆、漏洞复测、报告 |

- **资产图（全局共享）**：`root_domain / subdomain / ip / service / app / endpoint` 等节点归属公司或任务，跨任务去重。
- **探索图（每任务独立）**：`goal / intent / fact / finding / hint` 节点及 `spawns / derived_from / yields / proves` 等血缘边。
- **锚点相连**：`exploration_anchors(node_id, asset_id)` 关联意图/事实/漏洞与资产，支撑覆盖图与反查。
- **事件驱动闭环**：图变化唤醒 planner 派发意图 → worker 领意图用真实工具执行并写回资产/事实/漏洞 → 写回再次唤醒 planner，直到目标证明或完成。
- **过程级信息交换**：worker 可通过 `search_all_worker_traces`、`list_worker_traces`、`get_worker_trace` 检索其他 work 的执行步骤，不必等观察写成正式事实。
- **共享 todolist**：planner 每次唤醒是新会话，但按任务保存规划待办，使有依赖关系的多步攻击链循序推进。

本修改版在保留上述架构的基础上开放了执行约束并增加自动辅助层，详见 [自动辅助设计](dev_docs/dev/2026-12-17-自动攻击面与自动参谋.md)。原始开源架构来自上游 ARTEX-Pro/ARTEX。

---

## 九、验证状态与已知限制

本地与 Kali 实测范围（2026-12-17 至 2026-12-18）：

- **Linux x64 `get.sh`**：在 Kali 上完成 Release 下载、SHA-256 校验、解压安装、随机生成 `config.json`（0600）、自动启动本地 PostgreSQL 容器、健康检查 `{"ok":true,"service":"artex","version":"0.3.20-huocai.2"}`；已验证二次运行保留配置并启动。
- **Windows x64 `get.ps1`**：在 Windows PowerShell 5.1 解析通过，并在本地 HTTP Release 镜像上实测下载、校验、解压、`ARTEX_NO_START=1` 与外部 DSN 分支；未在自动化环境中启动 Docker Desktop 执行完整数据库容器路径，原生 `artex.exe` 已确认可运行。`get.cmd` 为包装脚本，未做双击交互自动化测试。
- **macOS / Linux arm64 原生包**：已在 Kali 上交叉编译并确认 Mach-O/ELF 目标架构正确并生成校验值；本环境没有 macOS 与 arm64 实机，未执行运行时测试。
- **容器工具链**：`Dockerfile.kali` 在 Kali 上实际构建成功；容器内确认 OpenJDK 17、ZAP 2.17 + MCP 0.5.0、sqlmap、ffuf、nuclei 可运行，ARTEX 启动日志显示发现 17 个 ZAP MCP 工具；曾对本地 `/api/health` 执行 ffuf/sqlmap 冒烟请求。未在无网络干净环境重跑 `install-kali.sh` 的首次联网依赖安装全流程。
- **测试覆盖限制**：Agent 单元测试覆盖自动辅助配额与截断等；未使用真实 LLM 对完整自动渗透任务做端到端基准。完整性能、长期稳定性和全部上游历史回归不在本次发布验证范围。

---

## 十、项目来源、许可与安全使用

- **上游**：[wpsec/ARTEX-Pro](https://github.com/wpsec/ARTEX-Pro)，其源自 Autumn-27 创建的原始 ARTEX；修改版维护者：huocai250。
- **许可**：根目录 [LICENSE](LICENSE) 为 GNU Affero General Public License v3.0（AGPL-3.0）；`web/LICENSE` 保留 MIT 许可及原版权声明，适用范围说明见 [NOTICE.md](NOTICE.md)。第三方工具与许可证信息见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。再分发修改版时请遵守相应许可证并保留原版权与声明。
- **安全使用**：仅对您拥有或已获得明确书面授权的系统与数据执行测试；不得用于未授权入侵、窃取数据、破坏系统或规避法律。用户应对目标范围、工具参数、自动化动作及使用后果自行负责。本修改版弱化了软件内的审批/拦截保护，请将实例部署在可信网络、设置强管理员密码、限制访问并自行做好备份。
- **免责声明**：本项目按“现状（AS IS）”提供，不附带任何明示或默示担保。作者及贡献者不对使用或滥用本软件造成的直接或间接损失、数据丢失、系统损坏或法律后果承担责任。下载、安装或使用即表示您已理解并同意上述说明。
