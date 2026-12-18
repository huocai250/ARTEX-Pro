<h1 align="center">ARTEX-Pro（huocai250 修改版）</h1>

<p align="center">AI 驱动的自主安全测试平台 · Go 后端 + Next.js 内嵌前端 + PostgreSQL</p>

<p align="center">
<a href="https://github.com/huocai250/ARTEX-Pro/releases/latest">下载最新版</a> ·
<a href="https://github.com/huocai250/ARTEX-Pro/releases">全部发布</a> ·
<a href="https://github.com/huocai250/ARTEX-Pro/issues">问题反馈</a> ·
<a href="https://github.com/wpsec/ARTEX-Pro">上游项目</a>
</p>

> 本项目基于 [wpsec/ARTEX-Pro](https://github.com/wpsec/ARTEX-Pro)（其源码继承自 Autumn-27 的原始 ARTEX）继续修改，由 **huocai250** 独立维护，不代表上游官方发行渠道或原作者背书。项目来源与许可证见 [NOTICE.md](NOTICE.md)。请仅在明确授权的资产、靶场和演练环境内使用。

## 一、一键安装：无需 Docker 和基础运行环境

懒人安装器会自动识别系统与 CPU 架构，从 GitHub Release 下载并校验安装包，解压到用户目录，生成随机数据库密码和本地配置，初始化并启动内置服务，最后注册开机自启。无需预先安装 Docker、Go、Node.js、Java、PostgreSQL 或 Python。

支持：Linux x86_64 / aarch64、macOS Intel / Apple Silicon、Windows 10/11 x64（Windows ARM64 通过系统 x64 仿真使用 x64 包）。

### 1. 选择版本

| 包 | 大小 | 适用场景 | 内容 |
| --- | --- | --- | --- |
| `full` 完整版（默认） | 约 500 MB 以上，视平台而定 | 希望直接使用全部能力，不配置基础环境 | ARTEX 主程序、便携 PostgreSQL 16、ZAP 2.17 + MCP + 便携 JRE 17、sqlmap、ffuf、nuclei + nuclei-templates、便携 Python 3 |
| `lite` 极简版 | 约 20 MB 起 | 已有自己的数据库和工具链，只需要 ARTEX 主程序 | 仅 ARTEX 主程序与启动脚本；需要外部 PostgreSQL（`ARTEX_PG_DSN` 或已有配置）以及自行提供 ZAP、Java、Python、sqlmap、ffuf、nuclei 等依赖 |

完整版使用固定版本、带校验的工具归档，避免不同系统工具版本不一致；它仍然需要网络访问 GitHub Release 下载对应平台包，首次安装和启动 ZAP 需要几十秒到数分钟。

### 2. 第三方平台一键命令

**Linux / macOS 终端、VPS、云桌面、GitHub Codespaces、容器终端：**

```bash
curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash
```

指定版本、极简版或安装目录：

```bash
curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash -s -- --version 0.3.21
curl -fsSL https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.sh | bash -s -- --bundle lite --dir "$HOME/artex"
```

**Windows 10/11（PowerShell 5.1 及以上，或 Windows Terminal）：**

```powershell
irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex
```

需要传参数时使用脚本块：

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1))) -Version 0.3.21
```

**Windows 命令提示符（cmd.exe）或第三方一键“运行命令”入口：**

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/huocai250/ARTEX-Pro/main/get.ps1 | iex"
```

也可以下载 [get.cmd](get.cmd) 后双击运行，它会拉取并执行 PowerShell 安装器。PowerShell 安装器支持环境变量 `ARTEX_VERSION`、`ARTEX_BUNDLE=full|lite`、`ARTEX_HOME`、`ARTEX_PG_DSN`、`ARTEX_HTTP_PORT`、`ARTEX_PROXY_PORT`、`ARTEX_DB_PORT`、`ARTEX_NO_START=1`、`ARTEX_NO_AUTOSTART=1`、`ARTEX_DOWNLOAD_BASE`。

**Bash 安装器常用参数：**

```text
--version <X.Y.Z[-rc.N]>   指定 Release 版本
--bundle full|lite         完整版或极简版（--full / --lite 亦可）
--dir <路径>               安装目录（默认 ~/.artex-pro）
--http-port <端口>         Web/API 端口（默认 8787）
--proxy-port <端口>        流量录制代理端口（默认 8788）
--db-port <端口>           内置 PostgreSQL 端口（默认 15432）
--db-dsn <postgres://...>  使用已有 PostgreSQL，不初始化内置数据库
--bind <地址>              HTTP 监听地址（默认 127.0.0.1）
--no-start                 只安装和生成配置，不立即启动
--no-autostart             不注册开机自启（systemd / launchd）
--foreground               前台运行并输出日志
```

对于极简版，使用已有数据库：

```bash
ARTEX_BUNDLE=lite ARTEX_PG_DSN='postgres://artex:pass@127.0.0.1:5432/artex?sslmode=disable' bash get.sh
```

### 3. 安装后使用

- 默认安装目录：Linux / macOS 为 `~/.artex-pro`，Windows 为 `%LOCALAPPDATA%\ARTEX-Pro`。
- 默认访问地址：`http://127.0.0.1:8787`（仅本机监听）。
- 手动启动 / 重启：Linux / macOS 执行安装目录下的 `app/start.sh`（Linux 优先使用 systemd 时由服务管理）；Windows 执行 `app/start.bat`。
- 首次打开按页面引导创建管理员账号并配置 LLM Provider；未配置 LLM 时后端保持可访问但 Agent 引擎空闲。
- 数据库密码保存在安装目录的 `config.json`，JWT 密钥和 ZAP MCP 密钥由启动程序生成；这些文件仅限当前用户读取，不要提交到仓库或发给他人。
- 完整版会自动为 ZAP 加载 `tools/zap/plugin/mcp-alpha-*.zap` 并生成每次启动独立的 MCP 密钥。若使用极简版，需要自行安装 ZAP 或设置 `ARTEX_ZAP_PATH`；没有 ZAP 时不影响核心 API、代理、任务和报告功能。

## 二、Docker 与源码运行

### 1. Docker Compose

```bash
docker compose -f docker-compose.local.yml up -d --build
```

- 默认 `Dockerfile` 为完整版镜像，包含 ZAP、sqlmap、ffuf、nuclei、Python 和浏览器相关依赖，体积较大。
- 轻量镜像使用 `Dockerfile.lite`：包含 ARTEX、ffuf、nuclei + nuclei-templates、sqlmap，不包含 ZAP/JRE 和 Playwright 浏览器；数据库由 Compose 中的 PostgreSQL 服务提供。

```bash
ARTEX_DOCKERFILE=Dockerfile.lite docker compose -f docker-compose.local.yml up -d --build
```

Docker 镜像构建需要联网拉取基础镜像、Go/Node 依赖和 Linux 工具；如果目标机器无法稳定访问 Docker Hub、apt 或 Go 模块代理，优先使用上面的完整懒人包。

### 2. 源码构建

```bash
go build -o artex ./cmd/artex
./artex
```

前端使用项目内嵌的 Next.js 版本，修改前端后需要先在 `web/` 下执行 `npm ci && npm run build`，再构建后端。更完整的开发、打包、架构和审阅说明位于 [dev_docs/](dev_docs/) 与 [docs/](docs/)。

### 3. 构建懒人包

仓库内提供跨平台打包脚本，由 Release 工作流调用，也可以在 Linux/macOS（Windows 可用 Git Bash）本地执行：

```bash
bash scripts/build_lazy_bundles.sh 0.3.21 <已编译二进制目录> <输出目录>
```

需要预先准备的工具归档由脚本按固定版本和已记录的 SHA-256 校验；脚本会生成 `artex-pro-<版本>-full|lite-<系统>-<架构>.zip|.tar.gz` 以及 `SHA256SUMS`。在自定义网络环境可设置 `LAZY_BUNDLE_CACHE`、`LAZY_BUNDLE_WORK`，并用 `LAZY_BUNDLE_TARGETS` 只构建部分目标，例如 `LAZY_BUNDLE_TARGETS="windows-amd64"`。

## 三、版本与发布规则

- 正式版：**ARTEX-Pro X.Y.Z**，Git tag 为 `vX.Y.Z`，例如 ARTEX-Pro 0.3.21。
- 测试版 / 候选版：**ARTEX-Pro X.Y.Z-rc.N**，Git tag 为 `vX.Y.Z-rc.N`，例如 ARTEX-Pro 0.3.22-rc.1；Release 自动标记为 Pre-release。
- Release 标题、版本文件 `VERSION`、安装器默认版本、安装说明和更新检查保持一致；懒人包文件名使用不带空格和项目名前缀的版本号，例如 `artex-pro-0.3.22-rc.1-full-linux-amd64.tar.gz`。
- 正式版和测试版按版本高低比较，`X.Y.Z` 高于同一主干的 `X.Y.Z-rc.N`；预发布版本不会作为默认稳定版推送。
- 新版本先提交至开发分支验证，正式发布通过 PR 合入 `main` 并打 tag；维护分支为 `main`、`artex-dev`、`artex-native-backup`。发布前执行 Go 测试、前端构建和变更检查，禁止提交密钥、生成的数据库、日志或用户配置。

## 四、主要功能

- 自主任务规划、资产/意图图、任务调度、浏览器与 HTTP 工具、流量录制代理、报告撰写、MCP 集成和模型配置。
- 内置安全工具路径探测与启动：完整版直接支持 ZAP（含 MCP 插件）、sqlmap、ffuf、nuclei 及模板；轻量镜像支持 ffuf、nuclei、sqlmap。
- 可选的 ArtExPot 蜜罐诱饵、凭据与回连追踪、反制防逃逸和报告评估能力（详见 [docs/](docs/) 与 [dev_docs/](dev_docs/)）。
- 自更新检查：仅正式 Release（非 draft / prerelease）会提示普通用户更新，预发布版本只用于测试渠道；更新包校验和数据库备份流程见源码 `internal/selfupdate/` 与 [CHANGELOG.md](CHANGELOG.md)。

## 五、变更记录

当前版本为 **0.3.21**。本版新增全平台懒人安装器、完整版/极简版懒人包及对应 Release 构建流程，补齐 Linux `Dockerfile.lite` 的 nuclei 工具与模板，并修复 Windows 安装器的编码、PostgreSQL 启动等待、批处理换行、ZAP 工作目录等问题。详细变更见 [CHANGELOG.md](CHANGELOG.md)，历史开发计划与实现记录见 [dev_docs/](dev_docs/)。

## 许可证与来源

见 [LICENSE](LICENSE)、[NOTICE.md](NOTICE.md) 和上游仓库说明。再次提醒：请只在有明确授权的目标范围内使用本项目的扫描、测试与自动化能力。
