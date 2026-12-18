# 第三方软件声明

本文件列出 ARTEX 默认镜像及发布包新增的上游组件，以及对应许可证和源码/NOTICE 的位置。`v0.3.21` 继续随 Kali 部署包提供下列 OpenJDK、ZAP、sqlmap、ffuf、nuclei 与模板组件；下文保留原上游镜像的版本与路径说明。

## v0.3.20-huocai.1 发布补充

### OpenJDK 17（无头运行时）

- 上游项目：[openjdk/jdk17u](https://github.com/openjdk/jdk17u)
- 随 Kali 部署包提供版本：`17.0.21.1` 的 Debian/Kali 无头运行时及其依赖（`java17-debs.tar.gz`）
- 上游许可：GPL v2 with the Classpath Exception；许可证及版权信息随 `/usr/share/doc/openjdk-17-jre-headless/` 保留
- 用途：为 OWASP ZAP 提供 Java 运行时；不修改 OpenJDK 源码。

### OWASP ZAP 2.17.0 与 MCP Integration 0.5.0（Kali 离线包）

- 上游项目：[zaproxy/zaproxy](https://github.com/zaproxy/zaproxy)、[zaproxy/zap-extensions](https://github.com/zaproxy/zap-extensions)
- Kali 离线包版本：ZAP `2.17.0`；MCP Integration `0.5.0`，以及其所需 automation/commonlib/network/reports 插件
- 上游许可：Apache License 2.0（各第三方 add-on 的许可证在 `/opt/zap/license/` 或对应插件目录保留）
- 镜像位置：`/opt/zap/`（含 `zap.sh`、`license/`、`plugin/`）；完整或部分文件见 `tools.tar.gz`

### sqlmap

- 上游项目：[sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap)
- 版本：`1.10.11#stable`
- 上游许可：GNU GPL version 2 or later，并遵循上游 LICENSE 的说明与例外
- 镜像位置：`/opt/artex-tools/sqlmap/`、命令 `/usr/local/bin/sqlmap`（离线包 `/opt/artex-tools/bin/sqlmap`）；许可证保留在源码目录内。

### ffuf

- 上游项目：[ffuf/ffuf](https://github.com/ffuf/ffuf)
- 版本：`2.3.0`
- 上游许可：MIT；镜像命令 `/usr/local/bin/ffuf`，离线包 `/opt/artex-tools/bin/ffuf`；许可证保留在工具包/镜像文档目录内。

### nuclei 与 nuclei-templates

- 上游项目：[projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei)、[projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)
- 版本：nuclei `3.11.1`；官方模板随发布包固定快照，内含 `LICENSE.md`
- 上游许可：nuclei 为 MIT；nuclei-templates 为 MIT（以随包 `nuclei-templates/LICENSE.md` 为准）
- 镜像位置：命令 `/usr/local/bin/nuclei`（离线包 `/opt/artex-tools/bin/nuclei`）；模板 `/root/.local/nuclei-templates`，并由 `/opt/artex-tools/nuclei-templates`、`/root/nuclei-templates` 链接引用。
- 模板为社区与 ProjectDiscovery 贡献，使用时请遵守其许可证和各模板适用法律；不保证模板适用于所有目标。

### 其他

- 前端 npm 依赖及 Go 模块依赖保留各自许可证，来源见 `web/package-lock.json` 与 `go.sum`；`web/.npmrc` 仅配置 npmmirror 镜像地址，不含令牌。
- 本仓库及 Kali 部署包不包含任何模型服务商的 API Key、用户 `.env` 或生产数据库密码。

## OWASP ZAP 与 MCP Integration

- 上游项目：[zaproxy/zaproxy](https://github.com/zaproxy/zaproxy)、[zaproxy/zap-extensions](https://github.com/zaproxy/zap-extensions)
- 固定版本：ZAP `2.17.0`、MCP Integration add-on `0.4.0`
- 上游许可：Apache License 2.0
- 镜像内上游发行文件：`/opt/zap/`
- Apache 2.0 许可证全文：`/opt/zap/ApacheLicense-2.0.txt`
- ZAP 2.17.0 上游法律声明：`/opt/zap/LEGALNOTICE.md`

## ffuf

- 上游项目：[ffuf/ffuf](https://github.com/ffuf/ffuf)
- 固定版本：`2.3.0`
- 上游许可：MIT
- 运行文件：`/usr/local/bin/ffuf`
- 许可证全文：`/usr/share/doc/ffuf/copyright`
- 内置小型 Web 路径字典：`/opt/artex/wordlists/web-common.txt`

## Puppeteer Core

- 上游项目：[puppeteer/puppeteer](https://github.com/puppeteer/puppeteer)
- 固定版本：`23.11.1`
- 上游许可：Apache License 2.0
- 包目录：`/usr/lib/node_modules/puppeteer-core/`
- 许可证全文：`/usr/share/doc/puppeteer-core/LICENSE`
- Chromium 复用镜像中 Playwright 已安装的浏览器，不另行下载。

## sqlmap

- 上游项目：[sqlmapproject/sqlmap](https://github.com/sqlmapproject/sqlmap)
- 固定源码提交：`eca9ff2e134f66a69fa64b1715b9cfcf9a1164bc`（运行版本 `1.10.11.9#dev`）
- 上游许可：GNU GPL version 2 or later，含上游 LICENSE 中的说明与例外
- 命令：`/usr/local/bin/sqlmap`
- 未修改的完整源码及许可证：`/opt/sqlmap/`
- ARTEX 仅提供独立命令行程序，不解析或转换其输出。

## wafw00f

- 上游项目：[EnableSecurity/wafw00f](https://github.com/EnableSecurity/wafw00f)
- 固定版本：`2.4.2`
- 上游许可：BSD 3-Clause
- 隔离虚拟环境：`/opt/wafw00f/`
- 命令：`/opt/wafw00f/bin/wafw00f`
- 许可证全文：`/usr/share/doc/wafw00f/copyright`
- ARTEX 通过任务代理调用 wafw00f；运行容器不会联网下载或安装工具。
