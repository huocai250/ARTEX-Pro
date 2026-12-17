# 项目来源与许可说明

本声明更新于 **2026-12-18**。

## 项目来源

本仓库是 ARTEX 的独立修改版本，基于 [wpsec/ARTEX-Pro](https://github.com/wpsec/ARTEX-Pro) 及其继承的原始 ARTEX 项目源码继续开发。原始 ARTEX 由 Autumn-27 创建。当前仓库由 **huocai250** 独立维护代码、版本和发布；本仓库不是原项目的官方发布渠道，也不代表原作者或原项目背书。

原项目作者、贡献者及第三方的版权、商标和其他权利仍归各自权利人所有。本声明用于说明项目来源和维护关系，不转让或重新声明这些权利。请保留源码中已有的版权与许可声明。

## 许可证

- 仓库根目录的 [LICENSE](LICENSE) 收录 GNU Affero General Public License v3.0（AGPL-3.0）完整条款；README 将其列为本项目的主要许可证。
- [web/LICENSE](web/LICENSE) 另载 MIT License 和 `Copyright (c) 2024 Mohammed Arham Khan` 声明。该文件没有列出具体覆盖文件；仓库初始 Git 提交已包含此文件，但未提供文件级授权清单。第三方工具与发布包补充组件见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
- 本仓库保留该 MIT 文本，不把它扩张解释为适用于整个 `web/` 目录或全仓库；也不对根目录 AGPL-3.0 与该 MIT 文本之间的法律关系作判断。各文件原有版权和许可声明继续保留。

## 修改标记

本仓库在原始 ARTEX 源码基础上持续修改；本声明所列的衍生关系和许可信息于 **2026-12-18** 更新。详细修改记录以仓库的 Git 历史和 [CHANGELOG.md](CHANGELOG.md) 为准。主要修改包括移除底层执行限制、增加自动辅助与跨平台一键安装器，以及在 Kali 部署包中补充 ZAP、sqlmap、ffuf、nuclei 等外部工具。
