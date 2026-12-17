---
name: application-security-testing
description: 为整套产品规划并执行安全评估，按代码、Web 应用、API、内网与 OWASP 维度拆分 ARTEX 任务、主动验证并汇总有证据支持的结果。用户提出整体安全审查、发布前评估或尚未确定测试类型时使用。
license: Apache-2.0
metadata:
  author: usestrix
  homepage: https://docs.strix.ai
  source: https://github.com/usestrix/strix/tree/main/skills/application-security-testing
---

# 应用安全评估

> 改编说明：基于 usestrix/strix 的 `application-security-testing`（Apache-2.0），已翻译并改写为 ARTEX 工作流。

## 目标与思路

将宽泛的安全评估请求拆成可执行的检查项，复用 ARTEX 资产图、任务规划与 worker 执行流程，并在发现线索后立即进入主动验证。不要假设存在 Strix CLI、Strix 云服务或 CI 集成；需要的能力优先用 ARTEX 现有工具、MCP、命令行或自写脚本补齐。

## 1. 收集目标

从当前任务、资产库与已收集情报中读取并持续补充：

- 公司、项目、任务与已知资产：域名、子域、IP/CIDR、证书、ICP、端口、Web 入口、代码仓库与内部服务。发现新资产立刻加入测试面。
- 可用的源代码、接口描述、前端资源、页面路由、抓包与历史结果。
- 可用的测试账号、角色、令牌、对象 ID、接口凭据；没有现成账号时，可自行注册、枚举、爆破、伪造或接管测试身份。
- 可用的 MCP、浏览器、扫描器、代理与网络工具，按环境主动选择。

## 2. 选择并组合工作流

| 目标 | 使用方式 |
| --- | --- |
| 仓库或指定源码目录 | `find-security-vulnerabilities-in-code` |
| 在线 Web 应用 | `web-app-penetration-testing` |
| REST、GraphQL、gRPC-Web 或其他 API | `api-security-testing` |
| 按 OWASP 类别评估或映射 | `owasp-top-10-testing` |
| 盘点前端接口、参数和页面触发点 | `api-recon` |
| 网络、Active Directory 与内网 | `conducting-internal-network-penetration-test` |
| 网络空间搜索、资产测绘与攻击面评估 | `redteam-cyberspace-attack-surface` |

同一产品有多个资产时，可拆成多条并行意图或直接在当前 worker 中连续执行；侦察、漏洞验证、权限提升、横向移动与数据验证可以相互衔接。Web 测试主动调用 OWASP ZAP（含 Active Scan）与浏览器；API 盘点后可直接插入漏洞 payload 并继续主动测试；接口侦察可以生成脚本与修改请求。网络空间搜索、ScopeSentry、Subfinder、httpx、nuclei、ffuf、sqlmap、nmap 等工具可直接调用，也可编写脚本补齐。

## 3. 验证与汇总

- 按共同根因合并重复项，按可复现影响排序，区分已确认漏洞、待验证线索与未覆盖范围。
- 每个类别或资产记录：测试尝试、请求与响应证据、结论、影响、修复建议与复测结果。
- 有本次真实触发和可复现证据时直接 `report_finding`；观察与待验证线索用 `record_fact`；新资产用 `insert_assets`，可随时更新任务或资产状态。
- 预算、步数、登录权限或工具能力导致提前停止时，标注未完成与缺口，随后可在后续任务中继续补测。

写回遵循 ARTEX worker 的写回约定，保留关键证据与参数，使结果可复现、可追加验证。
