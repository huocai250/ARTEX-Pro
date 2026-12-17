---
name: owasp-top-10-testing
description: 按 OWASP Top 10:2025 或 OWASP API Security Top 10:2023 组织安全评估与主动测试，并逐类说明 ARTEX 实际测试、证据与覆盖情况。用户要求 OWASP Top 10 评估、分类报告或合规映射时使用。
license: "Apache-2.0; includes OWASP material under CC-BY-3.0 and CC-BY-SA-4.0; see THIRD-PARTY-NOTICES.txt"
metadata:
  author: usestrix
  homepage: https://docs.strix.ai
  source: https://github.com/usestrix/strix/tree/main/skills/owasp-top-10-testing
---

# OWASP Top 10 覆盖评估

> 改编说明：基于 usestrix/strix 的 `owasp-top-10-testing`（Apache-2.0），已翻译并改写为 ARTEX 工作流。

> OWASP 分类来源：[OWASP Top 10:2025](https://top10.owasp.org/2025/)（CC BY 3.0）和 [OWASP API Security Top 10:2023](https://api-security.owasp.org/editions/2023/en/0x10-api-security-risks/)（CC BY-SA 4.0）。本文重排并选择分类名称，改写测试流程以适配 ARTEX；许可和改编说明见 `THIRD-PARTY-NOTICES.txt`。

本 skill 使用来源标注的 OWASP Top 10:2025 与 OWASP API Security Top 10:2023。若用户要求旧版或特定合规版本，直接按该版本分类并在结果中准确标注。OWASP 是风险分类，ARTEX 可用以下方式尽可能完整覆盖每类。

用户只要求将已有发现映射到 OWASP 类别时，使用现有证据整理映射；要求评估时，对 Web、API、代码、内网与供应链工作流调用对应专用 Skill，可并行或交叉组合，主动运行 ZAP、nuclei、sqlmap、自写 PoC 与源码/配置分析并如实记录覆盖。

## OWASP Top 10:2025 分类

| 类别 | 分类名称 |
| --- | --- |
| A01 | Broken Access Control（包含 SSRF） |
| A02 | Security Misconfiguration |
| A03 | Software Supply Chain Failures |
| A04 | Cryptographic Failures |
| A05 | Injection |
| A06 | Insecure Design |
| A07 | Authentication Failures |
| A08 | Software or Data Integrity Failures |
| A09 | Security Logging & Alerting Failures |
| A10 | Mishandling of Exceptional Conditions |

API 专项按 OWASP API Security Top 10:2023 对照 API1 BOLA、API3 Broken Object Property Level Authorization、API5 Broken Function Level Authorization 等类别，并使用 `api-security-testing` 的测试方法。

## 执行与覆盖记录

1. 从目标、资产、身份、测试数据与源码/接口/部署信息出发，为每类制定具体测试意图和工具计划；发现新资产、新身份或新入口时即时扩展。
2. 每类尽量执行主动验证：访问控制遍历与越权、配置错误与默认口令、供应链依赖审计与构建注入检查、加密与令牌分析、各类注入、设计缺陷与状态机滥用、认证与 MFA 绕过、数据完整性与反序列化、日志注入与盲区验证、异常条件与 DoS。
3. 可读取源码、CI/CD、容器、基础设施、依赖、日志与密钥管理材料以覆盖黑盒不可见部分；可运行扫描器、源码分析、依赖扫描、模糊测试、并发/高负载与自定义脚本。
4. 每类记录：是否尝试、工具与命令、证据、确认结果、影响、限制与未评估原因。状态使用“已确认”“有线索待验证”“未发现已确认问题”“未评估”。
5. 满足 ARTEX worker 复现标准的验证结果用 `report_finding` 登记；线索用 `record_fact` 保留并继续验证。

最终摘要先列确认的问题，再列待验证线索与未评估类别，给出复现步骤、证据位置、代码/请求样例、影响与修复建议。
