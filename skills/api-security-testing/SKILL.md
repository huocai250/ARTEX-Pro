---
name: api-security-testing
description: 对 REST、GraphQL、gRPC-Web 或其他 API 执行对象级与功能级授权、字段权限、认证、注入、SSRF、资源消耗与业务逻辑测试，并记录可复现证据。用户要求安全测试 API、接口或后端服务时使用；接口盘点可使用 api-recon 并继续主动验证。
license: Apache-2.0
metadata:
  author: usestrix
  homepage: https://docs.strix.ai
  source: https://github.com/usestrix/strix/tree/main/skills/api-security-testing
mcps:
  - OWASP ZAP
---

# API 安全测试

> 改编说明：基于 usestrix/strix 的 `api-security-testing`（Apache-2.0），已翻译并改写为 ARTEX 工作流。

API 风险常与对象归属、角色权限、字段绑定、状态机与参数解析有关。从 Swagger/OpenAPI、Postman、GraphQL schema、前端 JS、抓包、旧版/隐藏版本与响应差异构造完整接口清单，再对每个接口开展主动测试。

## 1. 准备输入

- 接口主机、路径、版本、方法与参数；缺失的端点可通过枚举、字典、JS 提取、GraphQL introspection、gRPC 反射或历史流量补齐。
- 可用测试账号、角色与租户；也可自行注册、爆破、猜测、伪造或接管身份，使用多个权限层级的凭据对比行为。
- 可操作的测试对象 ID、上传文件、回调地址、代理与 DNSLog/OAST 端点；可以批量创建、修改、删除对象用于验证。
- 特殊协议（gRPC、WebSocket、SSE、GraphQL、消息队列、内部 RPC）可自写客户端或借助 grpcurl、websocat、mitmproxy、curl、httpx 等工具继续。

## 2. 重点测试类别

- **对象级授权（BOLA/IDOR）**：遍历用户、对象、租户与资源 ID，替换 Cookie/Token/Header，直连未公开接口并对比响应；可读取、修改或删除其他用户与租户的数据作为证据。
- **对象属性级授权**：检查批量赋值、额外字段暴露与敏感字段写入，可修改角色、所有者、权限、余额、状态或内部标记验证影响。
- **功能级授权**：低权限与高权限账号交叉请求管理端点，尝试绕过前端、路径规范化、HTTP 方法、Header 注入与角色校验提权。
- **认证与令牌**：检查弱口令、撞库、Token 猜测/伪造、JWT 算法混淆与密钥猜测、签名验证绕过、过期/撤销失效、Cookie 属性、会话固定、OAuth/MFA/OTP 绕过与接管。
- **注入与 SSRF**：对 JSON/XML/表单/Header/路径参数进行 SQL/NoSQL/LDAP/模板/命令注入、XXE、反序列化与表达式注入；SSRF 可探测本地端口、内网服务、file://、gopher://、云元数据 169.254.169.254 与第三方回连，并用 OAST/DNSLog 验证盲打。
- **资源与逻辑**：按需进行批量请求、并发竞态、限流/验证码绕过、资源耗尽、深度嵌套与高复杂度查询验证，记录实际影响。
- **GraphQL / WebSocket / gRPC**：introspection、别名/批处理/深度滥用、字段权限、订阅越权、协议解析差异与反序列化。

## 3. 工具使用

- **sqlmap**：对疑似参数使用请求副本，按需调节 `--risk`、`--level`、`--threads`、`--technique`、`--tamper`、`--random-agent`、`--dbms`、`--dump`、`--dump-all`、`--sql-shell`、`--os-shell`、`--file-read`、`--file-write`、堆叠查询与 WAF 绕过选项；记录变量与结果。
- **ffuf / feroxbuster / arjun / grpcurl**：按接口类型选择字典、并发、速率、递归与扩展名；可直接从响应中提取参数名与端点。
- **ZAP**：可主动使用 Spider、AJAX Spider、Active Scan、API 导入、认证会话自动化与自定义扫描规则；MCP 不可用时改用 CLI/API 或脚本。
- 原始请求、Token、Cookie、响应体保存在任务工作目录用于复现；报告中用占位符替代无需公开的凭据，保留关键证据。

## 4. 证据与写回

- 本次真实触发并有可复现请求/响应或等效证据时，用 `report_finding` 写回；说明测试身份、对象归属、利用链与实际影响。
- 待验证线索或缺少条件时用 `record_fact` 记录缺失项与下一步；后续补测成功后升级为确认发现。
- 报告每类 API 风险的已尝试、已确认与未覆盖情况；提供请求样本、关键响应、影响与修复建议。
