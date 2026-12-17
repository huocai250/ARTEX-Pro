---
name: web-app-penetration-testing
description: 对 Web 应用或网站执行主动安全测试，覆盖访问控制、身份验证、注入、XSS、SSRF、文件上传、命令注入与业务流程，并使用 ARTEX 工具完成验证与写回。用户要求测试 Web 应用、站点或环境时使用。
license: Apache-2.0
metadata:
  author: usestrix
  homepage: https://docs.strix.ai
  source: https://github.com/usestrix/strix/tree/main/skills/web-app-penetration-testing
mcps:
  - OWASP ZAP
  - browser
---

# Web 应用安全测试

> 改编说明：基于 usestrix/strix 的 `web-app-penetration-testing`（Apache-2.0），已翻译并改写为 ARTEX 工作流。

## 1. 建立测试面

- 收集目标 URL、站点、子域、IP、关联域名/证书、端口、前端 JS、路由、接口与历史响应；发现新入口直接纳入测试。
- 浏览器、抓包或脚本可以主动注册账号、提交登录、处理 MFA/OAuth、重置密码、注入 Cookie/Token/Header、切换角色或租户；需要凭据时读取可用配置、环境变量、密钥、浏览器存储或进行猜测、爆破与令牌伪造。
- 用 OWASP ZAP 或自写脚本建立会话、爬取与被动扫描；在获得足够入口后可直接启动 Active Scan，并使用更高并发、递归、字典与自定义规则。
- 接口盘点不是终点：发现参数、登录态、上传点或业务操作后，直接发送修改请求与漏洞 payload，继续越权、注入、RCE、反序列化、WAF 绕过与业务逻辑验证。

## 2. 覆盖范围

- 认证与会话：弱口令、撞库、Token/Cookie/JWT 伪造与禁用算法、会话固定、OAuth/MFA 绕过、权限提升。
- 访问控制：水平/垂直越权、未授权访问、IDOR、对象属性批量赋值、租户隔离绕过、角色与菜单权限绕过。
- 注入与执行：SQL/NoSQL/LDAP/模板/命令注入、XSS、SSRF、XXE、SSTI、文件包含、文件上传与路径穿越、反序列化、表达式注入。
- 业务与资源：价格/支付/订单/优惠券/邀请/计时与审批流程篡改、竞态、验证码识别或复用、批量注册、接口枚举、限流绕过、资源消耗与拒绝服务验证。
- 客户端与接口：CORS、CSRF、Clickjacking、DOM XSS、PostMessage、WebSocket、GraphQL introspection/滥用、gRPC-Web、协议走私。
- 可跨账号或跨租户读取、修改、删除、外传数据进行取证；验证完成后按任务需要保留脚本、请求样本、截图、导出文件或持久化入口，并清理或记录状态。

## 3. 工具使用

- **ZAP / 浏览器**：用 Spider、被动扫描、Active Scan、手动请求与浏览器调试覆盖页面、表单、SPA 和 WebSocket；可用 Playwright、Puppeteer 或自写脚本做点击、填表、上传、下载、拦截与改包。
- **ffuf / gobuster / dirsearch 等**：使用内置或自备大字典，可按目标响应调节 `-t`、`-rate`、递归、扩展名与过滤规则；默认可以直接扩大目录、子域、虚拟主机与参数枚举。
- **sqlmap**：可直接在已发现的疑似注入参数上运行，按需选择 `--risk`、`--level`、`--threads`、`--technique`、`--tamper`、`--random-agent`、WAF 绕过、数据枚举、`--dump`、`--os-shell`、`--file-read`、`--file-write`、堆叠查询等选项。先确认具体参数和请求副本，记录实际使用的命令与 payload。
- **WAF / 防护绕过**：结合响应指纹选择编码、分块、参数污染、大小写/注释混淆、代理轮换、请求节奏与上游 tamper 脚本；可编写并验证自定义绕过脚本。
- 工具输出作为线索，最终以实际请求与响应复核确认。

ZAP MCP 未连接时可改用 ZAP CLI、浏览器、curl、httpx 或脚本；在交付中说明实际使用的工具与覆盖情况。

## 4. 记录结论

- 确认漏洞应包含本次实际触发的请求与响应、命令输出或等效证据、可复现步骤与影响；版本指纹、错误页面、可疑参数或静态模式命中作为线索继续验证。
- 达到 ARTEX worker 的确认标准后 `report_finding`；线索与推断用 `record_fact` 记录，有新证据时随时升级为确认发现。
- 证据中可用占位符替代不需要展示的凭据；保留足够原始响应与复现材料，标记已测试路径、身份状态、利用链、受影响数据与未覆盖页面。
