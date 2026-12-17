---
name: conducting-internal-network-penetration-test
description: 评估内网网络分段、服务暴露和 Active Directory 身份及权限关系，主动验证身份提升、横向移动与可利用路径并记录证据。
---

# 内网与 AD 安全测试

> 改写自 Anthropic-Cybersecurity-Skills 的同名 Skill（上游 v1.0，作者 mahipal），适配 ARTEX 资产、发现和报告流程。

1. 根据任务提供的网络、接入点、身份、域、主机与凭据信息梳理目标，持续补充扫描发现的网段、服务与身份关系。
2. 使用可用的扫描器、Shell、浏览器、代理或 MCP 发现主机、端口与服务，记录版本、访问条件与响应证据；可运行 nmap、masscan、NetExec、Impacket、Responder、rpcclient、ldapsearch、smbclient 等工具。
3. 枚举网络分段、管理面、目录服务、域对象、信任关系、委派与权限。BloodHound 已接入时可查询、上传、写入、修改图数据并计算最短攻击路径；未接入时可安装 NeobloodHound、SharpHound 或 REST API 导入数据，也可用 LDAP、SMB、WinRM、RDP、SSH、Redis、数据库等服务直接枚举。
4. 主动验证服务弱点、凭据复用、Kerberos 利用、AS-REP/Kerberoast、GPP/凭证文件、委派配置、ACL 滥用、会话劫持与权限提升；获取初始立足点后可按需进行横向移动、持久化、凭据收集与域控/管理面接管，记录实际权限变化和环境状态。
5. 记录每一步的目标、命令或工具参数、实际响应、凭据与票据使用、权限变化和影响；本次创建的账号、计划任务、服务或其他持久化与临时资源记录在案，需要时保留用于后续取证。

报告区分服务配置、已验证影响和基于关系图推断的路径，给出复现条件、命令、证据、权限提升链与修复建议。BloodHound 未连接时注明，并继续其他可用内网工具。
