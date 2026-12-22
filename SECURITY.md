# 安全策略 / Security Policy

## 支持的版本 / Supported versions

只修复[最新发布的版本](https://github.com/nomukii/Mitmora/releases/latest)。
Only the [latest release](https://github.com/nomukii/Mitmora/releases/latest) receives fixes.

## 报告漏洞 / Reporting a vulnerability

**请不要公开提 issue。** 请通过 GitHub 的私密漏洞报告提交：
[Report a vulnerability](https://github.com/nomukii/Mitmora/security/advisories/new)。

**Please do not open a public issue.** Use GitHub private vulnerability reporting:
[Report a vulnerability](https://github.com/nomukii/Mitmora/security/advisories/new).

请尽量包含：受影响的版本、复现步骤或概念验证、影响评估。我们会在 7 天内确认收到，
修复发布前与你协调披露时间。

Please include the affected version, reproduction steps or a proof of concept, and the impact.
We aim to acknowledge reports within 7 days and will coordinate disclosure with you.

## 范围 / Scope

特别关注 / Of particular interest:

- MCP 服务器的访问控制绕过（令牌、`Host`/`Origin` 校验、DNS 重绑定）
  / Access-control bypasses of the MCP server
- CA 私钥泄露（文件权限、日志、导出）/ Leaks of the CA private key
- 解析网络输入时的崩溃或无界内存分配 / Crashes or unbounded allocation when parsing network input
- 系统代理未能恢复导致的断网 / Failing to restore the system proxy

拦截代理本身会解密用户主动导向它的流量，这是预期行为，不属于漏洞。
Decrypting traffic that a user deliberately routes through the proxy is expected behaviour.
