# 官方插件

这里是 `com.mitmora.*` 官方插件的源码。`crates/mitmora-runtime/tests/official_plugins.rs` 在真实的 QuickJS 运行时里测试它们。发布时用 `mitmora plugin pack <目录> <安装包>` 打包，放进 [官方插件仓库](https://github.com/nomukii/Mitmora-Plugins) 并登记到 `index.json`。应用只在版本号变大时提示更新，所以改动插件时要同时升 `plugin.json` 里的版本号，否则用户收不到。

| 插件 | 作用 | 用到的扩展 |
| --- | --- | --- |
| [Token Decoder](token-decoder) | 找出流量里的 JWT 和 Basic 凭据，显示头部、声明和过期时间，密码只显示长度 | 详情标签页、动作 |
| [GraphQL](graphql) | 在流量表显示操作名称并按名称筛选，在详情中查看查询、变量、响应数据和错误 | 流量列、列筛选、详情标签页、内容视图 |
| [Redacted HAR Export](redact-export) | 选定范围，在后台生成脱敏预览后保存 HAR；也提供 MCP 工具 `redact_har` | 工具页、动作、表单、后台任务、MCP 工具 |
| [Streams & LLM Viewer](sse-viewer) | 边接收边查看 SSE 和 NDJSON 的包体前缀，解析回复文本、工具调用和 token 用量 | 内容视图、实时详情标签页 |
| [Flow Comparison](flow-compare) | 对比所选 HTTP 流量的状态、耗时和响应大小，可打开原始流量并应用筛选 | 工具页、动作、表单、行操作、插件设置 |
| [Code & Collection Export](code-export) | 在「复制为…」中把请求生成 axios、httpx、Go、Java、Kotlin、C#、Rust、PHP、Swift、PowerShell、HTTPie 代码；把所选流量导出为 Postman v2.1、Insomnia 或 `.http` 集合 | 代码生成器、导出器 |
| [CORS Unblocker](cors-unblock) | 本地前端联调时放行跨域：直接应答允许来源的 CORS 预检，给响应补上允许头；可限定接口域名，可选移除 CSP 等隔离头、禁用缓存；工具栏一键开关 | 流量钩子、插件设置、动作 |
| [Mock & Fault Lab](mock-lab) | 用 JSON 规则在请求到达服务器前直接应答：前 N 次失败（测重试）、按调用次数依次返回（翻页）、把查询参数和请求头填进响应；工具页显示每条规则的命中次数 | 流量钩子、工具页、插件设置、动作 |
| [OpenAPI & Type Generator](openapi) | 从所选流量推断路径参数（`/users/42` → `/users/{userId}`）、查询参数和 JSON 结构，导出 OpenAPI 3.1、TypeScript 类型或 JSON Schema，不写入抓到的数值，像数据的路径段和字段名（编号、日期、邮箱、令牌）会归为参数或映射；也提供 MCP 工具 `infer_openapi` | 导出器、MCP 工具 |
| [Secret & Security Scanner](secret-scanner) | 找出 AK/SK、各家 API Key、私钥、URL 中的密码和令牌、手机号、身份证号，检查 Cookie 标志、CORS、HSTS 和明文 HTTP 凭据；数值打码；`~ext secret` 筛选，MCP 工具 `scan_secrets` | 详情标签页、工具页、后台任务、自定义筛选、插件设置、MCP 工具 |
| [Protobuf & Binary Decoder](proto-decode) | 无需 .proto 把 Protobuf、gRPC、gRPC-Web（含 text）、MessagePack、CBOR 显示为 JSON，`~b` 可搜索；可按字段号命名字段；只解码不超过 256 KiB 的正文 | 正文解码器、插件设置 |
| [Import from Other Tools](importers) | 导入 Fiddler `.saz`、Charles `.chlsj`、Postman / Insomnia 集合和 `.http` 文件，单个文件最大 2 MiB | 导入器 |
| [MCP & JSON-RPC Inspector](rpc-inspector) | 流量表显示 JSON-RPC 方法或大模型名称；详情解读 MCP 的 initialize、tools、resources、prompts 调用，以及 OpenAI、Anthropic、Gemini、DeepSeek、Ollama 的 token 用量、推理内容和工具调用；`~ext mcp` 筛选 | 流量列、实时详情标签页、自定义筛选 |
| [Endpoint Profiler](endpoint-profiler) | 按接口模板统计调用次数、错误率、P50/P95/P99/最大耗时和大小，标出 1 秒内重复 3 次以上的请求；MCP 工具 `endpoint_stats` | 工具页、动作、MCP 工具 |
| [Auth Flow Tracer](auth-tracer) | 把 OAuth 2.0 / OIDC 授权、回调、换取和刷新令牌，SAML 请求与断言，会话 Cookie、401 质询和新的 Bearer 令牌排成时间线，并提示隐式授权、缺少 PKCE / state 等风险 | 工具页、动作 |
| [Traffic Alerts](alert-notifier) | 对 5xx、失败、缓慢或含关键词的请求标记 🔔 并弹出桌面通知（同一域名 30 秒一次），可把摘要发送到飞书、钉钉、企业微信或 Slack（支持签名） | 事件监听、工具页、插件设置 |
| [AI Triage Prompts](ai-prompts) | MCP 提示词 `triage_errors`、`compare_failure`、`security_review`、`slow_endpoints`、`summarize_session` 和资源 `mitmora://traffic/summary`、`mitmora://traffic/errors`，凭据自动打码 | MCP 提示词、MCP 资源 |
| [Developer Themes](themes) | Catppuccin Mocha / Latte、Tokyo Night、Nord、Dracula、One Dark、Solarized Light 和高对比度深色主题 | 主题 |
| [日本語](locale-ja) · [한국어](locale-ko) · [繁體中文](locale-zh-tw) | 完整的日语、韩语和繁体中文（台湾）界面翻译 | 语言包 |

Token Decoder、GraphQL、Redacted HAR Export、Streams & LLM Viewer 和 Flow Comparison 需要插件 API 1.1（Mitmora 1.0.2 起），主题包和语言包需要插件 API 1.0，其余插件需要插件 API 1.2（Mitmora 1.3.0 起）。

会修改流量的只有两个：CORS Unblocker 只处理带 `Origin` 头、来源在允许列表内的请求（默认允许本机 `localhost` 和 `127.0.0.1` 上的所有页面，并允许携带凭据）；Mock & Fault Lab 只应答匹配已启用规则的请求，没有规则时不做任何改动。Traffic Alerts 只能给流量加标记，不能改写流量；发送 Webhook 前需要用户在插件的「已授权的外部主机」中添加目标域名。
