# 官方插件

这里是 `com.mitmora.*` 官方插件的源码。`crates/mitmora-runtime/tests/official_plugins.rs` 在真实的 QuickJS 运行时里测试它们。发布时用 `mitmora plugin pack <目录> <安装包>` 打包，放进 [官方插件仓库](https://github.com/nomukii/Mitmora-Plugins) 并登记到 `index.json`。

| 插件 | 作用 | 用到的扩展 |
| --- | --- | --- |
| [Token Decoder](token-decoder) | 找出流量里的 JWT 和 Basic 凭据，显示头部、声明和过期时间，密码只显示长度 | 详情标签页、动作 |
| [GraphQL](graphql) | 在流量表显示操作名称并按名称筛选，在详情中查看查询、变量、响应数据和错误 | 流量列、列筛选、详情标签页、内容视图 |
| [Redacted HAR Export](redact-export) | 选定范围，在后台生成脱敏预览后保存 HAR；也提供 MCP 工具 `redact_har` | 工具页、动作、表单、后台任务、MCP 工具 |
| [Streams & LLM Viewer](sse-viewer) | 边接收边查看 SSE 和 NDJSON 的包体前缀，解析回复文本、工具调用和 token 用量 | 内容视图、实时详情标签页 |
| [Flow Comparison](flow-compare) | 对比所选 HTTP 流量的状态、耗时和响应大小，可打开原始流量并应用筛选 | 工具页、动作、表单、行操作、插件设置 |
| [Code & Collection Export](code-export) | 在「复制为…」中把请求生成 axios、httpx、Go、Java、Kotlin、C#、Rust、PHP、Swift、PowerShell、HTTPie 代码；把所选流量导出为 Postman v2.1、Insomnia 或 `.http` 集合 | 代码生成器、导出器 |
| [CORS Unblocker](cors-unblock) | 本地前端联调时放行跨域：直接应答允许来源的 CORS 预检，给响应补上允许头；可限定接口域名，可选移除 CSP 等隔离头、禁用缓存；工具栏一键开关 | 流量钩子、插件设置、动作 |

前五个插件需要插件 API 1.1（Mitmora 1.0.2 起）和 `flows: read` 权限，不会修改流量。Code & Collection Export 需要插件 API 1.2（Mitmora 1.3.0 起），只读流量。CORS Unblocker 需要插件 API 1.2 和 `flows: write` 权限，只处理带 `Origin` 头、来源在允许列表内的请求；默认只允许 `localhost` 和 `127.0.0.1` 页面。
