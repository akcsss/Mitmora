# Mitmora 1.1.2

Mitmora 1.1.2 是一次面向 macOS / Linux / Windows 三平台的全面稳定性、安全性与体验修复版本，汇总了 v1.1.1 全平台实测及全仓库深度代码审查的修复成果。

## 核心修复与改进

- **代理引擎、路由与安全**
  - 流式大请求（超过 16 MiB）在向真实服务器发送任何字节前即完成 `block_list`、`map_remote`、`map_local`、`anticache`、`anticomp`、`stickycookie` 等头阶段规则决策。
  - 拆分 HTTPS 上游代理外层 TLS 与目标服务器 TLS 状态；HTTP/1、HTTP/2 与代理链统一剥离客户端 `Proxy-Connection` 与 `Proxy-Authorization` 逐跳头。
  - 重放请求复用当前上游代理路由与自环保护，并增加 60 秒整体超时；新连接首请求头超时收紧为 15 秒（Keep-Alive 空闲 60 秒）；`stickycookie` 改用 `pretty_host()` 防止跨子域名泄露；响应入站分帧边界在 `response_headers` 钩子前锁定；WebSocket 增加单连接消息条数上限；优化上游 TLS 失败错误描述。
- **CLI、MCP、格式与插件**
  - 修复 `mitmora plugin exec` 扩展点名称错误（`mitmora.cliCommand`）；修复 MCP `update_flow` 编辑拦截请求后 `resume_flow` 放行不生效的问题。
  - MCP `set_option` / `list_options` 接入流量规则选项热更新，并在磁盘 I/O 前按真实语法拦截一切本地文件引用；MCP 补全 `patch` Schema、校验插件工具 `inputSchema`、将插件调用绑定到同一代 `PluginSession`，并在 `Drop` 时彻底回收监听与连接任务。
  - CLI 启动 WireGuard 模式自动打印客户端配置并尊重 `--listen` 绑定地址；优化 `plugin list` 列对齐、`--plugin` 开发目录优先覆盖已安装插件、清理 `--help` 中的内部编号。
  - 截断正文（`Body::Truncated`）经 HAR 与 `.mitm` 导出导入往返后保持截断状态，防止误当完整请求重放；加固官方脱敏 HAR 插件（二进制请求体、`queryString`、`Cookie`/`Set-Cookie`、`_webSocketMessages` 及注释）；限制脚本 `mitmora.flows.har()` 宿主侧 16 MiB 预算。
- **存储、跨平台集成与桌面端 UI**
  - `FlowStore` 引入乐观并发 CAS 重试并分离运行时终态更新与用户撤销快照；删除/清空/停止模式同步终止拦截等待与残留运行态；放行/重放边界统一物化磁盘溢出正文；HAR 导出改用唯一临时文件且单次读盘。
  - Linux `root` 下直接支持 `mitmora cert install`/`uninstall`（不再强依赖 `pkexec`）；macOS 取消系统代理授权统一识别为用户取消；Linux/macOS 无默认网关时仍能发现局域网 IPv4；加固 Windows 系统代理部分写入恢复、多监听器精准恢复及 WireGuard 密钥权限；修复 `selftest` 证书信任显示矛盾。
  - 桌面端修复后台大正文加载期间切换 Flow 的草稿错位风险、严格校验编辑状态码/请求头、为卸载证书增加二次确认、窗口获焦自动刷新证书与代理状态、URL 与域名列表保留非默认端口、修正 HAR HTTP-only 导出计数、Toast 移至右下角并统一取消授权中性提示、完善中英文国际化与静态键校验测试，更新三平台使用指南与 DEB `Maintainer` 邮箱。

## 下载与安装

| 平台 | 安装方式 |
| --- | --- |
| Windows x64 | 双击便携版 EXE，或通过 Setup EXE、中英文 MSI 安装 |
| macOS Apple Silicon | 打开 DMG，将 Mitmora 拖入「应用程序（Applications）」 |
| Linux x86_64 | 安装 DEB，或为 AppImage 添加执行权限后运行 |

> **macOS 首次打开说明**：当前 macOS 应用使用临时签名，尚未经过 Apple 公证。首次从浏览器下载并打开时，如系统提示“Apple 无法验证 Mitmora 是否包含恶意软件”，请前往 **「系统设置 → 隐私与安全性」**，在底部找到 Mitmora 并点击 **「仍要打开」**；也可在终端执行 `xattr -dr com.apple.quarantine /Applications/Mitmora.app` 后打开。

每个平台均提供独立 CLI 压缩包，下载后可使用 `SHA256SUMS.txt` 校验完整性。
