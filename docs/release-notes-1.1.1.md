# Mitmora 1.1.1

Mitmora 1.1.1 是跨平台桌面与命令行调试代理（Windows / macOS / Linux）的安全加固与质量修复版本。

## 核心修复与改进

- **安全与健壮性**
  - 修复请求代理自身监听地址引发的自循环与 FD 耗尽问题，立即返回 `502 Bad Gateway`。
  - 加固 HTTP/1 前导空行、TLS ClientHello 空记录/缓冲上限、WebSocket 碎片数与默认 16 MiB 单消息上限，为协议嗅探、SOCKS5 与 TLS 握手补充 30 秒超时。
  - 在编辑入口与 HTTP/1 序列化层拦截头部、方法、路径中的 CR/LF/NUL，防止请求走私。
  - 加固 MCP 权限边界（禁止修改 `validate_inbound_headers`，只读模式纳入剪贴板与通知权限检查）。
- **引擎、过滤与 MCP / CLI**
  - 统一 `FlowStore` 事件发布出口，彻底消除重放与恢复拦截时的事件遗漏；`revert_flow` 保留标记与备注。
  - 全文搜索支持解压 gzip/br/deflate/zstd 响应体并覆盖 WebSocket 消息；流量对比升级为 LCS 行级差异算法。
  - 修复 `reverse:https` 上游证书校验失败返回空回复（改为标准 502）、`stickycookie` 严格遵守 RFC 6265 host-only 隔离。
  - MCP `patch` 严格拒绝未知字段、新增 `set_headers`/`remove_headers` 增量改头、自动按 `Content-Encoding` 重编码正文；`get_flow` 返回 WebSocket 消息。
  - CLI 支持控制台过滤表达式（`mitmora run "~m POST"` / `--set dumper_filter=...`）、`plugin install` 权限确认、`--flow-detail` 0–3 校验、`plugin exec` 未知命令非零退出及 HTTP/2 原因短语显示。
- **桌面端与跨平台**
  - 拦截断点直接编辑后点“放行”立即生效，不再静默丢弃；局域网代理地址仅在非回环监听时展示。
  - 区分用户取消授权与缺少 Polkit 授权代理，给出清晰的本地化提示；支持 Unix 二次启动唤起已有窗口；`mitmora selftest` 信任状态与 `cert status` 保持一致。
  - 优化上游 TLS 失败与响应错误提示、WebSocket 二进制十六进制预览、过滤错误 1-based 位置、TCP 流量行分隔、系统代理开关防跳动、HAR 默认 `.har` 扩展名及 DEB 包元数据与文件选择器后端推荐依赖。

## 下载与安装

| 平台 | 安装方式 |
| --- | --- |
| Windows x64 | 双击便携版 EXE，或通过 Setup EXE、中英文 MSI 安装 |
| macOS Apple Silicon | 打开 DMG，将 Mitmora 拖入「应用程序（Applications）」 |
| Linux x86_64 | 安装 DEB，或为 AppImage 添加执行权限后运行 |

> **macOS 首次打开说明**：当前 macOS 应用使用临时签名，尚未经过 Apple 公证。首次从浏览器下载并打开时，如系统提示“Apple 无法验证 Mitmora 是否包含恶意软件”，请前往 **「系统设置 → 隐私与安全性」**，在底部找到 Mitmora 并点击 **「仍要打开」**；也可在终端执行 `xattr -dr com.apple.quarantine /Applications/Mitmora.app` 后打开。

每个平台均提供独立 CLI 压缩包，下载后可使用 `SHA256SUMS.txt` 校验完整性。
