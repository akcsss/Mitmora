# 架构

写给要改代码的人：各部分在哪里，哪些规则不能破坏，为什么这样设计。源码注释里的 `docs/ARCHITECTURE.md §N` 指向这里的章节。

## 1. 组成

一个 Cargo workspace，按层排列，上层依赖下层。

| 层 | crate | 职责 |
| --- | --- | --- |
| L6 | `mitmora-desktop`、`mitmora-cli` | 组装配置、启动、托盘、单实例、更新 |
| L5 | `mitmora-ui` | egui 界面：视图模型（`model/`）与绘制（`views/`）分开 |
| L5 | `mitmora-mcp` | 供 AI 客户端使用的 MCP 服务器 |
| L4 | `mitmora-runtime` | 组装引擎、存储、插件，对外提供服务接口 |
| L3 | `mitmora-addons` | 内置改写规则、拦截、重放条件、控制台输出 |
| L3 | `mitmora-plugins` | 插件宿主、QuickJS 沙箱、插件包 |
| L2 | `mitmora-proxy` | 代理引擎：监听、TLS 拦截、HTTP/1、HTTP/2、WebSocket、TCP |
| L2 | `mitmora-store` | 内存中的流量存储 |
| L2 | `mitmora-capture` | WireGuard 与本机进程抓包（mitmproxy_rs 的适配层） |
| L2 | `mitmora-platform` | 系统代理、证书库、单实例、字体、原子写文件 |
| L1 | `mitmora-proto`、`mitmora-tls`、`mitmora-filter`、`mitmora-formats`、`mitmora-contentview`、`mitmora-plugin-api` | 纯逻辑：编解码、证书、过滤表达式、文件格式、正文视图、插件描述 |
| L0 | `mitmora-model` | 流量数据结构 |

`xtask` 与 `tests/`（`mitmora-tests`）在层级之外，只用于开发。官方插件的源码在 `plugins/official`，插件接口的类型声明在 `plugins/sdk/mitmora-plugin.d.ts`。

## 2. 一条流量的路径

```mermaid
sequenceDiagram
  participant C as 客户端
  participant S as 连接任务（mitmora-proxy）
  participant A as Addon 链
  participant U as 上游
  participant St as FlowStore
  participant V as 界面 / MCP
  C->>S: 请求
  S->>A: request_headers、request
  A->>St: 链上最后一个 addon 写入副本
  St-->>V: 变更事件
  S->>U: 转发
  U-->>S: 响应
  S->>A: response_headers、response 或 error
  S-->>C: 响应
```

- 每个客户端连接是一个 tokio 任务，它拥有正在处理的 flow；存储里是副本（`Arc<Flow>`）。
- 事件只是通知。订阅者重新从存储读取，漏掉事件（`Lagged`）时整体重载。
- 请求正文默认收完才转发，与 mitmproxy 一致，所以 gRPC 双向流需要开启流式转发。

## 3. 必须保持的不变量

| 不变量 | 位置 |
| --- | --- |
| 每条 HTTP 流从 `request_headers` 开始，以 `response` 或 `error`（WebSocket 为 `websocket_end`）结束；TCP 流以 `tcp_end` 或 `tcp_error` 结束。监听器停止时也一样 | `mitmora-proxy/src/hooks.rs`、`closing.rs` |
| 代理只能更新已有的记录。用户删除或清空的流量不会再出现，用户写的注释、标记不会被覆盖 | `mitmora-store/src/store.rs`（`refresh`） |
| 随流量增长的集合都有上限；存储的正文只在内存里，不会溢出到磁盘 | `StoreLimits`、`MessageLog`、各处 `MAX_*` |
| 系统代理的原设置先存盘再修改，恢复后才删除记录 | `mitmora-platform/src/system_proxy.rs` |
| 会被替换的文件一律经 `mitmora_platform::replace_file` 写入并等待落盘，密钥文件经 `create_secret_file` 创建。插件存储在流量热路径上写入，用不等待落盘的 `replace_file_unsynced` | `mitmora-platform/src/files.rs` |
| 界面线程不等待磁盘、网络、子进程或插件。耗时的工作交给工作线程，结果在之后的帧里取回 | `mitmora-ui/src/model/worker.rs`、`detail_jobs.rs`、`matches.rs` |

## 4. 分层规则

由 `cargo xtask check-layers` 检查，规则数据在 `xtask/src/layers/rules.rs`。改规则时两处一起改。

1. 只能依赖更低的层，同层之间也不能互相依赖（包括测试依赖）。
2. `mitmora-platform` 不依赖任何内部 crate；`mitmora-capture` 只能依赖 `mitmora-model`。
3. `mitmora-ui` 与 `mitmora-mcp` 只能依赖 `mitmora-model` 和 `mitmora-runtime`。它们需要的下层类型由 runtime 重新导出。
4. `mitmora-model` 不做 IO，不依赖 tokio。
5. 部分外部 crate 只能由一处使用：

| 外部 crate | 只允许 |
| --- | --- |
| `mitmproxy`（mitmproxy_rs） | `mitmora-capture` |
| `eframe`、`egui`、`egui_extras` | `mitmora-ui` |
| `rmcp` | `mitmora-mcp` |
| `rquickjs` | `mitmora-plugins` |
| `windows`、`windows-sys`、`winreg` | `mitmora-platform` |
| `anyhow` | 应用与 `xtask` |

例外要写进 `EXCEPTIONS`，并在 §9 说明原因。目前没有例外。

## 5. 不可信输入

代理收到的字节、导入的文件、插件和插件源都不可信。

- 解析器在 L1，不做 IO，用 `fuzz/` 里的目标做模糊测试。
- 解压、解码和渲染都带输出上限，不能只限制输入大小。
- 插件在独立线程的 QuickJS 沙箱里运行，限制内存、栈和执行时间，连续失败后自动停用；网络、文件和流量访问按 `plugin.json` 声明的权限放行。
- 从插件源下载的插件包和应用更新先核对 SHA-256 再使用。

## 6. `unsafe`

workspace 默认禁止。只有 `mitmora-platform` 和 `mitmora-capture` 可以使用，并且限于小模块，每处写 `// SAFETY:` 注释。其余 crate 根文件必须有 `#![forbid(unsafe_code)]`，由 `check-layers` 检查。

## 7. TLS 与依赖

- TLS 只用 rustls。`deny.toml` 禁止 OpenSSL 与 native-tls，保证三个平台行为一致、可以静态链接。
- 新增依赖前确认维护状态和许可证，许可证要在 `deny.toml` 的允许列表里，并在 PR 中说明原因。

## 8. 错误

- 库用 `thiserror` 定义类型化错误，应用用 `anyhow`。非测试代码不允许 `unwrap`、`expect`、`panic!`。
- 服务接口返回 `ServiceError`：`code` 是稳定的 `snake_case` 标识，供界面翻译和 MCP 客户端判断；`message` 是英文诊断信息。
- 界面文字全部来自 `crates/mitmora-ui/assets/locales/`。

## 9. 设计决定

| 决定 | 原因 |
| --- | --- |
| 单一 workspace，按层拆 crate，用工具检查依赖方向 | 协议、过滤、格式这些纯逻辑可以单独测试；界面换实现时不影响引擎 |
| 复用 mitmproxy_rs 的抓包能力，按提交固定版本，只由 `mitmora-capture` 依赖 | 它没有发布到 crates.io，接口也会变，需要限制影响范围 |
| 流量以快照形式存在内存里，由链上最后一个 addon 记录 | 记录的是所有改写之后的结果；读取方不会看到改到一半的数据 |
| 界面与引擎同进程，经 runtime 的服务接口调用 | 不需要本地 HTTP 接口，也就没有对应的暴露面 |
| 中文字体用系统自带的 | 安装包不必带几十 MB 的字体 |
| 内置能力与第三方插件走同一套扩展机制 | 插件能做到的事和内置功能一样多，接口也因此先被自己用过 |

插件机制的要点：

- **声明式**：动作、过滤谓词、正文视图、面板、导入导出都在 `plugin.json` 里声明。界面用组件树描述，只有结构和语义色，由宿主绘制，所以主题同样有效。
- **隔离**：每个脚本插件一个系统线程。热路径调用限时 100 ms，出站请求只能访问声明或用户授权的主机。
- **按需调用**：`match` 由宿主先判断，不匹配的流量不会进入插件，装很多插件也不会拖慢代理。
- **安装**：`.mitmora-plugin` 是 zip。安装前展示权限，更新时标出新增的权限。
