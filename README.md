<div align="center">
  <img src="docs/images/logo.png" width="84" alt="Mitmora">
  <h1>Mitmora</h1>
  <p>基于 Rust 构建的跨平台原生抓包与调试代理，面向现代网络环境与 AI 协作。</p>
  <p>
    <a href="https://github.com/nomukii/Mitmora/releases/latest"><img src="https://img.shields.io/github/v/release/nomukii/Mitmora?color=5856df" alt="Latest release"></a>
    <a href="https://github.com/nomukii/Mitmora/releases"><img src="https://img.shields.io/github/downloads/nomukii/Mitmora/total?color=16835c" alt="Release downloads"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/nomukii/Mitmora" alt="MIT License"></a>
  </p>
  <p><a href="https://github.com/nomukii/Mitmora/releases/latest">下载</a> · <a href="#特性">特性</a> · <a href="#快速开始">快速开始</a> · <a href="docs/user-guide.md">使用指南</a> · <a href="https://github.com/nomukii/Mitmora-Plugins">官方插件</a> · <a href="README.en.md">English</a></p>
</div>

![Mitmora 深色界面，按域名筛选流量并查看 JSON 响应](docs/images/flows-zh.png)

## 特性

- **代理共存与路径透明** · 支持 HTTP/HTTPS、SOCKS5（本机 DNS）与 SOCKS5h（上游 DNS）出站代理，开启系统代理时可一键串联原有上游；每条流量直接显示实际出站路径，连接失败按阶段报错，凭据不落盘。
- **接入与 HTTPS 诊断闭环** · 支持本机系统代理、手机 WireGuard 扫码与 Windows 指定进程（精确到 PID）抓包；内置设备端 HTTPS 诊断页，按来源 IP 清晰区分证书信任、握手失败、TCP 直通与筛选隐藏。
- **内置 MCP 服务器** · 原生 Streamable HTTP 服务（仅监听本机、Bearer 令牌、只读模式），可直接让 AI 分析当前会话，并按命名会话逐份授权只读历史检索；高危网络与文件配置始终留在本地控制。
- **可追踪的规则与弱网模拟** · 在请求详情查看规则真实执行阶段、顺序与跳过原因并一键定位定义；支持具名分组与组内互斥、JSON Pointer / 单 Cookie / 动态头改写、无副作用差异预览，以及按接口模拟延迟、超时、限速与断线。
- **完整编辑、重放与本地 Mock** · 断点支持原始 HTTP、十六进制、multipart 单段头与外部文件载入，区分原记录与草稿导出，内置模板与变量；支持多选批量/定时重放队列，或直接用已保存会话响应本地请求。
- **可靠交付与原生性能** · 批量导出 HAR、mitmproxy `.mitm`、HTTP 或 cURL 前先核对正文大小、截断与排除范围；支持原字节另存、JSON 折叠树、F3 全文定位、图片缩略图、会话库、录制与冻结分离及清空保护。纯 Rust + egui 构建，无 WebView，便携版双击即用。

## 手机扫码、设备诊断与进程抓包

在「抓包方式」中按场景组合流量来源：

- **[手机扫码抓包](docs/user-guide.md#手机扫码抓包)** · 局域网内启动 WireGuard 并扫码建隧，无需逐台手动配置代理。
- **[设备端 HTTPS 诊断](docs/user-guide.md#设备上能打开网页却看不到目标请求)** · 在设备浏览器打开 `http://c.mitmora.com/` 点击「测试 HTTPS」，桌面按来源 IP 分别核对浏览器测试与目标应用连接状态，并支持直接跳回被筛选隐藏的记录。
- **[Windows 指定进程](docs/user-guide.md#只抓指定的本机软件windows-x64)** · 勾选整个应用或展开选中单个 PID（Windows x64）。下图仅勾选了 DemoApp 的进程 2236。

![抓包方式页中的 WireGuard 监听地址和本机进程选择器](docs/images/capture-zh.png)

## 检视、调试与会话管理

| 场景 | 能力概览 |
| --- | --- |
| **筛选与定位** | 支持 mitmproxy 过滤式、命名保存筛选、客户端来源 IP 别名与筛选；详情内按 `F3` / `Shift+F3` 跨请求头、响应头、长正文与 WebSocket 消息定位；JSON 折叠树随搜索自动展开；支持图片缩略图网格直达对应请求。 |
| **规则与弱网** | 具名分组管理、置顶排序、组内互斥与选择性 JSON 导入导出；按 JSON Pointer 原地改写字段、保留属性改写单个 Cookie、动态头变量与无副作用预览；按接口模拟延迟、超时、下载限速、按字节断线及未解密 `CONNECT` 故障。 |
| **编辑与重放** | 文本、十六进制、原始 HTTP、multipart 分段头编辑与外部文件载入；命名请求/头模板与显式变量替换；多选队列批量与毫秒级定时重放；将命名会话一键设为本地 Mock 响应源。 |
| **留存与导出** | 独立区分停止录制与冻结列表，支持前置录制范围与容量管理；清空全部二次确认隐藏记录与待放行请求；原字节/解码正文/单报文/完整会话另存、WebSocket 活动筛选与单消息另存、桌面会话库收藏与跨会话检索。 |

## 通过 MCP 协作分析

在「设置 → MCP 服务器」开启只读模式和访问令牌，点击「复制配置 JSON」即可接入支持 Streamable HTTP 的 MCP 客户端（默认 `127.0.0.1:8000/mcp`，运行期间会话不因空闲过期）。

可以直接让助手排查当前流量——例如*“找出返回 5xx 的请求，按域名分组，列出每组出现最多的路径”*；如需检索历史抓包，在「更多 → 会话库」为指定命名会话勾选 MCP 即可按需只读共享，随时取消即时生效，草稿与自动保存始终隔离。[查看 MCP 接入指南](docs/user-guide.md#mcp-接入)

![MCP 服务器设置，已勾选只读模式和 Bearer 访问令牌](docs/images/mcp-zh.png)

## 插件与扩展

在「插件 → 插件仓库」浏览主题、语言包和脚本插件，安装前可审查权限声明。开发者可基于 [TypeScript SDK](plugins/sdk/) 与[示例插件](plugins/examples/) 编写运行在 QuickJS 沙箱中的脚本，扩展流改写（含二进制正文写回与来源 IP 读取）、内容视图、导出器和 MCP 工具。

![Mitmora 插件仓库中的主题、日语语言包和 Token Decoder](docs/images/plugins-zh.png)

## 快速开始

从 [GitHub Releases](https://github.com/nomukii/Mitmora/releases) 下载对应平台的安装包，或参阅下方源码构建说明：

| 平台 | 安装方式 |
| --- | --- |
| Windows x64 | 便携版 EXE（免安装）、Setup EXE 或 MSI |
| macOS Apple Silicon | 打开 DMG，将 Mitmora 拖入 Applications |
| Linux x86_64 | 安装 DEB，或为 AppImage 赋予执行权限后运行 |

1. 启动 Mitmora（默认自动监听 `127.0.0.1:8080`）。
2. 在「设置 → 系统集成」开启系统代理并按需安装根证书（Linux 上会修改系统信任库并影响所有用户）。
3. 发起目标请求开始抓包；也可以先用[离线 HAR 示例](docs/user-guide.md#离线练习--对比两次支付请求)拖入窗口直接体验，无需改动系统代理或证书。

> 仅抓取获授权的流量。调试结束后关闭系统代理并按需卸载临时根证书；分享导出的会话文件或模板前请检查 Cookie、令牌与敏感字段。

## 文档与参考

[使用指南](docs/user-guide.md) · [更新日志](CHANGELOG.md) · [构建与发布](docs/PACKAGING.md) · [贡献指南](CONTRIBUTING.md)

<details>
<summary>桌面版与 CLI 命令、证书、上游代理、MCP、插件与改写规则</summary>

```powershell
cargo run -p mitmora-desktop                            # 启动原生 egui 桌面界面（默认监听 127.0.0.1:8080）
cargo run -p mitmora-cli -- run                         # 无界面运行，监听 127.0.0.1:8080 并打印流量摘要
cargo run -p mitmora-cli -- run --mcp                   # 同时开启内置 MCP 服务器（默认 127.0.0.1:8000/mcp，带访问令牌）
cargo run -p mitmora-cli -- run -p 9090 --flow-detail 2 # 换端口，同时打印头部
cargo run -p mitmora-cli -- run -w capture.mitm         # 抓包并逐条写入新文件
cargo run -p mitmora-cli -- run -r capture.mitm         # 离线读取并打印，随后退出
curl.exe -x http://127.0.0.1:8080 http://mitmora.com/
curl.exe -x http://127.0.0.1:8080 --cacert "$env:APPDATA\Mitmora\mitmproxy-ca-cert.pem" --ssl-no-revoke https://mitmora.com/
```

浏览器或手机经代理访问 `http://c.mitmora.com/` 可打开证书下载页下载 `.pem`/`.cer` 根证书并点击「测试 HTTPS」。手动代理、WireGuard 和本机进程抓包均可使用；`mitmora.local`、`mitm.it` 作为别名继续可用。

MCP 服务器选项（桌面版可在「设置 → MCP 服务器」一键开关并复制客户端接入 JSON）：
`--mcp`、`--mcp-port PORT`（默认 8000，仅监听 `127.0.0.1`）、`--mcp-read-only`（只读模式）、
`--mcp-token TOKEN`（默认随机生成）、`--mcp-show-config`（输出客户端配置）、
`--mcp-no-token`（关闭令牌，仅限受信任本机环境）。

外部插件（资源插件与 QuickJS 沙箱脚本插件，桌面版可在侧栏「插件」页与「设置 → 外观」管理）：
- 开发模式热重载：`mitmora run --plugin plugins/examples/api-rewrite`
- 打包 / 预览权限 / 安装 / 卸载 / 列出：`mitmora plugin pack <目录> <输出.mitmora-plugin>`、`inspect`、`install`、`uninstall`、`list`、`exec`
- TypeScript 类型定义与示例插件位于 `plugins/sdk/` 与 `plugins/examples/`（接口改写脚本、日语语言包、Sunset Dark 主题）。
- 官方插件仓库：<https://github.com/nomukii/Mitmora-Plugins>，已内置在桌面版的仓库列表中。

在「设置 → 关于」查看稳定版更新和发布说明。点击「更新」后，Mitmora 会下载匹配当前安装方式的包并校验 SHA-256。无法匹配时可打开项目发布页手动下载。

- Windows 更新助手会在应用退出后安装更新并重启。
- macOS 和 Linux 请选择保存目录。DMG 和 DEB 交给系统打开，请手动完成安装。AppImage 会另存为可执行文件，退出旧版后运行新文件即可。
- **macOS 首次打开说明**：当前 macOS 应用使用临时签名、尚未公证；如被系统拦截，请前往「系统设置 → 隐私与安全性」点击「仍要打开」，或在终端执行 `xattr -dr com.apple.quarantine /Applications/Mitmora.app`。
- **Linux 系统要求**：官方 Linux 安装包基于 Ubuntu 24.04 构建，需要 glibc 2.39 及以上（如 Ubuntu 24.04+、Debian 13+）。

HTTPS：首次启动在数据目录（安装版和便携版都是 `%APPDATA%\Mitmora`，CLI 可用 `--data-dir` 指定）生成与 mitmproxy
格式兼容的 CA（`mitmproxy-ca.pem`、`mitmproxy-ca-cert.pem/.cer` 及 `.p12`）；如果 `~/.mitmproxy` 里已有
mitmproxy 的 CA，会复制过来继续用（原文件不动）。桌面版可在「设置 → 系统集成」一键安装/卸载当前用户根证书、开关系统代理（自动记录原设置并在异常退出时恢复，检测到已有上游代理时支持一键串联）及重新打开首次使用引导；命令行可用 `mitmora cert status|path|export|install|uninstall` 与 `mitmora selftest`。
Windows 自带的 curl 对没有吊销信息的 CA 会报 `CERT_TRUST_REVOCATION_STATUS_UNKNOWN`，需加 `--ssl-no-revoke`。

常用参数：`--listen HOST:PORT`、`--listen-host`、`-p/--listen-port`、`--data-dir`、
`--ignore-hosts 正则`、`--allow-hosts 正则`、`-k/--ssl-insecure`、`--set 选项=值`
（选项名与 mitmproxy 一致，如 `body_size_limit=10m`、`stream_large_bodies=1m`、`upstream_cert=false`、`ignore_hosts=…`）、
`--flow-detail 0-3`、`-q`、`--showhost`。

代理模式与 mitmproxy 的 `--mode` 写法相同，可重复以同时运行多个（每个模式一个监听端口）：
`-m regular`（默认，8080）、`-m socks5`（默认 1080）、`-m upstream:http://127.0.0.1:10809`
（所有流量经上游代理，认证用 `--set upstream_auth=用户:密码`）、
`-m reverse:https://mitmora.com@8443`（反向代理）、`-m regular@8081 -m socks5@127.0.0.1:1081`。

在「设置 → 代理与模式 → 出站代理」或通过 `--set upstream_proxy=socks5h://127.0.0.1:1080` 为普通代理和 SOCKS5 入口指定出口。`socks5://` 在本机解析域名，`socks5h://` 交给上游解析。也可单独指定 `-m upstream:socks5h://127.0.0.1:1080`。在流量「概览」中核对实际出站路径。

改写规则与 mitmproxy 写法相同（`/` 可换成任意分隔符，过滤表达式可省略）：

```powershell
mitmora run --map-local "|mitmora.com/static|D:\site" `
  -M "|^https://api\.mitmora\.com/|http://localhost:3000/" `
  -H "/~q/X-Debug/1" -B "/~s/foo/bar" `
  --set "block_list=/~d ads.mitmora.com/404" --anticache --anticomp --stickycookie "~d mitmora.com"
```

</details>

<details>
<summary>从源码构建与打包</summary>

使用 rustup 安装仓库指定的 Rust 工具链，在目标平台准备以下依赖。

- Windows 需要 Visual Studio C++ 构建工具、NSIS 和 WiX，详见[打包说明](docs/PACKAGING.md)。
- macOS 需要 Xcode Command Line Tools。
- Ubuntu 需要 `build-essential libwayland-dev libxkbcommon-dev curl squashfs-tools`。

```sh
cargo build --workspace
cargo xtask ci
cargo xtask dist all
cargo xtask checksums target/dist
```

**macOS** 默认使用临时签名。
如已在钥匙串中配置 Developer ID Application 证书，可在构建前将环境变量
`MITMORA_MACOS_SIGN_IDENTITY` 设为签名身份的完整名称，以签署应用和 DMG。
两种模式都不会提交 Apple 公证。

**Linux** 打包时会从 GitHub 下载并校验 x86_64 或 aarch64 的 AppImage 运行时。
下载后运行 `chmod +x Mitmora-*.AppImage`，再执行 `./Mitmora-*.AppImage`。没有 FUSE 时可追加 `--appimage-extract-and-run`。
AppImage 仅包含桌面端，依赖宿主系统的 glibc、图形库和字体。
Linux 文件选择器使用 XDG Desktop Portal。

macOS、GNOME 和 KDE Plasma 5/6 可在启动监听后开启系统代理。macOS 会请求网络设置权限，并按当前网络位置的各个已启用服务保存配置。
Linux 使用 GNOME 的 `gsettings` 或 KDE 的 `kreadconfig`、`kwriteconfig` 和 `dbus-send`。
开启期间保留原绕过列表，关闭或退出时恢复原设置，异常退出后下次启动时尝试恢复。
其他桌面环境可在待调试应用中手动设置 HTTP 和 HTTPS 代理，默认地址为 `127.0.0.1:8080`。
启动后可用以下命令仅为本次请求指定 CA，无需修改系统信任库。

```sh
curl --proxy http://127.0.0.1:8080 --cacert "$HOME/.mitmora/mitmproxy-ca-cert.pem" https://example.com/
```

可在「设置 → 系统集成」或用 `mitmora cert status`、`mitmora cert install`、`mitmora cert uninstall` 管理证书。
macOS 在当前用户的默认钥匙串中添加 TLS 信任。**Linux 授权后会修改所有用户的系统信任库**，请在调试结束后卸载证书。
使用独立证书库的应用可能需要单独配置。

Linux DEB 包含证书工具，需要 Polkit 的 `pkexec`、OpenSSL 和发行版的 CA 工具。
使用 AppImage、源码或独立 CLI 时，如需启用该功能，可从仓库根目录安装工具
`sudo install -D -m 0755 packaging/ca-trust /usr/libexec/mitmora/ca-trust`。
支持 Debian/Ubuntu 的 `update-ca-certificates` 以及 Fedora/RHEL 和 Arch 的 `update-ca-trust` 布局。

macOS 菜单栏和 Linux 托盘可显示窗口、切换系统代理（可用时）或退出。Linux 需要支持
StatusNotifierItem 的桌面面板，GNOME 可使用 AppIndicator 扩展。原生 Wayland 窗口关闭时直接退出。
X11 和 macOS 可开启「关闭时最小化到托盘」，托盘不可用时关闭窗口会正常退出。

指定进程抓包目前仅支持 Windows。

</details>

## 致谢与许可

Mitmora 采用 [MIT 许可](LICENSE)。感谢 [mitmproxy](https://github.com/mitmproxy/mitmproxy) 提供设计参考，[mitmproxy_rs](https://github.com/mitmproxy/mitmproxy_rs) 提供底层组件，以及 [LINUX DO](https://linux.do/) 社区的支持与反馈。第三方版权声明见[第三方许可](THIRD_PARTY_NOTICES.md)。
