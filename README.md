<div align="center">
  <img src="docs/images/logo.png" width="84" alt="Mitmora">
  <h1>Mitmora</h1>
  <p>适用于 Windows、macOS 和 Linux 的原生抓包与调试代理，支持手机扫码抓包和 MCP。</p>
  <p>
    <a href="https://github.com/nomukii/Mitmora/releases/latest"><img src="https://img.shields.io/github/v/release/nomukii/Mitmora?color=5856df" alt="Latest release"></a>
    <a href="https://github.com/nomukii/Mitmora/releases"><img src="https://img.shields.io/github/downloads/nomukii/Mitmora/total?color=16835c" alt="Release downloads"></a>
    <a href="LICENSE"><img src="https://img.shields.io/github/license/nomukii/Mitmora" alt="MIT License"></a>
  </p>
  <p><a href="https://github.com/nomukii/Mitmora/releases/latest">下载</a> · <a href="#快速开始">快速开始</a> · <a href="docs/user-guide.md">使用指南</a> · <a href="https://github.com/nomukii/Mitmora-Plugins">官方插件</a> · <a href="README.en.md">English</a></p>
</div>

![Mitmora 深色界面，按域名筛选流量并查看 JSON 响应](docs/images/flows-zh.png)

## 核心功能

- **查看流量** · 支持 HTTP/1、HTTP/2 和 WebSocket。按域名筛选，搜索 URL、请求头和包体，或使用 mitmproxy 过滤表达式。
- **调试接口** · 设置拦截断点，修改请求后重放，对比两次响应。用 Map Local 返回本地文件，或用 Map Remote 将请求转发到测试服务。
- **分享会话** · 将选中记录、筛选结果或全部 HTTP 流量导出为 HAR 1.2，拖入 HAR 文件即可查看。兼容 mitmproxy 流量文件。
- **原生桌面体验** · 使用 Rust 和 egui 构建，支持中英文和明暗主题。便携版双击即可运行，无需 WebView。

## 快速开始

在 [GitHub Releases](https://github.com/nomukii/Mitmora/releases) 中选择对应平台的安装包。如果当前版本没有对应产物，可参考下方的源码构建说明。

| 平台 | 安装方式 |
| --- | --- |
| Windows x64 | 直接运行便携版 EXE，或使用 Setup EXE、MSI 安装 |
| macOS Apple Silicon | 打开 DMG，将 Mitmora 拖到 Applications |
| Linux x86_64 | 安装 DEB，或为 AppImage 添加执行权限后运行 |

1. 打开 Mitmora，启动监听。
2. 在支持的桌面环境中，打开「设置 → 系统集成」并开启系统代理。要查看 HTTPS 正文，可在同一页安装根证书。Linux 上的信任变更会影响所有用户。
3. 用待调试应用发起请求，在「抓包流量」中选择域名和请求，切换「请求」和「响应」查看详情。单独配置代理的应用请使用状态栏地址，默认是 `127.0.0.1:8080`。

仅抓取获授权的流量。调试结束后关闭系统代理，按需卸载临时安装的根证书。分享 HAR 前请检查 Cookie、令牌和正文中的敏感信息。

## 手机与本机进程抓包

在「抓包方式」中选择流量来源。

- **[手机扫码](docs/user-guide.md#手机扫码抓包)** · 手机和电脑接入同一局域网后，选择电脑的局域网地址并启动 WireGuard。用手机上的 WireGuard 扫码启用隧道。
- **[Windows 指定进程](docs/user-guide.md#只抓指定的-windows-软件)** · 勾选整个应用，或展开应用只选一个 PID。下图只选中了 DemoApp 的进程 2236。

![抓包方式页中的 WireGuard 监听地址和本机进程选择器](docs/images/capture-zh.png)

## 通过 MCP 分析流量

在「设置 → MCP 服务器」开启只读模式和访问令牌，启动服务后将配置 JSON 复制到 MCP 客户端。可以直接让 AI 助手查询当前会话，例如「找出返回 5xx 的请求，按域名分组，列出每组出现最多的路径」。[接入指南](docs/user-guide.md#mcp-接入)

![MCP 服务器设置，已勾选只读模式和 Bearer 访问令牌](docs/images/mcp-zh.png)

## 插件

在「插件 → 插件仓库」浏览主题、语言包和脚本插件，安装前可查看所需权限。开发者可以从 [TypeScript 类型定义](plugins/sdk/) 和[示例插件](plugins/examples/) 开始，编写自己的扩展。

![Mitmora 插件仓库中的主题、日语语言包和 Token Decoder](docs/images/plugins-zh.png)

## 文档与贡献

[使用指南](docs/user-guide.md) · [更新日志](CHANGELOG.md) · [构建与发布](docs/PACKAGING.md) · [贡献指南](CONTRIBUTING.md)

<details>
<summary>桌面版与 CLI 启动命令、证书、MCP、插件和改写规则</summary>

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

浏览器或手机经代理访问 `http://c.mitmora.com/` 可打开证书下载页下载 `.pem`/`.cer` 根证书。手动代理、WireGuard 和本机进程抓包均可使用；`mitmora.local`、`mitm.it` 作为别名继续可用。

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

可在「设置 → 系统」或用 `mitmora cert status`、`mitmora cert install`、`mitmora cert uninstall` 管理证书。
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

[使用指南](docs/user-guide.md) · [构建与发布](docs/PACKAGING.md) · [贡献指南](CONTRIBUTING.md)

## 致谢与许可

Mitmora 采用 [MIT 许可](LICENSE)。感谢 [mitmproxy](https://github.com/mitmproxy/mitmproxy) 提供设计参考，以及 [mitmproxy_rs](https://github.com/mitmproxy/mitmproxy_rs) 提供底层组件。相关代码的版权声明见[第三方许可](THIRD_PARTY_NOTICES.md)。

## 社区支持

感谢 [LINUX DO](https://linux.do/) 社区的支持与反馈。
