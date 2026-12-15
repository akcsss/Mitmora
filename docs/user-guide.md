# Mitmora 使用指南

## 安装与启动

从 [GitHub Releases](https://github.com/nomukii/Mitmora/releases/latest) 下载对应平台的安装包：

- **Windows (x64)**：可直接运行便携版 `Mitmora_*_x64-portable.exe`，或使用 `Mitmora_*_x64-setup.exe` / MSI 安装；CLI 压缩包解压后运行 `mitmora.exe`。
- **macOS (Apple Silicon)**：打开 `Mitmora-*-macos-arm64.dmg` 并将 `Mitmora.app` 拖入「应用程序」。当前安装包尚未经 Apple 公证，首次打开前如遇 Gatekeeper 拦截，可在终端执行 `xattr -dr com.apple.quarantine /Applications/Mitmora.app`。CLI 可解压 `Mitmora-*-macos-arm64-cli.tar.gz` 使用。
- **Linux (x86_64)**：Debian/Ubuntu 24.04+（glibc 2.39+）可安装 `Mitmora-*-linux-x86_64.deb`（包含系统 CA 信任 Polkit 助手），其他发行版可直接运行 `Mitmora-*-linux-x86_64.AppImage`；CLI 可解压 `Mitmora-*-linux-x86_64-cli.tar.gz`。

数据目录（包含 CA 证书、插件和 `settings.json`）：

- **Windows**：`%APPDATA%\Mitmora`
- **macOS**：`~/Library/Application Support/Mitmora`
- **Linux**：`$XDG_CONFIG_HOME/mitmora`（默认 `~/.config/mitmora`）

升级或重装后用户数据均会保留。支持系统托盘 / 菜单栏的环境关闭窗口通常会保留后台运行，需要彻底退出时请使用托盘菜单的「退出」（macOS 可按 `Cmd+Q`）。

## 抓取本机应用的流量

1. 打开 Mitmora，在「设置 → 系统集成」启用系统代理（支持 Windows、macOS、Linux GNOME/KDE）。需要手动配置代理的客户端可使用状态栏显示的地址，默认是 `127.0.0.1:8080`。
2. 需要查看 HTTPS 正文时，在同一页一键安装 Mitmora 根证书（Windows 写入当前用户信任库；macOS 写入当前用户钥匙串并限定 TLS 信任；Linux 写入系统信任库，需管理员授权或以 root 执行 `sudo mitmora cert install`）。也可通过首次使用引导完成。
3. 用要调试的应用发起请求，点击流量列表中的一条记录，在详情里切换「请求」和「响应」。窗口较宽时详情显示在列表右侧，窗口较窄时显示在下方。拖动分隔条可调整大小。
4. 调试结束后，通过同一设置停止系统代理。如果只为本次调试安装了根证书，可以在设置里点击卸载（需二次确认）。

公开证书可在「设置 → TLS 与证书」查看。文件 `mitmproxy-ca.pem` 和 `mitmproxy-ca.p12` 含私钥。需要在其他设备安装证书时，使用公开证书文件 `mitmproxy-ca-cert.cer`（或 `.pem`）。

## 只抓指定的本机软件（Windows x64）

在 Windows x64 上，打开侧栏「抓包方式」，在「本机进程」里勾选软件，或展开软件只勾选需要的 PID。点「启动」后按提示授予管理员权限。流量会出现在「抓包流量」页，结束后回到「抓包方式」点「停止」。

## 手机扫码抓包

1. 让手机和电脑接入同一局域网，在手机上安装 WireGuard。
2. 在电脑打开侧栏的「抓包方式」页，选择手机可以访问的局域网地址，启动 WireGuard。
3. 用手机上的 WireGuard 扫描界面二维码，启用新隧道后打开要调试的应用。
4. 如需查看 HTTPS 正文，将公开证书传到手机，按系统要求安装并设置信任。部分应用只信任自己的证书，出现这种情况时仍可查看其他可捕获的流量。

握手超时时，检查手机能否访问电脑的局域网地址和 UDP 端口，以及 Windows 防火墙是否允许入站。电脑开着全局 VPN 时，优先绑定 Wi-Fi 或以太网的具体局域网地址。二维码与 WireGuard 配置含密钥，限测试设备使用。

## MCP 接入

在「设置 → MCP 服务器」启动服务，点击「复制配置 JSON」，将配置粘贴到支持 Streamable HTTP 的 MCP 客户端。默认端点是 `http://127.0.0.1:8000/mcp`，配置包含 Bearer 令牌。

CLI 用户可以运行 `mitmora run --mcp --mcp-show-config`，启动时会在标准输出显示客户端配置。部署脚本也可用 `--mcp-token` 指定已管理的令牌。查询和导出用只读模式即可，导入或修改流量需要可写模式。

会话在服务运行期间不会因空闲而过期，智能体隔很久再调用也无需重新连接。

## 保存或离线读取抓包

先用左侧域名列表或顶部搜索框筛选。可以输入普通文字搜索 URL、头部和包体，也可以输入以 `~`、`!` 或 `(` 开头的过滤表达式，如 `~m POST`。

用 Ctrl 或 Shift 多选流量，再从右键菜单导出所选记录为 HAR。工具栏的「更多」菜单也能导出筛选结果或全部 HTTP 流量。导入时可把 HAR 文件拖入窗口。

命令行的 `mitmora run -w capture.mitm` 会逐条保存已完成的流量，`mitmora run -r capture.mitm` 可离线读取。

HTTP 包体默认超过 16 MiB 会流式转发，流量详情只保存开头。需要完整保存时，可在代理选项中开启保留流式包体。

### 离线练习 · 对比两次支付请求

订单 `1042` 第一次支付失败，第二次成功。用下面的示例找出两次请求有什么不同。数据全部虚构，无需设置系统代理或安装证书。

1. 打开 [checkout.har](checkout.har)，点击 GitHub 的 **Download raw file**，把下载的文件拖进 Mitmora。空列表中会出现 18 条记录。
2. 在顶部搜索框输入 `~m POST`，列表中会剩下 6 条。点击 `pay.example.com/v1/payments` 中状态码为 **402** 的记录，在「请求 → 包体」查看 `method`。
3. 切换到「响应 → 包体」，可以看到 `payment_declined`。再点下一条同路径、状态码为 **200** 的记录，对比请求和响应。

![浅色界面中输入 ~m POST 后的六条记录，选中支付请求可看到 method 为 card](images/filter-zh.png)

两次请求的订单号和金额相同，支付方式从 `card` 换成了 `wallet`，第二次响应中的 `status` 为 `paid`。按住 Ctrl 选中这两条记录，右键即可将它们单独导出为 HAR。

## 暂停、拦截和设置的行为

- 工具栏的「暂停」只冻结列表：已经显示的流量继续更新，暂停期间新开始的流量不显示。代理照常转发和记录，MCP 和导出不受影响。
- 拦截过滤框输入时只检查表达式，按回车才生效；生效会同时打开拦截。关闭拦截后再点过滤框不会重新打开它。
- 流式转发的请求或响应不会进入拦截：钩子运行时数据已经发出，编辑或丢弃都不再起作用。
- 修改代理选项后，新连接使用新设置，已有连接继续使用原设置。保存失败时会显示提示，本次运行仍会使用修改后的设置。
- 只有代理在监听时才能开启系统代理；停止该监听后，系统代理会恢复成开启前的设置。如果在此期间其他程序改了系统代理，Mitmora 不会覆盖。
- 「粘性 Cookie」规则在整个 Mitmora 实例内共享一个 Cookie 罐，适合一个人调试自己的会话。多人或多台设备共用一个代理时，会互相带上对方的 Cookie。过期的 Cookie 不再发送，带 `Secure` 的只在 HTTPS 上发送。

## 插件与更新

- 侧栏「插件」页分「已安装」和「插件仓库」两个标签。仓库页列出[官方插件仓库](https://github.com/nomukii/Mitmora-Plugins)和你添加的仓库里的插件，点「安装」或「更新」会下载、校验，并先让你确认权限。只有打开或刷新仓库页时才联网。也可以点「从文件安装」选择 `.mitmora-plugin` 或插件目录，或直接把安装包拖进窗口。
- 进入「设置 → 关于」会自动检查正式更新，也可以点「检查更新」。发现新版后，页面显示更新日志，按钮变为「更新」。
- 点「更新」会下载并校验对应平台的安装包：Windows 会退出后自动安装并重启；macOS / Linux DEB 会打开下载好的安装包交由系统安装；Linux AppImage 会将新版本保存为可执行文件并保留旧版。直接从源码运行时，可用「打开发布页」下载。
