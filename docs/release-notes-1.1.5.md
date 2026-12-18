# Mitmora 1.1.5

Mitmora 1.1.5 将证书安装页改为 `http://c.mitmora.com/`，修复手机通过 WireGuard 接入后无法打开证书安装页的问题；流量列表新增「进程」列和 `~proc` 过滤，本机进程抓包时可一键关闭系统代理，避免混入其他软件的流量。

## 问题修复

- **WireGuard 接入后打不开证书页**
  - 以前的 `http://mitmora.local/` 只在 Wi-Fi 手动代理下可用。`.local` 是局域网保留后缀，手机不会把它的查询发进 WireGuard 隧道，公网上也解析不到，所以 WireGuard 模式下打不开。
  - 现在 WireGuard 的 DNS 会直接回答证书页域名，不依赖公网解析，离线也能打开。

## 新功能与改进

- **新的证书安装页地址 `http://c.mitmora.com/`**
  - Wi-Fi 手动代理、WireGuard、本机进程抓包都能打开。
  - 也支持 `https://c.mitmora.com/`：还没安装证书时浏览器会先提示证书不受信任，点「继续访问」即可，推荐使用 http 地址。
  - `mitmora.local` 和 `mitm.it` 继续可用。
  - 没经过 Mitmora 时打开这个地址，会显示一行提示：流量没有经过 Mitmora。
- **抓包方式页显示证书地址**
  - 局域网代理和 WireGuard 卡片下方新增提示，告诉其他设备在哪里安装证书；链接可以直接点击，也可以复制。
  - WireGuard 二维码弹窗中同样显示证书地址，扫码时就能看到。
  - 抓包方式页的说明文字改为「其他设备」，不再只针对手机。
- **按进程查看流量**
  - 流量列表新增「进程」列，显示本机进程抓包流量所属的进程名，鼠标悬停可查看 PID，支持按进程排序。默认不显示，可在列头右键菜单中勾选。
  - 过滤表达式新增 `~proc`，可按进程名或 PID 筛选，例如 `~proc chrome`、`!~proc chrome`。
  - 通过系统代理（HTTP 代理）进入的流量暂时无法识别所属进程，该列显示为空。
- **本机进程抓包时提示系统代理**
  - 系统代理开着时，所有使用系统代理的软件流量都会出现在列表里。本机进程卡片会给出提示，并提供「关闭系统代理」按钮，避免其他软件通过系统代理混入列表。

## 下载与安装

| 平台 | 安装方式 |
| --- | --- |
| Windows x64 | 双击便携版 EXE，或通过 Setup EXE、中英文 MSI 安装 |
| macOS Apple Silicon | 打开 DMG，将 Mitmora 拖入「应用程序（Applications）」 |
| Linux x86_64 | 安装 DEB，或为 AppImage 添加执行权限后运行 |

> **macOS 首次打开说明**：当前 macOS 应用使用临时签名，尚未经过 Apple 公证。首次从浏览器下载并打开时，如系统提示“Apple 无法验证 Mitmora 是否包含恶意软件”，请前往 **「系统设置 → 隐私与安全性」**，在底部找到 Mitmora 并点击 **「仍要打开」**；也可在终端执行 `xattr -dr com.apple.quarantine /Applications/Mitmora.app` 后打开。

每个平台均提供独立 CLI 压缩包，下载后可使用 `SHA256SUMS.txt` 校验完整性。
