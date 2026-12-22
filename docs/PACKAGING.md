# Mitmora 构建、打包与发布

> 在目标平台运行 `cargo xtask dist all` 构建并检查安装包和 CLI，产物位于 `target/dist/`。

## 1. 产物

推送 `v*` tag 后，GitHub Actions 分别在 Windows x64、Linux x86_64 和 macOS Apple Silicon 上构建。所有平台共用一份 GitHub Release 草稿。

| 文件 | 说明 |
| --- | --- |
| `Mitmora_<ver>_x64-portable.exe` | 便携版单文件：免安装，双击即用；数据和安装版一样放在 `%APPDATA%\Mitmora` |
| `Mitmora_<ver>_x64-setup.exe` | NSIS 安装包，安装到当前账户，无需管理员权限 |
| `Mitmora_<ver>_x64_zh-CN.msi` / `_en-US.msi` | MSI 安装包：给需要组策略/批量部署的用户 |
| `mitmora-cli_<ver>_x86_64-pc-windows-msvc.zip` | 无界面命令行版 `mitmora.exe` |
| `Mitmora-<ver>-linux-x86_64.deb` | Linux 桌面端、CLI 和 CA 工具 |
| `Mitmora-<ver>-linux-x86_64.AppImage` | Linux 桌面端，下载后需添加执行权限 |
| `Mitmora-<ver>-macos-arm64.dmg` | macOS 应用，临时签名，未公证 |
| `Mitmora-<ver>-linux-x86_64-cli.tar.gz` / `Mitmora-<ver>-macos-arm64-cli.tar.gz` | Linux 和 macOS 独立 CLI |
| `THIRD_PARTY_NOTICES.md` / `WINDOWS-REDIRECTOR-LICENSE.txt` | 第三方声明和 Windows 重定向器许可 |
| `SHA256SUMS.txt` | 以上 12 个文件的 SHA-256 |

Windows 便携版和安装版是同一份代码，数据目录也相同：都放在当前用户的 `%APPDATA%\Mitmora`
（和 Charles、Fiddler Everywhere 等桌面应用一致），换位置、换版本或删除 exe 都不会丢 CA 和
WireGuard 密钥。编译期 feature `portable` 用于标明产物类型，也是应用内更新选择便携包的依据。

## 2. 单文件的实现要点

- **原生界面**：界面由 `mitmora-ui`（egui）直接编译进 exe，没有前端资源、没有 WebView2 依赖（ADR-0009）。
  中文字体运行时读取系统字体，不打包进 exe。
- **静态 CRT**：`.cargo/config.toml` 中
  ```toml
  [target.x86_64-pc-windows-msvc]
  rustflags = ["-C", "target-feature=+crt-static"]
  ```
  使 exe 不依赖 VC++ 运行库。
- **WinDivert（本机抓包）**：Windows x64 的 `cargo xtask dist` 自动下载并核验固定的
  `mitmproxy-windows 0.12.16` 上游包。构建将缓存的包编入 exe，用户开启本机抓包时才解包到临时目录。
  开发构建可先运行 `cargo xtask fetch-capture-helper`。许可与源码出处见 `THIRD_PARTY_NOTICES.md` 和
  发布目录内的 `WINDOWS-REDIRECTOR-LICENSE.txt`。
- **图标与版本信息**：桌面版构建时把应用图标嵌入 exe，通过 `windows_subsystem = "windows"` 启动界面。
  桌面版和 CLI 都可用 `--version` 查看版本，安装包版本号由构建流程注入。

## 3. 版本号

- 单一来源：根 `Cargo.toml` 的 `[workspace.package] version`，所有 crate 用 `version.workspace = true`；
  安装包脚本（NSIS/WiX）中的版本由 `xtask dist` 在构建时从 workspace 版本注入，不手写。
- 在根 `Cargo.toml` 设置版本并更新 `Cargo.lock`，同时写好该版本的 `docs/release-notes-<version>.md`，例如 `docs/release-notes-1.0.0.md`。
  完成 CI 后合并并推送对应的 tag，工作流会用该版本的说明创建草稿 Release。软件更新页使用已发布的同一份说明。
- release 工作流第一步校验 tag 与 workspace 版本一致，不一致直接失败。
- 预发布：`v0.3.0-beta.1` 形式的 tag 发布为 pre-release。

## 4. CI 工作流

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) 在 Windows、Linux 和 macOS 上运行格式、依赖分层、Clippy 和测试，另有许可证和公告检查。Windows 主分支构建将 `cargo xtask bench` 的输出保存为 `benchmarks` 产物，便于比较趋势。

## 5. 发布工作流

[`.github/workflows/release.yml`](../.github/workflows/release.yml) 校验版本后并行构建三个平台的包，运行各平台的冒烟检查。推送 tag 时还会在该提交上跑一遍完整的 CI，通过后才创建草稿 Release。汇总脚本按版本和架构核对文件名，缺失或空文件会中止发布。工作流统一生成并验证 `SHA256SUMS.txt`。

- 手动运行时可填写 tag 校验当前检出的版本。下载 Actions 的 `mitmora-release` 产物检查完整文件集。手动运行不会创建草稿。
- 推送 tag 时还会检查发布说明。只有创建草稿的任务拥有仓库写权限，它会再次验证下载的文件。维护者检查草稿后手动发布。

要启用 Windows 签名，在 GitHub Actions secrets 中配置 Base64 编码的签名证书 `MITMORA_SIGN_PFX` 及其密码 `MITMORA_SIGN_PASSWORD`。构建会签名并验证 exe、MSI 及安装包内的程序，然后生成校验值。未配置证书时，发布说明会标出未签名状态。

## 6. 安装包细节

- NSIS 在当前用户下创建开始菜单快捷方式，卸载时询问是否删除用户数据
  （默认保留，CA 私钥在里面）。程序仍在运行时先请用户退出；若系统代理指向本程序，先恢复再删文件；
  文件删除失败时保留卸载入口，可以再次卸载。
- MSI 用 WiX 4 生成中英文版本，供管理员安装至 `%ProgramFiles%\Mitmora`。双击后显示标准安装向导（欢迎、MIT 许可、安装目录、进度、完成页可勾选「启动 Mitmora」），并创建开始菜单快捷方式。重新构建的同版本 MSI 会替换已安装的版本。MSI 卸载保留用户数据，并以执行卸载的用户身份恢复系统代理（以 SYSTEM 身份静默卸载时恢复不了，需用户自行关闭代理）。
- 升级前从托盘退出软件，再运行对应安装包。
- 应用内更新只使用最新稳定版，下载前重新确认版本，按完整文件名匹配附件，再验证大小和 GitHub 提供的 SHA-256。没有匹配包时可打开发布页。
- Windows 根据便携版、NSIS 或已安装的 MSI 语言选择附件，由助手等待应用退出后安装并重启。
- macOS 根据应用包识别 DMG，Linux 根据 dpkg 文件清单或 AppImage 运行目录选择安装包。用户选择保存目录后，系统尝试打开 DMG 或 DEB。AppImage 保存为可执行文件。所有文件均不覆盖同名文件。
- 两种形态都不在安装时自动导入证书或修改系统代理，由用户在程序内操作。

## 7. 本地复现

各平台的构建依赖和本地签名配置见 [README](../README.md)。

Windows 打包需要 NSIS 3 的 `makensis` 和 WiX 4 的 `wix`，以及 WiX 扩展 `WixToolset.UI.wixext` 与 `WixToolset.Util.wixext`（`wix extension add -g WixToolset.UI.wixext/4.0.6`，Util 同理）。如使用独立 WiX DLL，可将其路径填入 `MITMORA_WIX_DLL`。

```sh
cargo xtask dist all
cargo xtask checksums target/dist
```
