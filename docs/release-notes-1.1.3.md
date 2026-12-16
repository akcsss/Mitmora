# Mitmora 1.1.3

Mitmora 1.1.3 重点解决 Windows 端长期后台驻留、关闭物理显示器及远程桌面切换显示环境后的界面冻结与崩溃问题，并优化了渲染与清空流量时的内存占用。

## 核心修复与改进

- **Windows 渲染稳定性（DX12 + OpenGL 双后端）**
  - Windows 桌面端默认切换至 `wgpu` + DirectX 12 渲染后端，并在检测到 `Lost` / `Outdated` 渲染表面失效（如息屏、显示器切换、远程连接重连）时自动重建渲染表面，避免 OpenGL 上下文异常导致的画面冻结或驱动访问冲突闪退。
  - 保留 OpenGL 作为兼容回退路径：若老旧设备或环境在窗口创建前初始化 DX12 失败，自动回退到 OpenGL 启动。
  - macOS 与 Linux 渲染后端维持现状，不受影响。
- **内存占用优化与滞留修复**
  - 为 DX12 设备启用 `wgpu::MemoryHints::MemoryUsage` 分配策略，在保持满帧渲染与亚毫秒级 UI 响应的前提下，显著降低空闲工作集与私有提交内存占用。
  - 修复清空流量后列表峰值容量、最后选中详情正文、编辑草稿及异步插件标签页结果滞留内存的问题，无论是界面清空还是外部清空均彻底释放。
- **按需渲染诊断**
  - 保留通过 `MITMORA_RENDER_LOG` 环境变量开启的渲染与表面状态诊断日志，默认静默无额外开销；同时收敛默认控制台日志中的 `wgpu_hal` / `naga` 着色器输出。

## 下载与安装

| 平台 | 安装方式 |
| --- | --- |
| Windows x64 | 双击便携版 EXE，或通过 Setup EXE、中英文 MSI 安装 |
| macOS Apple Silicon | 打开 DMG，将 Mitmora 拖入「应用程序（Applications）」 |
| Linux x86_64 | 安装 DEB，或为 AppImage 添加执行权限后运行 |

> **macOS 首次打开说明**：当前 macOS 应用使用临时签名，尚未经过 Apple 公证。首次从浏览器下载并打开时，如系统提示“Apple 无法验证 Mitmora 是否包含恶意软件”，请前往 **「系统设置 → 隐私与安全性」**，在底部找到 Mitmora 并点击 **「仍要打开」**；也可在终端执行 `xattr -dr com.apple.quarantine /Applications/Mitmora.app` 后打开。

每个平台均提供独立 CLI 压缩包，下载后可使用 `SHA256SUMS.txt` 校验完整性。
