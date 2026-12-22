# 参与贡献 / Contributing

感谢你愿意参与 Mitmora！Issues and pull requests in English or Chinese are welcome.

## 开发流程 / Development Workflow

```bash
cargo xtask ci               # Run before opening a PR (fmt, check-layers, clippy, tests, deny)
cargo xtask check-layers     # Verify workspace crate layering rules
cargo test -p mitmora-proto  # Run tests for a single crate
cargo run -p mitmora-desktop # Launch the desktop app
```

Prerequisite: `cargo install cargo-deny --locked`.

## 规范摘要 / Guidelines

- **单向分层 / Layering**：依赖方向由 `cargo xtask check-layers` 在 CI 中强制校验（规则与各部分的职责见[架构文档](docs/ARCHITECTURE.md)）。
- **测试 / Testing**：新功能和 bug 修复需配套回归测试；测试不得修改本机真实系统代理、证书库或用户数据目录。Windows 上默认不监听局域网地址，以免防火墙逐个询问测试程序；CI 会测这部分，本地需要时设置环境变量 `MITMORA_TEST_LAN=1`。
- **新依赖 / Dependencies**：确认维护状态与许可证（需符合 `deny.toml` 白名单），并在 PR 中说明原因。
- **语言 / Language**：代码、注释、提交信息使用英文；界面文本统一通过 `crates/mitmora-ui/assets/locales/` 管理。
- **提交规范 / Commits**：使用 [Conventional Commits](https://www.conventionalcommits.org/)（例如 `feat(proxy): ...`、`fix(ui): ...`），单提交只做一件事。

## 行为准则 / Code of Conduct

参与本项目即表示同意遵守 [行为准则 / Code of Conduct](CODE_OF_CONDUCT.md)。
