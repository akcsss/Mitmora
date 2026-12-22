<!-- 标题请用 Conventional Commits 英文格式，例如：feat(proxy): support HTTP CONNECT tunneling -->

## 做了什么 / What

<!-- 改了什么、为什么改，以及相关的 issue / what changed and why, and related issues -->

## 怎么测的 / How was it tested

## 检查清单 / Checklist

- [ ] `cargo xtask ci` 全部通过 / passes locally
- [ ] 新功能或修复带测试 / tests added for new behaviour or fixes
- [ ] 没有新增 `unwrap`/`unsafe`/`allow` 例外，或例外都写了原因 / no unexplained `unwrap`/`unsafe`/`allow`
- [ ] 新增第三方依赖时写明理由，许可证在 `deny.toml` 白名单内 / new dependencies are justified
- [ ] 架构或接口变化已更新文档 / docs updated for architecture or interface changes
- [ ] 没有修改本机系统代理、证书库或用户数据目录 / no changes to the real system proxy, certificate store or user data
