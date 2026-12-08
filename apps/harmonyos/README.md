# HarmonyOS 本地构建

这个宿主目前提供本地 Clash YAML 导入。文件选择器打开用户授权的文件，Rust 在后台校验 UTF-8、10 MiB 上限和配置内容，再原子替换应用私有目录中的 `profiles/imported.yaml`。应用再次启动时从该目录读取并校验原文。导入失败会保留上次保存的文件。

导入支持 HTTP(S) 代理及规则集合和内联规则集合。HTTP(S) 集合的缓存位于应用私有的 `providers/` 目录。省略路径时由应用生成文件名，冲突路径会在导入时被拒绝。依赖本地文件的集合、HTTP 动作与 Geo 文件路径会被拒绝。移动 VPN 负责系统路由，准备后的 YAML 使用回环 DNS 并关闭内核 TUN。

## 构建未签名 ARM64 HAP

安装 HarmonyOS API 26 命令行工具和 Rust `aarch64-unknown-linux-ohos` target。交叉编译时使用 SDK 的 Clang、sysroot 和 CMake toolchain。Android、桌面与 HarmonyOS 分别使用自己的 Cargo 目标目录。 [华为命令行构建](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/ide-command-line-building-app/)

从仓库根目录构建原生静态库，其中 `CARGO_TARGET_DIR` 是 HarmonyOS 专用的绝对路径。

```sh
cargo build --release --locked --manifest-path apps/harmonyos/native/Cargo.toml \
  --target aarch64-unknown-linux-ohos --target-dir "$CARGO_TARGET_DIR"
```

把 `COR_HARMONY_NATIVE_ARCHIVE` 设为该目录下 `aarch64-unknown-linux-ohos/release/libclash_harmonyos_native.a` 的绝对路径，再从 `apps/harmonyos` 运行 Hvigor。

```sh
ohpm install --all
hvigorw assembleHap --mode module -p product=default -p module=entry@default \
  -p buildMode=debug --type-check --no-daemon
```

默认产物为 `entry/build/default/outputs/default/entry-default-unsigned.hap`。模块包含 VPN Extension 声明，VPN 生命周期、应用名单查询和签名设备验证由后续实现接通。应用图标沿用仓库的 [Clash of Rust 图标](../../resources/icons/app.png)。
