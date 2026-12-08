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

默认产物为 `entry/build/default/outputs/default/entry-default-unsigned.hap`。应用图标沿用仓库的 [Clash of Rust 图标](../../resources/icons/app.png)。

## H1 VPN 候选

VPN Extension 要求 API 22 的 `VpnConnection.protectProcessNet()`。它取得出站保护后在同一进程启动内核，从 `profiles/imported.yaml` 准备私有 `runtime/profile-prepared.yaml`，通过认证回环连接校验文件并启用完整配置。配置和所需资源准备完成后，Extension 才请求系统创建 VPN。内核的配置和 `providers/` 缓存位于应用私有 `runtime/` 中。VPN Extension 管理系统接口和原始描述符，Meow 管理用于读写的副本。停止时先停读写并释放描述符，再销毁系统 VPN 并等待内核退出。

H1 准备配置时省略共享运行时生成的 `dns.ipv6-timeout` 默认值。订阅显式提供的值交给 Meow 校验，已保存的 YAML 原文保留。

本地 H1 候选包在独立构建目录的 `entry/libs/arm64-v8a/` 额外放入已核对来源提交和 SHA-256 的 `libflclash_rust.so`。内核须同时导出 `FlClashRunH1`、`FlClashStartTunH1` 和 `FlClashTunActiveH1`，普通导入包可独立构建。H1 会话跳过连接归属查询。核验候选包时，核对 HAP 内 ARM64 库与输入的哈希一致。

在可用的 H1 候选包中导入配置后，可从首页为全部应用连接或断开 VPN。首页先登记启动代次，系统确认启动请求后等待最多 15 秒取得 Extension 回执。`vpnReceipt(filesDir)` 返回当前代次与状态。首页只在 `ready` 代次持有运行锁时显示已连接，进程退出会释放运行锁。失败代次须经首页发起系统停止并确认原生会话已经释放，才能再次连接。应用名单、签名设备、支持的系统版本和真实流量仍待相应验收。
