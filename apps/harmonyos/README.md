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

在可用的 H1 候选包中导入配置后，可从首页连接和断开 VPN。进入「设置 → 应用分流」可选择全部应用、仅选中或排除选中。API 版本或内核不满足 VPN 要求时，设置仍可编辑草稿。应用范围独立于 YAML 保存在应用私有目录中的 `application-scope.json`。未保存的编辑可以撤销。若另一窗口已保存更新，编辑器保留当前编辑，确认后才能基于新的保存版本提交。编辑器支持按本地化应用名和包名搜索已知条目，也可查找完整包名。无法读取应用标签时显示包名。 [华为 ApplicationInfo](https://developer.huawei.com/consumer/en/doc/harmonyos-references/js-apis-bundlemanager-applicationinfo/)

普通手机构建通过 Bundle Manager 读取自身和可见的已知包名。其他应用的身份核验取决于系统授予的可见权限。目录不完整时可编辑或移除已有条目，反选和依赖完整目录的转换不可用。权限不足或查询缺失时标为身份未核实，保存草稿后仍须核实才能连接。授权查询确认卸载的条目保留在草稿，连接时从候选中滤除。「仅选中」至少须有一个可用应用。API 22 名单至多 64 个包名，API 23 起至多 256 个。「仅选中」只传入允许名单，「排除选中」只传入非空的排除名单。全部应用和空排除名单均省略两种名单。 [华为 Bundle Manager](https://developer.huawei.com/consumer/cn/doc/harmonyos-references/js-apis-bundlemanager/) · [华为 Launcher Bundle Manager](https://developer.huawei.com/consumer/en/doc/harmonyos-references/js-apis-launcherbundlemanager/)

连接期间可保存新范围，当前代次继续使用其生效范围。用户断开后，新范围在下次连接时重新核验。首页按已保存的范围版本绑定候选和启动代次，其他窗口在核验期间保存时须重新核对后连接。Extension 在创建系统接口前再次核验，包括先前已确认卸载的条目。系统启动请求确认后，首页等待最多 15 秒取得 Extension 回执。只有持有运行锁的 `ready` 代次可以显示已连接和生效范围，重开应用时从回执恢复。授权拒绝、创建失败或进程退出后保留草稿。各窗口共用启动和停止权限，发起系统停止后须等系统确认及原生会话释放，才能再次连接。

从 `apps/harmonyos` 执行 `ohpm install --all` 后，可用 `hvigorw test -p module=entry -p coverage=false` 运行本地 Hypium 回归。测试注入目录核验结果，系统权限、实际可见范围、VPN 接口和流量仍需在授权隔离设备上验收。普通签名包的应用目录权限和活跃连接安全替换尚无真机回执。
