# 原生鸿蒙应用代理实施计划

> 实施时按任务使用 `executing-plans`。明确采用分派方式时使用 `subagent-driven-development`。用复选框跟踪每个可验证步骤。

**目标**　先交付可安装的 ARM64 原生鸿蒙 HAP 和应用范围，再在已核实权限的 API 23 及以上设备开放按应用出口。

**架构**　ArkTS 宿主管理 VPN 与界面，共享 Rust 模块处理配置和范围校验。VPN Extension 通过锁定 Meow C ABI 提供描述符，H2 再接入连接 UID 与包名回调。

**技术栈**　ArkTS、Network Kit、Rust、N-API、Meow `0.30.0-f3`、HarmonyOS 命令行工具。依据[跨平台应用代理设计](../specs/2026-12-07-cross-platform-application-routing-design.md)的 H1 和 H2 阶段。

## 全局约束

- 普通开发签名的 ARM64 HAP 在可丢弃的原生鸿蒙设备验收。H1 支持本地 YAML、连接、应用范围和重开恢复。发布范围按实际系统版本、签名及权限记录。
- H1 的 VPN 范围由系统决定。仅选中须有已核实应用，名单相斥，全部模式省略两种名单。H2 使用 API 23 及以上的公开归属接口以及获准的包名映射。H1 能力独立计算。
- 平台编译目录、构建缓存和制品与桌面、Android 隔离。所需签名材料从官方网页下载，凭据与设备标识不进入提交。原生出站保护在内核启动之前就绪。

## 复查重点

- 空名单、已卸载应用和受限目录，见任务 1、3。
- H1 每条连接进入无消费的归属队列，见任务 2。
- 文件导入失败或 VPN 重建失败后遗留描述符或假连通，见任务 2、3。
- 共享 DNS 路径及普通签名 HAP 的实际安装，见任务 4。
- 归属请求迟到、UID 复用和组失效，见任务 5。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `crates/client-core/src/application_scope.rs` | H1 与 D2 共用的范围模型和空范围校验。 |
| `apps/harmonyos/entry/src/main/ets`、`entry/src/main/module.json5` | 原生界面、VPN Extension、权限与应用目录。 |
| `apps/harmonyos/native/src`、`entry/src/main/cpp` | Rust 配置与持久化、N-API 桥接、Meow ABI 适配。 |
| `apps/harmonyos/entry/src/test`、`entry/src/ohosTest`、`apps/harmonyos/README.md` | 本地用例、真机流程和原生流量验收，以及构建与能力说明。 |
| Meow-rs `integrations/flclash/src/ohos.rs` 和 `mobile_tun.rs` | 确认及补齐 VPN 描述符、连接归属和生效代次契约。 |

上表的 `entry` 路径均在 `apps/harmonyos` 下。H1 的 native manifest 声明独立 workspace 与锁文件。后续纳入共享 workspace 时，按[平台编译边界](../../development.md#平台编译边界)核对每个显式构建范围。

## Task 1 共享范围与鸿蒙宿主

**接口**　在 `application_scope.rs` 定义 `ScopeMode { All, Only, Exclude }` 和 `Scope { mode: ScopeMode, app_ids: BTreeSet<String> }`。`Scope::for_apply(&self, verified: &BTreeSet<String>, confirmed_absent: &BTreeSet<String>) -> Result<Scope>` 滤除已确认卸载项，遇到无法核实的身份或空 `Only` 返回错误。`Scope` 默认全部，序列化以 `all`、`only`、`exclude` 为模式值。

- [x] 写 `application_scope::tests::only_requires_verified_ids`。断言只有已卸载项目的 `Only` 返回错误。`Exclude` 滤除已确认卸载项，遇到暂时不可见项目时返回错误并保持已应用范围。`All` 忽略旧名单，默认反序列化保留旧行为。运行 `cargo test --release --locked -p clash-client-core application_scope`，确认实现前缺失。
- [x] 实现范围校验。鸿蒙在向系统提交前以包名与实际 API 限制校验名单大小，API 23 前的字段上限按官方接口当前值验证。已保存条目可继续显示、按用户操作移除。按同一命令复验 D2 可用的共享模型。
- [x] 新建 `apps/harmonyos` 的 ArkTS 入口与 VPN Extension，加入独立 Rust manifest。对 `prepare_profile_yaml(source: &str, prefs: &Settings) -> Result<String>` 写无效 YAML、旧设置和可用本地订阅用例。复用 `client-core` 解析和持久化，配置经移动端允许的入站与文件路径校验，用户文件复制到应用私有目录。
- [x] 用 `cargo test --release --locked --manifest-path apps/harmonyos/native/Cargo.toml prepare_profile_yaml` 验证候选导入。再运行 `hvigorw assembleHap --mode module -p product=default -p buildMode=debug --type-check --no-daemon`，确认能生成 ARM64 HAP。工具链命令见[华为命令行构建](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/ide-hmos-command-line-building-app/)。
- [x] 提交共享范围校验、宿主和导入契约。`40deef2a` 已核对 SDK 26 生成的无签名 ARM64 HAP，最低部署 API 为 22。最低实机系统版本由任务 4 核实。

## Task 2 接通 Meow、VPN 与连接回执

**接口**　ArkTS 向 VPN Extension 提交配置及请求代次。`NativeCore` 在 `apps/harmonyos/native/src/core.rs` 封装 `validate_config`、`apply_config`、`start_tun`、`stop_tun` 和 `stop_core`。Meow 私有 IPC 使用已有 `validateConfig`、`updateConfig` 及认证握手，VPN Extension 维护真实运行代次。

- [x] 写 `harmony_core_lifecycle_does_not_leak_tun`。使用可替换的 ABI 执行槽验证控制连接失败、配置非法、保护出站失败、TUN 创建失败及重复停止。断言初始 fd 和复制 fd 各由其拥有者释放一次，旧连接状态如实报告。
- [x] 写 `harmony_core_h1_skips_connection_owner_wait`。验证没有已启用应用规则时，使用原生数据路径发起 TCP/UDP，归属队列无请求，连接无归属超时等待。`FlClashStartTun` 目前传入共享 `OwnerBroker`。若基线误入队，在 Meow 添加会话级开关并兼容现有调用方。当前 H1 显式关闭，H2 仅在需要归属时启用。
- [x] 先运行 `cargo test --release --locked --manifest-path apps/harmonyos/native/Cargo.toml harmony_core_` 取得失败，再按 C ABI 实现有界 N-API 桥。控制端只绑定回环，使用现有私有认证协议。先让 `protectProcessNet` 成功，再在线程内启动 `FlClashRun`。停止先释放内核发包与读包，再关闭系统 VPN 并等待工作线程。
- [ ] 在固定 Meow 源树使用独立目标目录，执行 `bash integrations/flclash/build-mobile.sh aarch64-unknown-linux-ohos "$COR_HARMONY_NATIVE_OUT"`。核对 ELF ABI、导出符号及来源提交。复跑宿主用例并打包 HAP，确认 VPN 就绪且使用受控对端实际代理。ABI 行为见[Meow 鸿蒙宿主手册](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/docs/flclash-core.md#harmonyos-c-abi)。
- [ ] 提交桥接、失败回收与运行状态。Meow 若有修复，先单独验证并更新固定来源，再使用对应构建制品。

候选源码已通过独立审查。Clash `c08fdcce` 与 Meow `90ae91df` 完成宿主生命周期回归、回环 IPC 与数据夹具验证、SDK 26 无签名 ARM64 HAP 构建和内核 ABI 校验。生产内核更新与真实 VPN、系统权限和受控流量仍待隔离设备验收。

## Task 3 应用目录、名单和重连

**接口**　`entry/src/main/ets/vpn/ApplicationScope.ets` 将共享 `Scope` 转成 `VpnConfig`。`toVpnApplicationLists(scope: Scope): VpnApplicationLists` 在 `Only` 仅产出 `trustedApplications`，`Exclude` 非空时仅产出 `blockedApplications`，`All` 和空 `Exclude` 省略两者。应用范围和当前生效代次由 VPN Extension 持有。

- [x] 写 `scopeConfigEmitsOnlyOneList`，分别检查三种模式、排除空名单和达到平台上限。写 `scopeReconnectKeepsLastAppliedOnFailure`，注入目录权限不足、条目卸载、授权取消、VPN 拒绝重建和重启。覆盖全部应用及识别缺失状态。
- [x] 先运行失败用例。使用系统可见的应用目录加包名做核验，清单不完整时禁用补集操作。新增范围编辑、搜索、撤销、保存和已应用回执。在仅选中清单为空时禁止连接，界面提示需要选择可用应用。
- [x] 重建时先验证新名单，留住旧读包和系统接口到必要的切换点。仅在平台可保证替换后确认就绪时自动重连。失败后恢复旧连接，无法恢复时显示停止，回收候选并保留待应用草稿。
- [ ] 用 `hvigorw test -p module=entry -p coverage=false` 运行本地宿主测试。在已授权隔离设备从 UI 操作全部、仅选中和排除选中，核对有效代次改变、空名单拒绝和重开恢复。真机自动化用 `hvigorw onDeviceTest -p module=entry -p coverage=false -p "device=$COR_HARMONY_DEVICE"` 绑定指定设备。 [华为真机测试命令](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/ide-instrument-test/)
- [ ] 提交 H1 范围和界面。保留正常签名权限下目录可见程度的实际记录。

候选源码 `913e685a` 已通过独立复查、26 项 Rust 宿主测试、3 项 Hypium 本地测试和 SDK 26 无签名 ARM64 打包。连接期间保存的范围留待下一次连接，只有当前 VPN 代次就绪后才标为生效。普通签名设备的目录可见性、名单实际接管和活跃连接替换仍待设备验收。

## Task 4 验收并封存 H1 候选

**接口**　同提交 ARM64、普通开发签名 HAP 和两个测试应用访问同一受控地址。测试记录活动 VPN 接管、系统出口、DNS 路径、配置存档与卸载后的网络状态。

- [ ] 在同提交构建签名 HAP，使用 `hdc -t "$COR_HARMONY_DEVICE" install "$COR_HARMONY_HAP"` 安装到隔离真机。从文件选择器导入用户样式的本地 YAML。验证应用退出重开、系统主动停止和重新连接后的配置及状态。 [华为 hdc 安装命令](https://developer.huawei.com/consumer/cn/doc/HarmonyOS-Guides/hdc/)
- [ ] 验证三种范围模式的 IPv4 TCP/UDP、受支持时的 IPv6、直接系统 DNS 与可归属 DNS。共享解析器场景记录系统路径，确认排除应用的 DNS 与启用接管前一致。
- [ ] 验证普通签名下系统 VPN 授权、应用清单能力，记录最低已验系统和 API 版本。回归导入损坏配置、系统拒绝新 VPN 及停止后的状态恢复。
- [ ] 更新 `apps/harmonyos/README.md` 与仓库平台说明，列出 H1 功能、构建方式和覆盖证据。对共享代码运行 Android 同提交的适用回归。提交 H1 说明与验收索引，按原项目发布约束处理公开分发。

文档提交 `332c8547` 和本地候选封存已通过独立复查。沿用 Clash `913e685a` 与 Meow `90ae91df` 的无签名 HAP，核对了文档提交的构建输入、实际包摘要和内核导出。16 项共享 Rust 宿主回归通过。普通签名真机和 Android 同提交 APK 与设备 CI 待验收。

## Task 5 接入 H2 连接归属与应用出口

**接口**　VPN Extension 处理 `FlClashTakeOwners` 返回的 `{ id, protocol, local, remote }`，通过 `resolveOwner(request: OwnerRequest): Promise<ResolvedOwner | undefined>` 取得当前 VPN 原始地址对应的 UID 和包名。把识别和代次结果送回 `FlClashResolveOwner`。编辑命令 `saveApplicationRules` 提交 `{ profileId, expectedSourceDigest, expectedRulesRevision, rules }`，用共享 `application_rules::Rule` 和 `Target` 校验包名与出口。运行规则遵循 Android 的模式、目标与失效语义。

- [ ] 写 `harmony_owner_capability_requires_api_and_permission` 和 `harmony_owner_rejects_stale_identity`。断言 API 23 以下与缺少包名映射时 H1 仍可用，超时、旧代次回包、卸载后 UID 复用和 UDP 本地端口歧义均返回未知。共享 UID 仅在可核实同一规则时支持。
- [ ] 写 `harmony_application_outbound_preserves_policy`。两个已接管应用分别命中节点和策略组，未绑定、身份未知以及全局/直连模式按原配置。节点消失验证默认拦截或跟随订阅。覆盖并发提交旧摘要、保护状态、UDP 受限与 Fake-IP 查询保持原始连接元组。
- [ ] 先运行 Rust 与 ArkTS 对应测试取得失败。用 Network Kit 和 Bundle Manager 实现归属，按 VPN 代次有界地消费回调。仅当前规则需要且权限已确认时启用归属。Meow 复用现有移动元数据接口完成路由。若锁定 ABI 缺少保存、热更或目标失效语义，在 Meow 的鸿蒙桥接补回归并实现必要的通用能力。按已有 Android 配置编译约定复用目标校验。
- [ ] 复跑 `cargo test --release --locked --manifest-path apps/harmonyos/native/Cargo.toml harmony_` 和 `hvigorw test -p module=entry -p coverage=false`。在 API 23 及以上普通签名真机跑两个真实应用及受控 TCP/UDP，记录签名权限、双栈命中、目标回退和重新连接。若系统 UDP 接口回退到本地地址时无法区分归属，保留 H1 与已验证的出口协议能力，界面展示受限协议。用 API 低于 23 或明确拒绝授权的环境复验 H1 范围和 H2 限制。
- [ ] 交付管理应用规则入口及使用说明。完成同提交的 Android 规则回归，记录已验系统和签名组合。通过动态 provider 刷新专项后再开放单个 provider 节点的直接绑定。提交 H2 规则、宿主和验收证据。
