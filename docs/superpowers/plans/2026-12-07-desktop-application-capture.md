# 桌面原生应用接管实施计划

> 实施时按任务使用 `executing-plans`。明确采用分派方式时使用 `subagent-driven-development`。用复选框跟踪每个可验证步骤。

**目标**　在 Windows、macOS 和 Linux 逐端交付应用接管范围，被排除的应用沿用系统网络和 DNS。

**架构**　后台统一管理范围、状态和切换，平台适配器在原生捕获处做应用选择。Meow 接收受管流的可信身份并执行 D1 的应用规则。

**技术栈**　Rust、Slint、Meow、WFP ALE、Network Extension、cgroup v2 与 nftables。依据[跨平台应用代理设计](../specs/2026-12-07-cross-platform-application-routing-design.md)的 D2 阶段。

## 全局约束

- D1 的精确身份与出站验收是接入前提。使用[鸿蒙计划](2026-12-07-harmonyos-application-routing.md)任务 1 的共享范围模型，桌面无需依赖 HAP 或鸿蒙权限。
- 接管方式与本实例的系统代理、全局 TUN 互斥。排除应用维持系统网络和 DNS。仅对系统确认属于范围的流量接管，受管分类中归属错误的连接阻断并计数。
- 平台是否开放由安装制品的系统权限、身份和实际 TCP/UDP/DNS 结果决定。开发、签名和测试遵守原有平台与授权约束。

## 复查重点

- 旧 `cor proxy off` 无法释放新增捕获，见任务 1。
- 普通入站伪造应用身份或端点，见任务 2。
- 装载权限变化、签名拒绝及崩溃后残留，见任务 3、4。
- 既有 Linux 进程、子进程和同 UID 的其他应用，见任务 5。
- 两个应用共享系统解析器且后台切换失败，见任务 6。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `crates/client-runtime/src/engine/application_capture.rs`、`crates/client-runtime/src/engine/mod.rs` | 范围事务、活跃捕获及回滚。 |
| `platform/windows/application_capture.rs`、`platform/macos/application_capture.rs`、`platform/linux/application_capture.rs` | 各平台原生接管适配器，路径均相对于 `crates/client-runtime/src`。 |
| Meow-rs 的 `crates/meow-listener/src`、`crates/meow-tunnel/src` | 可信来源经入站传递至选路。 |
| `apps/desktop/tests/core_integration.rs`、`scripts/test-proxy-modes.py` | 隔离流量和权限验收。 |
| `crates/desktop-protocol/src/models.rs`、`crates/client-ui/ui/pages/settings.slint` | 范围编辑与运行状态。 |

## Task 1 接管范围事务

**接口**　后台增加 `CaptureChange { scope: Scope, expected_revision: u64 }`、`CaptureSnapshot { saved: Scope, applied: Option<Scope>, revision: u64 }`，接入 `Engine::apply_application_capture(&mut self, change: CaptureChange) -> Result<CaptureSnapshot>`。`Scope` 来自共享范围模型。新增捕获状态使用向后兼容的附加字段，原系统代理和 TUN 模式字段继续描述各自的运行状态。

- [x] 写 `application_capture_switch_rolls_back_on_rejection`，用可注入的适配器验证旧代次、空「仅选中」、排除条目暂时不可见、授权拒绝、启动失败和提交失败。不生效的候选保持原捕获。恢复失败时报告停止且释放候选。
- [x] 写 `application_capture_legacy_off_releases_owned_resources`。断言旧版关闭命令停止本实例应用接管，从应用接管切回 TUN 或系统代理仅保留一个活动入口，保护启停后恢复原应用范围。
- [x] 先运行 `cargo test --release --locked -p clash-client-runtime application_capture` 取得失败。实现准备、切换、就绪回执、持久化和回滚，只有后台可以持有活跃捕获。适配器回报实际能力、应用清单和生效代次。
- [x] 复跑测试。显式注入崩溃和跨窗口并发状态，确认新的会话拒绝旧范围修改。
- [x] 提交事务与兼容协议，平台能力在原生用例通过后开放。

候选 `4c6f4c68` 已通过独立复查、10 项定向回归和 687 项 Windows 编译范围测试。后台区分保存版本和原生会话租约。平台能力开放及原生资源异常退出回收由对应适配器和隔离环境验收。

## Task 2 受管流接入 Meow

**接口**　待移交的流携带协议、原始本地与目的地址、受核实应用身份和捕获代次。平台适配器使用仅限本机授权进程的入口交给 Meow，内核按可信入站来源填充 `Metadata`。桌面应用规则编译同步增加该入站条件。

- [x] 写 `managed_application_ingress_isolated_from_mixed_proxy`。断言受管流继承应用出站，同一目标的普通 HTTP/SOCKS 流仍按订阅。普通连接携带形似身份的字段时按普通入站处理。
- [x] 写 `managed_application_ingress_rejects_stale_session`。断言捕获重启后旧代次或未通过授权的流无法进入受管入站，原始目的地址在 Fake-IP 回查前参与归属。
- [x] 在 Meow 的 `meow-listener` 与 `meow-tunnel` 现有测试中取得失败，再通过平台适配器与后台约定的本机受限传输复用已有转发和元数据结构。检查地址、长度、所有权和关闭语义。
- [x] 在 Meow 源树运行 `cargo test --release --locked -p meow-tunnel managed_application_ingress`，再运行 `cargo test --release --locked -p clash-client-core desktop_application_rules`。原 TUN 与控制器路径保持通过。
- [ ] 提交 Meow 通用入口与客户端编译接入，分别记录固定来源与安装制品证据。

Clash `431d432b` 和 Meow `c5719be7` 的可信入口源码已通过独立复查。定向回环覆盖普通 HTTP/SOCKS、原始端点、旧租约、受管诊断和出站排空。普通 TrustTunnel H3 UDP 通过回环，受管 H3 UDP 仍受能力限制。原生私有传输及候选安装制品由任务 3–5 验收。

## Task 3 Windows 原生接管

**接口**　`windows::application_capture` 用平台应用身份匹配范围，经既有服务授权入口管理捕获。测试函数为 `application_capture_windows`。

- [ ] 在隔离 Windows 来宾新增用例。两个应用和一个同名副本访问同一 TCP/UDP 对端，断言仅选中、排除选中及同名区分。验证授权拒绝、归属错误、内核重启和服务退出后的规则回收。
- [ ] 在基线上运行 `cargo test --release --locked -p clash-of-rust --test core_integration application_capture_windows -- --exact`，确认缺少受管入站的用例失败。核对 WFP ALE 可取得的应用身份与 IPv4/IPv6 重定向契约。
- [ ] 实现 WFP 适配器，出站保护与分类规则由固定助手管理。依赖签名组件时纳入正常安装和卸载的授权路径。使用可识别的本实例资源，切换时仅回收本实例创建的规则。
- [ ] 复跑原生用例并在同候选安装包验证 TCP、UDP、DNS 与卸载。要求代理目标、系统目标和外部防火墙状态都符合预期，再记录已验证架构。
- [ ] 提交适配器和回归证据，按能力开放 Windows 范围入口。

## Task 4 macOS 原生接管

**接口**　`macos::application_capture` 管理签名的透明代理扩展，按系统提供的源应用归属选择接管。测试函数为 `application_capture_macos`。

- [ ] 在可丢弃 macOS 原生环境加入用例。验证所选应用与不同签名标识的同名应用、TCP/UDP 放行、DNS 行为、取消系统授权、扩展停止和重新登录。
- [ ] 运行 `cargo test --release --locked -p clash-of-rust --test core_integration application_capture_macos -- --exact`，确认基线缺少应用接管。用与分发一致的签名和 entitlement 核实目标系统版本可提供来源身份。
- [ ] 用 `NETransparentProxyProvider` 交付受管连接。已明确排除的连接交由系统处理。受管分类的身份失败按统一策略处理。现有特权助手、DNS 状态恢复和安装入口仍复用同一生命周期。
- [ ] 复跑用例并验证普通分发方式安装后的系统授权、Intel/Apple silicon 的适用范围，以及扩展停用后恢复系统 DNS。
- [ ] 提交系统适配与回归证据。仅在已验证的系统与签名组合开放。

## Task 5 Linux 原生接管

**接口**　`linux::application_capture` 将已核实的应用映射为受管 cgroup，使用现有受管网络助手设置捕获路由。测试函数为 `application_capture_linux`。

- [ ] 在隔离 Linux 来宾加入同 UID 两应用、已运行进程、子进程、归属查询错误、网络切换用例。断言指定范围走指定接管，其他连接和 DNS 不改变系统路径。
- [ ] 运行 `cargo test --release --locked -p clash-of-rust --test core_integration application_capture_linux -- --exact`，确认基线无法按范围区分。核实目标环境可稳定识别 cgroup 和正常未命中。
- [ ] 实现 cgroup v2 与 nftables 路由适配，复用现有 TUN 授权和路由恢复。验证本机允许的标记与表归属。已启动应用身份不可确认或目录不完整时只开放已证实支持的操作。
- [ ] 复跑原生用例。检查进程重开、不同会话、IPv4/IPv6、规则卸载和系统解析路径，记录适用发行版及桌面环境。
- [ ] 提交适配器和回归证据。通过实际验证的平台组合可启用。

## Task 6 范围编辑与端到端验证

**接口**　GUI 从 `CaptureSnapshot` 取得已保存和生效范围，从后台取得可用模式与原因。槽位只提交 `CaptureChange`，已有的 TUN 与系统代理入口继续通过原命令。

- [ ] 写 `desktop_application_capture_editor_waits_for_effective_state`。覆盖应用清单不完整、空「仅选中」、选中应用卸载、无变化草稿，以及后台先保存后就绪的状态展示。
- [ ] 增加双 DNS 夹具。显式 DNS 套接字可归属时断言选中应用走代理设置且排除应用走系统设置。用共享系统解析器运行另一轮，确认排除应用的实际解析与隔离来宾基线一致。
- [x] 先让窗口测试失败，再接入「应用接管」入口、范围编辑、系统授权反馈与相应翻译。撤销、错误和退出均复用现有草稿行为。
- [ ] 运行 `cargo test --release --locked -p clash-of-rust --lib desktop_application_capture`。在对应平台先人工操作再跑受控对端与 DNS 用例。复验 D1、内核恢复、权限清理和旧客户端的停止命令。
- [ ] 更新桌面使用、诊断、配置与权限文档，执行同提交适用检查。发布能力按安装制品通过的组合列出。提交界面和验收记录。

## Task 6 界面、Unix 契约对齐与 Meow 固定说明（当前工作树）

- 已完成 `clash_client_core::capture_wire`（`CWP1`/`ACT1`/`MAF1`、`MEOW_CLASH_CAPTURE_INSTANCE`）抽取并接入 Windows Capture 服务，Linux（`SO_PEERCRED`）与 macOS（`LOCAL_PEERPID`）已完成 Unix 传输契约对齐，但两平台原生能力门禁与签名资格仍保持关闭直至真机/来宾环境验收。
- 已完成桌面「设置 → 网络 → 应用接管」（`modal == 19`、`CaptureChange`/`CaptureSnapshot`、`EmptyOnly`/无效路径校验、未确认/过滤计数展示、脏草稿确认、协议 `PROTOCOL = 35` 往返与双语翻译）。
- `Cargo.toml`、`Cargo.lock` 与 `.github/build-versions.json` 保持固定在已推送的 `meow-rs` `b570e3d5cd0ed991e29fddd355797a0b9ff8587b`；后续固定步骤见[内核备选方案评估](../../core-alternatives.md#meow-rs-更新固定清单)。
