# 桌面按应用指定出口实施计划

> 实施时按任务使用 `executing-plans`。明确采用分派方式时使用 `subagent-driven-development`。用复选框跟踪每个可验证步骤。

**目标**　在 Windows、macOS、Linux 的现有 TUN 内按应用指定出口，保留订阅和网络的原有行为。

**架构**　桌面后台编译受管的应用规则，Meow 识别连接与选择出站。GUI 与后台使用已有窗口协议，后台事务负责持久化和热更。

**技术栈**　Rust、Slint、现有桌面后台、Meow `0.30.0-f3`。依据[跨平台应用代理设计](../specs/2026-12-07-cross-platform-application-routing-design.md)的 D1 阶段。

## 全局约束

- 沿用现有 Windows、macOS 14+ 和 Linux 平台、架构与打包合同。真实 TUN 只在可丢弃的原生环境验证。
- 规则只匹配本机 TUN 入站。仅在规则模式、能力已验证且生成了应用规则时按需查询进程。普通订阅继续使用 `find-process-mode: off`。路径以完整规范化映像路径为准，其他路径走普通订阅规则。
- 旧设置默认无应用规则。订阅更新与保存沿用已有事务，保护或全局/直连模式暂停规则。单个动态 provider 节点通过刷新回归后再开放。

## 复查重点

- 同名程序、目录前缀及转义字符，见任务 1 和 2。
- TUN 源地址变换、IPv6、短 UDP、归属失败和订阅进程规则误启用，见任务 1。
- 目标同名变更、失效策略与 UDP 偏好，见任务 2。
- 双窗口提交、订阅切换及热更失败，见任务 3。
- 选择器取消、同名可辨识与现有非 TUN 模式，见任务 4。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `apps/desktop/tests/core_integration.rs`、`scripts/test-proxy-modes.py` | 原生受控流量、安装制品与隔离入口。 |
| Meow-rs `crates/meow-config/src`、`crates/meow-tunnel/src/tunnel.rs` | 独立的受管应用规则载入、按需归属和普通订阅回退。 |
| `crates/client-core/src/desktop_application_rules.rs`、`config/mod.rs` | 应用规则、精确匹配编译和旧设置兼容。复用 `application_rules::Target`。 |
| `crates/client-core/src/controller/mod.rs`、`crates/client-runtime/src/engine/mod.rs` | 读写请求、配置预检与事务。 |
| `crates/desktop-protocol/src/models.rs`、`apps/desktop/src/application`、`crates/client-ui/ui/pages/settings.slint` | 编辑、文件选择、能力与保存状态。 |

## Task 1 验证锁定内核的真实流量

**接口**　沿用 `core_integration` 中的隔离入口和受控对端。新增受管配置字段 `local-application-rules`，接收以现有语法表示的应用规则序列。仅本机 TUN 的规则模式执行该表，普通规则沿用原路由上下文。成功载入后由客户端按已验证的内核制品识别能力。

- [ ] 写 `application_outbound_uses_exact_image_path`。新增两份不同路径、同文件名的客户端夹具。配置一个应用目标和一个默认目标，令两者访问同一地址和端口。断言绑定应用到达指定对端、同名程序到达默认对端。用目录边界和含空格、逗号、Unicode 的路径做同样断言，再显式添加辅助进程并验证它也走所选出口。
- [ ] 用 `find-process-mode: off` 跑控制组，确认应用目标收不到绑定流量。再用限定 `IN-TYPE,TUN` 的全文 `PROCESS-PATH-REGEX` 测试 `strict`。覆盖 IPv4/IPv6、TCP/UDP、端口复用或归属不可用、普通 HTTP/SOCKS 入站。归属未知时预期默认对端收到流量，拒绝以同名进程代替。
- [ ] 本地编译测试入口。通过 `scripts/test-proxy-modes.py` 将同一候选制品和测试程序送入原生隔离环境。脚本加入新用例并保留原有系统代理和 TUN 流量检查。

  ~~~sh
  cargo test --release --locked -p clash-of-rust --test core_integration --no-run
  python3 -B scripts/test-proxy-modes.py --test-binary "$COR_TEST_BINARY" --bundle "$COR_DESKTOP_BUNDLE"
  ~~~

- [x] 在 Meow 写 `managed_app_lookup_does_not_activate_subscription_process_rules`。同一配置放入不匹配的应用规则和普通进程规则，断言主规则、子规则与 provider 规则选路和 `off` 基线一致。用 `cargo test --release --locked -p meow-tunnel managed_app_lookup` 观察失败。
- [ ] 接入独立应用规则表，复用现有编译器与进程查找，在应用匹配内持有临时身份。缺少规则或不匹配时使用未扩充的普通规则输入。普通订阅和覆写只提供其原有规则，受管字段由客户端合成。复跑 Meow 回归和真实流量用例。若归属误配源自宿主权限或原始地址，修对应捕获入口，再记录制品能力。
- [ ] 提交可重跑的夹具与最小修复，记录内核来源和每种连接的实际出站。Meow-rs 变更单独提交，客户端锁定能够通过同一回归的提交。

源码和夹具已通过独立审查。Ubuntu 隔离来宾的普通规则通过 IPv4、IPv6、TCP 和 UDP 对照，受管表的首条 TCP 用例走了普通回退。相同启动器权限无法读取来宾内所有进程的描述符表。Windows 11 26300 x64 隔离来宾使用 Clash `ba321e90` 和 Meow `8a8483ca` 通过普通双栈 TCP/UDP、普通 HTTP/SOCKS 和受管 IPv4 TCP 同名区分。首个受管 UDP 用例走了订阅回退。独立探针确认 Windows 在连接后仍为通配绑定记录通配地址。Linux 和 Windows 的原生门禁保留，macOS 等待原生验收。

## Task 2 生成桌面应用规则

**接口**　新增 `desktop_application_rules::Rule { image_path: String, target: Target, reject_missing: bool }`、`validate(rules: &[Rule]) -> Result<()>` 和 `runtime(source: &str, payload: &str, settings: &Settings, profile: &str, tun_available: bool) -> Result<String>`。在 `Settings` 增加默认空的 `desktop_application_rules`，以订阅 ID 为键。`tun_available` 表示本次实际候选入站是受支持的本机 TUN。

- [x] 写 `desktop_application_rules::tests::exact_path_rule_is_tun_only`。用任务 1 的路径夹具断言 `local-application-rules` 限定 TUN 且匹配完整路径，普通规则顺序与进程查找设置不变。旧设置、空规则、能力不可用、全局、直连和保护场景均无应用规则表。
- [x] 写 `desktop_application_rules::tests::outbound_follows_target_identity`。断言双重绑定拒绝、同名但身份变化的节点按偏好拦截或跟随订阅，组和节点保留原始名称。关闭 UDP 时，绑定的 TCP 路径保留、对应 UDP 命中拦截。
- [x] 在 `client-core` 运行两个测试，确认在实现前缺少模块或行为。实现只编译静态节点、已有策略组、直连和拦截的配置。复用 `application_rules` 的目标枚举与身份校验。对完整路径转义正则及规则语法分隔符，例如将负载中的字面逗号编码为 `\x{2c}`，并关闭默认跨大小写匹配。配置序列用现有 YAML 序列化生成。
- [ ] 用同样命令复验。对运行配置做任务 1 的固定内核预检和流量回归。新增 provider 绑定前另加刷新同名节点、消失、重新出现及 UDP 失效用例。

  ~~~sh
  cargo test --release --locked -p clash-client-core desktop_application_rules
  ~~~

- [x] 提交规则编译和设置兼容。任务 3 接入实际后台之前以编译与测试证据为完成条件。

共享核心 497 项和 Meow 隧道 311 项通过。固定候选内核已通过独立进程的配置预检，仍需完成制品的原生流量回归。

## Task 3 把规则接入后台事务

**接口**　新增 `DesktopApplicationRulesChange { profile: String, expected_source_digest: String, expected_rules_revision: String, rules: Vec<Rule> }`，用控制命令 `DesktopApplicationRules { change }` 调用 `Engine::save_desktop_application_rules(&mut self, change: DesktopApplicationRulesChange) -> Result<()>`。读取结果提供当前订阅、两个版本标识、规则和能力原因。

- [x] 写 `desktop_application_rules_save_is_transactional`。准备旧规则与活动配置，分别提交过期订阅摘要、过期规则代次、热更失败及成功候选。断言前三者保持已保存和已运行版本，成功两者同代更新。验证另一窗口通用设置写入保留应用规则。
- [x] 写 `desktop_application_rules_follow_engine_lifecycle`。覆盖启动、订阅切换及刷新、删除、从 TUN 切至系统代理、保护启停。断言运行配置根据候选接管模式重建，删除订阅同时删除其绑定。配置预览使用相同编译逻辑。
- [ ] 先运行测试取得失败。将编译接入实际 `Engine::profile_payload_with_override` 和受管启停路径，能力来自任务 1 验证过的制品与平台。复用 `commit_profile` 和领域级版本检查。通用 `Settings` 更新入口只保留由专用命令管理的应用规则。
- [x] 运行以下回归，核对受管核心预检、回滚和现有持久化接口。

  ~~~sh
  cargo test --release --locked -p clash-client-runtime desktop_application_rules
  cargo test --release --locked -p clash-client-core desktop_application_rules
  ~~~

- [ ] 提交协议、事务与启动接入。核对 CLI、TUI 和 GUI 连接旧后台时的缺省行为。

后台事务通过独立审查。回环测试覆盖保护、回滚、代理切换和生效状态，Linux 普通子进程验证停止和 Geo 恢复。发布内核的桌面应用分流门禁保持关闭。

## Task 4 交付应用规则编辑和回执

**接口**　窗口协议增加读当前规则、选择文件、提交 `DesktopApplicationRulesChange` 的意图，GUI 接收任务 3 权威快照。文件选择走 `crates/desktop-shell/src/file_dialog.rs` 的宿主能力，结果交后台核验身份。

- [x] 在 `apps/desktop/src/application/ui_tests.rs` 写 `desktop_application_rules_editor_preserves_draft`。断言同名路径可辨识、取消文件选择保留草稿、无变化时保存不可用。冲突与热更失败保留草稿，返回原值可以撤销改动。
- [x] 写 `desktop_application_rules_editor_explains_availability`。断言能力不满足及保护期间可读状态、常规系统代理模式不显示已生效，保存成功后显示后台已生效代次。先运行用例取得失败。
- [x] 在「设置 → 应用分流」增加应用规则入口，使用现有列表、搜索、目标选择和错误反馈组件体系。给新文案维护简体中文与英文。应用选择从完整路径显示稳定名称。退出草稿复用现有保存确认。
- [ ] 运行 `cargo test --release --locked -p clash-of-rust --bin clash-of-rust desktop_application_rules`。按[循环审查](../../loop-workflow.md)在隔离系统操作入口，再用同一候选重复任务 1 流量检查与原有 TUN/系统代理检查。
- [ ] 更新桌面使用说明与能力范围。执行所选桌面同提交 CI、适用安装与清理验证，核对 Android 的共享设置与既有应用规则回归。提交界面与说明并记录各平台的实际覆盖。
