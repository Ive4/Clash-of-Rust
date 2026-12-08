# 桌面 GFWList PAC 订阅实施计划

> **For agentic workers**　逐项使用 `executing-plans`。经确认采用分派时使用 `subagent-driven-development`。用复选框跟踪验证。

**Goal**　桌面用户能使用 GFWList 来源、更新它并验证某个域名的代理决策。

**Architecture**　共享层将 AutoProxy 转成经过校验的匹配规则。桌面后台持有生效副本与最后成功缓存，使用现有的本机 PAC 服务和原生代理恢复路径。

**Tech Stack**　Rust、`base64`、`sha2`、Tokio、Slint、`cor`。

**Spec**　[功能设计中的 PAC 订阅](../specs/2026-12-07-flclashx-feature-adoption.md#pac-订阅)。

## Global Constraints

- 从具备基础 PAC 行为的主线提交开始。复核时主线为 `21e59319`，基础 PAC 仍在 `b2dda6dd`。记录实际基线并在隔离环境跑已有生命周期回归。
- 真实代理测试只在可丢弃环境运行。
- 提供「内置默认」和「GFWList 订阅」。HTTPS 输入。上限为 1 MiB 原文和 1 MiB 解码后内容，默认每 6 小时检查，可停用自动更新。
- 本机地址和 `@@` 优先直连。命中交给 Meow mixed 端口，未命中直连。解析或刷新失败保留原来源和最后成功内容。保护锁定时暂停变更。

## Review Focus

- 折行 Base64 和带 BOM 的明文得到同一组规则，见任务 1。
- 相似域名按边界处理，路径条件缺失时按传入 URL 判断，`@@` 优先直连，见任务 1。
- 用户换源时丢弃旧下载结果，见任务 2。
- 原生系统代理拒绝新地址时旧 URL 继续可用，见任务 2。
- 界面和命令展示实际生效的版本，见任务 3。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `crates/client-core/src/pac_rules.rs`、`lib.rs` | 规则解析、预览与 PAC 生成。 |
| `crates/client-runtime/src/engine/pac.rs`、`engine/pac_subscription.rs`、`engine/mod.rs` | 版本化服务、下载、缓存与代理应用。 |
| `crates/client-runtime/src/control/{mod,dispatch,subscriptions}.rs` | 后台协议、保护校验与每 6 小时调度。 |
| `crates/client-ui/ui/pages/network.slint`、`crates/desktop-protocol/src/models.rs`、`apps/desktop/src/application/{intents,presentation}.rs`、`apps/cli/src/{args,commands}.rs` | 设置、查看状态和预览。 |
| `docs/network-paths.md`、`docs/cli/runtime.md` | 桌面与命令入口、路径规则和更新语义。 |

### Task 1　解释和编译 AutoProxy

**Files**

- 新增 `crates/client-core/src/pac_rules.rs`
- 修改 `crates/client-core/src/lib.rs`
- 测试 `crates/client-core/src/pac_rules.rs`

**Interfaces**

- 使用 `base64` 对明文和 Base64 夹具提供字节解码。设计中固定的 AutoProxy 样本和格式限制。
- 提供 `Decision { Direct, Proxy }`，`Rules::parse(bytes: &[u8]) -> Result<Rules>`，`Rules::decide(&self, url: &str, host: &str) -> Decision`，`Rules::counts(&self) -> (usize, usize)`，`Rules::render(&self, mixed_port: u16) -> Result<String>`。计数顺序为总规则、例外。

- [ ] **第 1 步　写解析、决策和脚本回归**

  在 `pac_rules::tests` 写 `autoproxy_encodings_and_size_limits`、`exceptions_win_and_patterns_respect_boundaries`、`pac_generated_js_agrees_with_preview` 与 `frozen_list_is_accepted`。用 BOM、折行 Base64、无效头部、1 MiB＋1 字节、两种已确认的正则形状和未识别正则覆盖格式。`frozen_list_is_accepted` 使用 `COR_PAC_GFWLIST_FIXTURE`，脚本测试在 `COR_PAC_NODE` 指定的本地 Node 下运行。外部夹具缺失时仍执行内联样例。

  ~~~rust
  let rules = Rules::parse(b"[AutoProxy 0.2.9]\n||example.test\n@@||local.example.test")?;
  assert_eq!(rules.counts(), (2, 1));
  assert_eq!(rules.decide("http://sub.example.test/", "sub.example.test"), Decision::Proxy);
  assert_eq!(rules.decide("http://local.example.test/", "local.example.test"), Decision::Direct);
  assert_eq!(rules.decide("http://fakeexample.test/", "fakeexample.test"), Decision::Direct);
  assert_eq!(frozen_rules.counts(), (4_468, 33));
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core pac_rules::tests
  ~~~

  预期缺少解析接口，或域名边界与例外断言失败。

- [ ] **第 3 步　实现受控的匹配与生成**

  在 `pac_rules.rs` 实现上述接口。把域名锚定、URL 前缀、通配符和分隔符解析为字面量匹配数据。将冻结样本中两种正则形状改写为对结构和主机长度有界的判断。遇到未知语法返回行号。内置环回优先直连，随后处理 `@@`。Rust 预览和固定 JS 匹配函数按同一顺序读序列化数据。Node 夹具只运行本任务生成的脚本，供给 PAC 内建函数并限制求值时间。路径夹具覆盖 HTTP 和浏览器传入根路径的 HTTPS。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core pac_rules::tests
  ~~~

  预期内联格式和匹配回归通过。

- [ ] **第 5 步　验证冻结规则与生成脚本**

  ~~~bash
  pac_fixture_dir="$(mktemp -d)"
  curl --fail --silent --show-error "https://raw.githubusercontent.com/gfwlist/gfwlist/ed9785b06db17e4d7b3c76224939361422227c1d/gfwlist.txt" -o "$pac_fixture_dir/gfwlist.txt"
  COR_PAC_GFWLIST_FIXTURE="$pac_fixture_dir/gfwlist.txt" COR_PAC_NODE=node CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core pac_rules::tests
  ~~~

  预期真实样本计数为 4,468 和 33，完整 URL 和主机输入案例的 JS 结果与 Rust 一致。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/lib.rs crates/client-core/src/pac_rules.rs
  git commit -m "feat(pac): compile AutoProxy rules"
  ~~~

### Task 2　下载、缓存与切换

**Files**

- 新增 `crates/client-runtime/src/engine/pac_subscription.rs`
- 修改 `crates/client-runtime/src/engine/mod.rs`、`crates/client-runtime/src/engine/pac.rs`、`crates/client-runtime/src/control/subscriptions.rs`
- 测试 `crates/client-runtime/src/engine/pac.rs`、`crates/client-runtime/src/engine/pac_subscription.rs`

**Interfaces**

- 使用 任务 1 的 `Rules::parse`、`Rules::render`、`Rules::counts`。现有 `subscription::routes::{client_builder, download_routes, Route::apply}`、后台视图版本与 PAC 原生恢复入口。
- 提供 `PacSource { Builtin, Subscription { url: Url, auto_update: bool } }`；`PacStatus { source: PacSource, revision: Option<String>, rules: usize, exceptions: usize, last_success_unix: Option<u64>, last_error: Option<String> }`。
- 提供 `async fn set_pac_source(shared: &Arc<tokio::sync::Mutex<Engine>>, source: PacSource, expected: u64) -> Result<PacStatus>`，`async fn refresh_pac(shared: &Arc<tokio::sync::Mutex<Engine>>) -> Result<PacStatus>` 和 `Engine::pac_status(&self) -> PacStatus`。

- [ ] **第 1 步　写更新与原生切换回归**

  在 `pac_subscription.rs` 写 `pac_refresh_preserves_cache_on_error_and_stale_download`。让 HTTPS 夹具失败、错格式、切源后旧请求迟到及停止保护时的候选失效。再在 `pac.rs` 写 `pac_native_switch_preserves_old_url_on_rejection`。代理替身在成功与失败两次观察新旧 URL，另覆盖重复刷新、端口变化和原位退出。

  ~~~rust
  assert_eq!(after_failed_refresh.revision, before.revision);
  assert_eq!(old_url_body_after_failure, old_url_body_before);
  assert_ne!(url_after_success, url_before);
  assert_eq!(after_success.rules, 2);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac_refresh
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac_native_switch
  ~~~

  预期候选缓存或新 URL 切换的断言失败。

- [ ] **第 3 步　实现下载阶段**

  在 `pac_subscription.rs` 准备候选，使用已有 TLS 校验、下载路由和取消机制，执行 1 MiB 限制。超过 6 小时的后台任务调用同一刷新入口，设置自动更新关闭时跳过调度。下载期间释放后台锁，提交前核对来源、状态版本、保护态和代理模式。首次使用失败保留当前来源。

- [ ] **第 4 步　实现原生切换与可恢复落盘**

  在 `pac.rs` 提供 `Server::start(script: String, revision: &str) -> Result<Server>`，先提供带摘要的新环回 URL，再调用现有原生设置。`pac-source.json` 和 `pac-rules.txt` 写入 `Store.root` 下的事务。脚本和端口相同复用版本，切换失败的恢复路径持有旧脚本和旧代理设置。PAC 未启用时更新已校验的本地缓存。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac_refresh
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac_native_switch
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac
  ~~~

  预期下载、原生替身和既有 PAC 用例通过。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-runtime/src/engine/mod.rs crates/client-runtime/src/engine/pac.rs crates/client-runtime/src/engine/pac_subscription.rs crates/client-runtime/src/control/subscriptions.rs
  git commit -m "feat(pac): refresh and activate cached rules"
  ~~~

### Task 3　设置入口、CLI 与平台验收

**Files**

- 修改 `crates/client-runtime/src/engine/pac_subscription.rs`、`crates/client-runtime/src/control/mod.rs`、`crates/client-runtime/src/control/dispatch.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`、`crates/desktop-protocol/src/models.rs`、`crates/client-ui/ui/pages/network.slint`、`apps/desktop/src/application/intents.rs`、`apps/desktop/src/application/presentation.rs`、`apps/desktop/src/application/ui_tests.rs`、`apps/desktop/tests/core_integration.rs`、`apps/cli/src/args.rs`、`apps/cli/src/commands.rs`、`translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po`、`translations/cli/zh-CN.json`、`translations/cli/en.json`、`docs/network-paths.md`、`docs/cli/runtime.md`
- 测试 `crates/client-runtime/src/control/dispatch/tests.rs`、`apps/desktop/src/application/ui_tests.rs`、`apps/desktop/tests/core_integration.rs`、`apps/cli/src/args.rs`

**Interfaces**

- 使用 任务 1 的 `Rules::decide` 与任务 2 的 `PacSource`、`PacStatus`、`Engine::pac_status`、`set_pac_source`、`refresh_pac`。
- 提供 `PacPreview { decision: Decision, revision: Option<String> }`，`Engine::preview_pac(&self, input: &str) -> Result<PacPreview>`。后台提供 `PacStatus`、`PacSetSource { source: PacSource, expected: u64 }`、`PacRefresh` 和 `PacPreview { input: String }`。
- 提供 CLI 入口为 `cor pac status`、`cor pac set URL [--no-auto-update]`、`cor pac refresh`、`cor pac test TARGET` 和 `cor pac use-builtin`。

- [ ] **第 1 步　写后台、列表和参数回归**

  写 `pac_preview_uses_only_the_effective_revision`、`pac_settings_shows_effective_revision` 和 `pac_commands_parse_and_report_errors`。使用缓存和下载失败夹具，显示源、当前版本、计数与最近成功时间。保护状态下的保存与刷新返回现有锁定错误。

  ~~~rust
  assert_eq!(preview.decision, Decision::Direct);
  assert_eq!(preview.revision, status.revision);
  assert_eq!(status.exceptions, 1);
  assert!(status.last_error.is_some());
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac_preview_uses_only_the_effective_revision
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli pac_commands
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib pac_settings_shows_effective_revision
  ~~~

  预期未支持的命令、版本回显或预览断言失败。

- [ ] **第 3 步　连接控制协议、CLI 和 Slint 表单**

  用同一后台状态同步 CLI 与桌面网络页。允许输入域名或 HTTP(S) URL，浏览器仅提供主机或根路径时按任务 1 语义标示路径限制。表单显示最近成功及错误，沿用首页、托盘与 TUI 当前的 PAC 开关。补齐中英文。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime pac_preview_uses_only_the_effective_revision
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli pac_commands
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib pac_settings_shows_effective_revision
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-ui --test desktop_lists -- --test-threads=1
  ~~~

  预期入口、编辑、缓存版本和回退通过。

- [ ] **第 5 步　执行原生隔离验收**

  在 `basic_system_proxy_and_tun` 的基础 PAC 流程中加入已校验订阅更新和版本化地址断言。使用同一构建生成的测试程序和安装资源，在 Windows、macOS、Linux 的可丢弃环境执行以下命令。记录 HTTP、传入完整 URL 的 HTTPS、直连例外、更新失败和关闭后恢复的实际出站及系统设置。

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --test core_integration --no-run
  python -B scripts/test-proxy-modes.py --test-binary "$COR_TEST_BINARY" --bundle "$COR_DESKTOP_BUNDLE"
  ~~~

  预期基础 PAC 流程和新版本刷新通过，关闭后恢复原系统设置。

- [ ] **第 6 步　更新权威文档**

  在 `docs/network-paths.md` 和 `docs/cli/runtime.md` 记录来源、手动刷新、域名测试、自动更新及缓存语义。

- [ ] **第 7 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-runtime/src/engine/pac_subscription.rs crates/client-runtime/src/control/mod.rs crates/client-runtime/src/control/dispatch.rs crates/client-runtime/src/control/dispatch/tests.rs crates/desktop-protocol/src/models.rs crates/client-ui/ui/pages/network.slint apps/desktop/src/application/intents.rs apps/desktop/src/application/presentation.rs apps/desktop/src/application/ui_tests.rs apps/desktop/tests/core_integration.rs apps/cli/src/args.rs apps/cli/src/commands.rs translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po translations/cli/zh-CN.json translations/cli/en.json docs/network-paths.md docs/cli/runtime.md
  git commit -m "feat(pac): expose subscription settings and preview"
  ~~~
