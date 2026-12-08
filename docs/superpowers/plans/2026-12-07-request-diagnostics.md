# 连接和 DNS 排障实施计划

> **For agentic workers**　逐项使用 `executing-plans`。经确认采用分派时使用 `subagent-driven-development`。用复选框跟踪验证。

**Goal**　用户能回看最近失败和结束的连接，并看到原始内核提供的规则、策略、出站、DNS 与失败阶段。

**Architecture**　Meow 提供会话内的有界结束记录和已有实时连接、单条详情、DNS 缓存接口。客户端后台按需读取，沿用现有连接页和 CLI。FlClashX 重写版的字段和测试用例作为产品参考。

**Tech Stack**　Meow-rs、Rust、现有本机控制协议、Slint、`cor`。

**Spec**　[功能设计中的请求排障](../specs/2026-12-07-flclashx-feature-adoption.md#请求排障)。

## Global Constraints

- 基线为 `main@21e59319`、Meow `0.30.0-f3`。若后续锁定制品已提供同一结束列表，先跑任务 1 的合同测试，用通过测试的制品作为任务 2 输入。
- 诊断默认关闭，仅本次运行启用。最多 256 条结束记录，单页最多 128 条。停用或内核重启时清空此会话记录。
- 通过认证的本机接口获得数据。实时列表继续提供旧内核的已有功能。用户看到真实诊断字段，缺失字段显示「未知」。
- 连接与 DNS 内容不落盘，不进入备份。桌面与 Android 按各自宿主和缓存验收。

## Review Focus

- TCP 或 UDP 在进入活跃列表前失败时仍有失败记录，见任务 1。
- 停用、重启及上一诊断期迟到的数据都不会出现在当前视图，见任务 1。
- 同时结束的连接按递增序号分页，记录截断时无重复结果，见任务 1 和 2。
- 命中策略与实际出站独立回显，缓存 DNS 与单连接诊断保持各自证据，见任务 2。
- 缺少历史接口时仍能使用实时列表并显示可用能力，见任务 2 和 3。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| Meow-rs `crates/meow-api/src/routes.rs` | 受认证的结束连接查询。 |
| Meow-rs `crates/meow-tunnel/src/statistics.rs`、`src/tunnel.rs` | 复用诊断、采集失败生命周期和有界历史。 |
| `crates/client-core/src/controller/request_diagnostics.rs`、`controller/mod.rs` | 请求模型、能力探测及证据字段。 |
| `crates/client-runtime/src/engine/mod.rs`、`control/{mod,dispatch}.rs` | 会话开关、内核调用和后台路由。 |
| `apps/desktop/src/application/{connection_lookup,presentation}.rs`、`crates/client-ui/ui/pages/connections.slint`、`crates/desktop-protocol/src/models.rs`、`apps/cli/src/commands.rs` | 列表筛选、详情与 CLI。 |
| `apps/android/native/src/{mobile_core,connection_detail}.rs`、`crates/client-ui/ui/mobile/shared/pages.slint` | Android 的同语义详情和记录入口。 |
| `docs/cli/runtime.md`、`docs/diagnostics.md` | 用户出口和采集范围。 |

### Task 1　Meow 提供有界结束记录

**Files**

- 修改 `crates/meow-api/src/routes.rs`、`crates/meow-tunnel/src/statistics.rs`、`crates/meow-tunnel/src/tunnel.rs`
- 测试 `crates/meow-tunnel/src/statistics.rs`、`crates/meow-api/src/routes.rs`

**Interfaces**

- 使用 在 `Ive4/meow-rs` 锁定源码中工作。复用 `ConnectionDetail`、`ConnectionDiagnostic` 和 `Statistics::recently_closed()`。
- 提供 授权的 `GET /connections/history?before={seq}&limit={n}`，返回 `{ epoch: String, entries: [{ seq: u64, connection: ConnectionDetail }], next_before: Option<u64> }`。无游标时从最新开始，默认 64，最大 128。`before` 是排他的上界，序号从 1 开始，过期历史返回空页。
- 提供 同一内核保留已用的 `GET /connections/{id}` 和 `GET /dns/results`。

- [ ] **第 1 步　写 TCP、UDP 和历史回归**

  在 Meow 写 `recent_history_has_failed_tcp_and_udp_before_relay`、`recent_history_clears_between_epochs` 和 `history_records_pages_and_requires_local_api_auth`。TCP/UDP 对端使用现有可控夹具。验证早期拨号失败也记录，令 257 条结束流使用同一时间戳，断言只保留最新 256 条，分页大小上限 128，关闭诊断后不能读取上一诊断期结果。

  ~~~rust
  assert_eq!(recently_closed.len(), 256);
  assert_eq!(page.entries.len(), 128);
  assert_eq!(page.entries[0].seq, 257);
  assert_eq!(page.next_before, Some(130));
  assert!(page_after_disable.entries.is_empty());
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p meow-tunnel recent_history
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p meow-api history_records
  ~~~

  预期结束列表接口缺失或早期失败和分页断言失败。

- [ ] **第 3 步　扩展生命周期和读取接口**

  在 `statistics.rs` 复用有界环并标记诊断期。把已经有诊断上下文的早期失败流纳入同一收尾过程，停用后清空，上一期迟到的收尾也按诊断期丢弃。`routes.rs` 用已有认证入口暴露有界读取。继续保留现有单条详情响应形状。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p meow-tunnel recent_history
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p meow-api history_records
  ~~~

  预期两个协议的失败记录、权限边界、分页和关闭后的回归通过。

- [ ] **第 5 步　提交本任务改动**

  ~~~bash
  git add -- crates/meow-api/src/routes.rs crates/meow-tunnel/src/statistics.rs crates/meow-tunnel/src/tunnel.rs
  git commit -m "feat(records): expose bounded connection diagnostics history"
  ~~~

### Task 2　锁定内核与客户端会话

**Files**

- 新增 `crates/client-core/src/controller/request_diagnostics.rs`
- 修改 `.github/build-versions.json`、`apps/android/native/Cargo.toml`、`Cargo.lock`、`resources/THIRD-PARTY-NOTICES.txt`、`docs/core-alternatives.md`、`crates/client-core/src/controller/mod.rs`、`crates/client-runtime/src/engine/mod.rs`、`crates/client-runtime/src/control/mod.rs`、`crates/client-runtime/src/control/dispatch.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`
- 测试 `crates/client-core/src/controller/request_diagnostics.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`

**Interfaces**

- 使用 任务 1 的历史路由和 `ConnectionDetail`。现有 `controller::Api` 实时连接、单条详情、DNS 缓存和后台候选重载。
- 提供 `HistoryQuery { before: Option<u64>, limit: u16 }`，`HistoryPage { epoch: String, entries: Vec<RecordedConnection>, next_before: Option<u64> }`，`RecordedConnection { seq: u64, connection: Connection, diagnostic: Option<ConnectionDiagnostic> }`，`DnsCacheRecord { name: String, ips: Vec<IpAddr>, from_server: String, ttl: u64 }`。
- 提供 `Api::connection_history(&self, query: HistoryQuery) -> Result<Option<HistoryPage>>`、`Api::connection_diagnostic(&self, id: &str) -> Result<Option<ConnectionDiagnostic>>`、`Api::dns_cache(&self, search: Option<&str>, limit: u16) -> Result<Vec<DnsCacheRecord>>` 为异步调用。`async fn Engine::set_request_diagnostics(&mut self, enabled: bool) -> Result<()>` 由后台命令切换。

- [ ] **第 1 步　写客户端解析与会话回归**

  把 `connect_diagnostics_keep_policy_and_outbound_distinct` 放入 `request_diagnostics.rs`，在后台写 `request_diagnostics_session_default_off_and_ignores_stale_epoch`。历史 `404` 回落实时，`401` 和超时保持原本控制端错误。测试使用同名策略和不同实际出口，`dns: null` 展开为未知。

  ~~~rust
  assert_eq!(diagnostic.policy.as_deref(), Some("选择"));
  assert_eq!(diagnostic.outbound.as_deref(), Some("节点 A"));
  assert_eq!(diagnostic.outcome, ConnectionOutcome::DialFailed);
  assert!(diagnostic.dns.is_none());
  assert!(initial_live_view_available);
  assert!(!diagnostics_after_restart);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core request_diagnostics
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime request_diagnostics_session
  ~~~

  预期客户端尚未解析诊断字段，或会话关闭和过期结果处理失败。

- [ ] **第 3 步　更新固定内核来源**

  以任务 1 通过验证的提交更新 `.github/build-versions.json` 的 `upstream.meow`，同步 Android Git rev、`Cargo.lock`、第三方客户端声明以及 `docs/core-alternatives.md`。比对桌面构建使用的树和 Android 同源身份。

- [ ] **第 4 步　实现解析和临时启停**

  在 `controller/request_diagnostics.rs` 解析连接详情与诊断。历史和单条详情的 `404` 映射为不可用或过期。`/dns/results` 以缓存结果展示，连接 DNS 从该连接诊断取证。通过现有候选配置修订当前会话的 `connection-notes`，内核重启和保护态变化时丢弃过期结果。提供 `RequestDiagnosticsSet { enabled: bool }`、`ConnectionHistory { query: HistoryQuery }`、`ConnectionDiagnostic { id: String }` 和 `DnsCache { search: Option<String>, limit: u16 }`。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core request_diagnostics
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime request_diagnostics_session
  ~~~

  预期旧内核兼容、会话开关、真实诊断字段和失效回归全部通过。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- .github/build-versions.json apps/android/native/Cargo.toml Cargo.lock resources/THIRD-PARTY-NOTICES.txt docs/core-alternatives.md crates/client-core/src/controller/mod.rs crates/client-core/src/controller/request_diagnostics.rs crates/client-runtime/src/engine/mod.rs crates/client-runtime/src/control/mod.rs crates/client-runtime/src/control/dispatch.rs crates/client-runtime/src/control/dispatch/tests.rs
  git commit -m "feat(records): load live diagnostics and cached DNS results"
  ~~~

### Task 3　连接页、CLI 与 Android 详情

**Files**

- 修改 `apps/desktop/src/application/connection_lookup.rs`、`apps/desktop/src/application/presentation.rs`、`apps/desktop/src/application/intents.rs`、`apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`apps/cli/src/commands.rs`、`crates/client-ui/ui/pages/connections.slint`、`crates/desktop-protocol/src/models.rs`、`apps/android/native/src/mobile_core.rs`、`apps/android/native/src/connection_detail.rs`、`crates/client-ui/ui/mobile/shared/pages.slint`、`translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po`、`translations/android/slint/en/LC_MESSAGES/clash-android.po`、`translations/cli/zh-CN.json`、`translations/cli/en.json`、`docs/cli/runtime.md`、`docs/diagnostics.md`
- 测试 `apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`apps/android/native/src/connection_detail.rs`

**Interfaces**

- 使用 任务 2 的后台命令、`HistoryPage`、`ConnectionDiagnostic` 和 `DnsCacheRecord`。移动宿主复用控制层的数据类，按自身内嵌内核入口获取。
- 提供 桌面连接页提供实时、最近与失败视图及应用、策略、出口、协议、规则过滤。CLI 新增 `cor connection history [--failed]`、`cor connection diagnostics on|off`、`cor dns results [--filter TEXT]`，`cor connection show ID` 在有诊断时展示它。

- [ ] **第 1 步　写用户可观察的回归**

  新增 `failed_request_renders_known_outbound_and_unknown_dns` 和 `connection_history_commands_have_exit_codes_and_filters`。Android 测试已结束的连接详情和可用字段变化。在旧 API 下能关闭原实时连接。核对面板退出后结果失效与 DNS 缓存入口。

  ~~~rust
  assert_eq!(filtered_rows.len(), 1);
  assert!(details_text.contains("节点 A"));
  assert!(details_text.contains("拨号失败"));
  assert!(details_text.contains("未知"));
  assert!(diagnostic_rows_after_restart.is_empty());
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli connection_history_commands
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib failed_request_renders_known_outbound_and_unknown_dns
  ~~~

  预期缺少失败列表、诊断文字或命令过滤行为。

- [ ] **第 3 步　接入现有视图和命令**

  启用时查询有限历史并保留原有实时采样。为实际出站、命中策略、DNS 与失败阶段分别绑定经验证字段。使用独立的 Android 宿主测试和双语文案，停用时清理视图。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli connection_history_commands
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib failed_request_renders_known_outbound_and_unknown_dns
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-ui --test desktop_lists -- --test-threads=1
  ~~~

  预期结构化失败过滤、详情、命令退出码和原实时回归通过。

- [ ] **第 5 步　验收实际内核事件**

  在可丢弃环境用 TCP、UDP 两个受控失败对端，检查实际诊断阶段、策略、出口和 DNS。核对同提交 Android CI 回执以及旧内核实时视图。

- [ ] **第 6 步　同步文档**

  在诊断和 CLI 文档记录采集范围、最近 256 条、缓存 DNS 的含义和命令入口。

- [ ] **第 7 步　提交本任务改动**

  ~~~bash
  git add -- apps/desktop/src/application/connection_lookup.rs apps/desktop/src/application/presentation.rs apps/desktop/src/application/intents.rs apps/desktop/src/application/ui_tests.rs apps/cli/src/args.rs apps/cli/src/commands.rs crates/client-ui/ui/pages/connections.slint crates/desktop-protocol/src/models.rs apps/android/native/src/mobile_core.rs apps/android/native/src/connection_detail.rs crates/client-ui/ui/mobile/shared/pages.slint translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po translations/android/slint/en/LC_MESSAGES/clash-android.po translations/cli/zh-CN.json translations/cli/en.json docs/cli/runtime.md docs/diagnostics.md
  git commit -m "feat(records): present connection history and DNS diagnostics"
  ~~~
