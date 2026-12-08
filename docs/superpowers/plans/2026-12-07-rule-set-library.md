# 规则集库实施计划

> **For agentic workers**　逐项使用 `executing-plans`。经确认采用分派时使用 `subagent-driven-development`。用复选框跟踪验证。

**Goal**　用户能导入、预览、刷新规则集，查看引用它的订阅，并绑定已有策略。

**Architecture**　库保存稳定 ID 和最后一次校验通过的内容。在现有运行配置合成中注入内核 provider，使用独立于显示名的引用键。后台和移动宿主沿用已有配置事务。

**Tech Stack**　Rust、YAML、Meow、Slint、`cor`。

**Spec**　[功能设计中的规则集管理](../specs/2026-12-07-flclashx-feature-adoption.md#规则集管理)。

## Global Constraints

- 基于当前主线 `21e59319` 和锁定 Meow `0.30.0-f3`。同一规则库模型由桌面后台与 Android `mobile-ffi` 分别加载。
- HTTPS 和选取的本地文件。每份最多 8 MiB。数据位置由宿主管理。校验 `yaml`、`text`、`mrs` 与 `domain`、`ipcidr`、`classical` 的合法组合。
- 规则默认在第一条无条件 `MATCH` 前。引用使用稳定 ID。更新失败继续使用上次有效内容，曾绑定到未启用订阅的引用也参与删除检查。
- 平台模式、配置项校验和其他宿主验证沿用[开发约束](../../development.md)。

## Review Focus

- 同名条目仍可按稳定 ID 区分，内部键冲突时拒绝应用，见任务 1。
- 本地源移动后，已导入的副本继续用于运行配置，见任务 2。
- 未启用的订阅仍能查询引用并阻止删除，见任务 2。
- 刷新迟到、配置变化和内核拒绝都保留有效快照，见任务 2。
- 无效目标或未识别格式提交后显示原因，表单保留输入，见任务 3。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `crates/client-core/src/config/rule_sets.rs`、`config/mod.rs` | 规则库模型、路径、候选 YAML 和绑定。 |
| `crates/client-runtime/src/engine/rule_sets.rs`、`engine/mod.rs`、`control/{mod,dispatch}.rs` | 导入、刷新、引用保护和事务。 |
| `crates/client-ui/ui/pages/rules.slint`、`crates/desktop-protocol/src/models.rs`、`apps/desktop/src/application/rules.rs`、`apps/cli/src/commands/rules.rs` | 列表、预览、编辑和命令。 |
| `apps/android/native/src/android.rs`、`crates/client-ui/ui/mobile/shared/pages.slint` | Android 配置生成、文件导入和入口。 |
| `docs/subscriptions.md`、`docs/cli/profiles-and-rules.md` | 规则库和 YAML 引用语义。 |

### Task 1　规则集模型与候选 YAML

**Files**

- 新增 `crates/client-core/src/config/rule_sets.rs`
- 修改 `crates/client-core/src/config/mod.rs`
- 测试 `crates/client-core/src/config/rule_sets.rs`

**Interfaces**

- 使用 `runtime_config_with_override` 的输入 `raw: &str`、`settings: &Settings`、`rules: Option<&ProfileRules>`、`builtin: bool` 与 `global_override: Option<&GlobalOverride>`，以及锁定的 Meow `0.30.0-f3`。
- 提供 `RuleSetId(Uuid)`，`RuleSetSource { Https(Url), LocalSnapshot }`，`Format { Yaml, Text, Mrs }`，`Behavior { Domain, IpCidr, Classical }`，`RuleSet { id: RuleSetId, label: String, source: RuleSetSource, format: Format, behavior: Behavior }`，`Binding { set_id: RuleSetId, target: String }`。
- 提供 `RuleSetView<'a> { sets: &'a [RuleSet], bindings: &'a [Binding] }`，`inject_rule_sets(map: &mut Mapping, view: RuleSetView<'_>) -> Result<()>` 和 `runtime_config_with_rule_sets(raw: &str, settings: &Settings, rules: Option<&ProfileRules>, builtin: bool, global_override: Option<&GlobalOverride>, sets: Option<RuleSetView<'_>>) -> Result<String>`。

- [ ] **第 1 步　写生成、冲突与兼容回归**

  在 `rule_sets.rs` 写 `rule_sets_insert_before_match_and_prevent_key_collision` 和 `rule_sets_empty_preserves_existing_runtime_yaml`。覆盖重复内部 ID 与用户 provider 键冲突、目标失效、`mrs/classical`、两个同显示名条目和内置直连。测试使用稳定 UUID 和固定设置。

  ~~~rust
  assert_eq!(rules[0], "DOMAIN,lan.example.test,DIRECT");
  assert_eq!(rules[1], format!("RULE-SET,cor-set-{id},选择"));
  assert_eq!(rules[2], "MATCH,选择");
  assert_eq!(providers[&format!("cor-set-{id}")]["type"], "file");
  assert_eq!(generated_without_bindings, generated_from_old_entry);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core rule_sets::tests
  ~~~

  预期缺少共享规则集接口，或插入顺序与冲突断言失败。

- [ ] **第 3 步　实现 YAML 新入口**

  在 `rule_sets.rs` 实现注入。以 `cor-set-<UUID>` 作键、`./rule-sets/<UUID>.<format>` 作相对路径，设为 `type: file`。校验目标为存在的策略组、节点或内核内置出站。按绑定顺序插到第一条无条件 `MATCH` 前，缺少此条时追加到末尾。在 `runtime_config_with_rule_sets` 中沿用单订阅规则和全局覆写后注入，再执行业务已有安全清洗。原入口用空规则集上下文委托。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core rule_sets::tests
  ~~~

  预期规则次序与旧数据回归通过。

- [ ] **第 5 步　核对锁定内核可读取的格式**

  在项目固定 Meow 制品的隔离数据目录，分别预检 `yaml/domain`、`text/classical`、`mrs/ipcidr` 的最小运行配置，记录制品版本、退出码与 provider 路径。MRS 夹具采用由同一内核生成的虚构前缀。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/config/mod.rs crates/client-core/src/config/rule_sets.rs
  git commit -m "feat(rules): compile managed rule-set bindings"
  ~~~

### Task 2　规则库导入、刷新与配置提交

**Files**

- 新增 `crates/client-runtime/src/engine/rule_sets.rs`
- 修改 `crates/client-runtime/src/engine/mod.rs`、`crates/client-runtime/src/control/mod.rs`、`crates/client-runtime/src/control/dispatch.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`
- 测试 `crates/client-runtime/src/engine/rule_sets.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`

**Interfaces**

- 使用 任务 1 的 `RuleSet`、`Binding`、`RuleSetView` 和 `runtime_config_with_rule_sets`。已有 `Store::runtime() -> PathBuf`、`Transaction::stage`、现有候选预检和 HTTPS 下载路由。
- 提供 `RuleSetImport { id: Option<RuleSetId>, label: String, format: Format, behavior: Behavior, source: RuleSetSource }` 与 `RuleSetStatus { id: RuleSetId, last_success_unix: Option<u64>, last_error: Option<String> }`。
- 提供 `async fn Engine::commit_rule_set(&mut self, draft: RuleSetImport, bytes: &[u8], expected: u64) -> Result<RuleSetStatus>`，`async fn Engine::bind_rule_sets(&mut self, profile_id: &str, bindings: Vec<Binding>, expected: u64) -> Result<()>`，`async fn Engine::remove_rule_set(&mut self, id: RuleSetId, expected: u64) -> Result<()>`。
- 提供 `RuleSetList`、`RuleSetImport { draft: RuleSetImport, file: Option<PathBuf>, expected: u64 }`、`RuleSetRefresh { id: RuleSetId }`、`RuleSetPreview { id: RuleSetId }`、`RuleSetBindings { profile_id: String, bindings: Vec<Binding>, expected: u64 }`、`RuleSetRemove { id: RuleSetId, expected: u64 }` 后台命令。

- [ ] **第 1 步　写资源事务回归**

  在后台夹具写 `rule_set_refresh_preserves_snapshot_and_bindings` 和 `rule_set_references_include_inactive_profiles`。给定成功快照后模拟大于 8 MiB、格式不匹配、内核拒绝、切源、写盘失败和本地源移走。验证两个并行请求按身份和版本提交。

  ~~~rust
  assert_eq!(snapshot_after_failed_refresh, snapshot_before);
  assert_eq!(bindings_after_failed_refresh, bindings_before);
  assert!(remove_with_inactive_reference.is_err());
  assert_eq!(successful_refresh.id, imported.id);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime rule_set_refresh
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime rule_set_references
  ~~~

  预期快照更新与引用保护断言失败。

- [ ] **第 3 步　实现受管资源提交**

  在 `engine/rule_sets.rs` 限长读取，再校验格式及当前内核候选。`rule-sets.json` 保存元数据和按订阅排序的绑定，内容位于 `Store::runtime()/rule-sets`。本地文件在当前用户后台转换为持久副本。HTTPS 复用现有 TLS 和路由，下载前取版本和稳定 ID，完成后重验。把所有相关文件和绑定纳入现有事务，重载失败撤销。

- [ ] **第 4 步　实现可见状态与引用检查**

  在 `control` 接入任务接口。预览 YAML 或文本时只返回脱敏节选，MRS 返回格式、字节数与内核可用的规则数。未启用的订阅参与引用查询和删除保护。错误状态带最后成功时间。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime rule_set_refresh
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime rule_set_references
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core rule_sets::tests
  ~~~

  预期并发、失败保留、引用查询和配置回归通过。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-runtime/src/engine/mod.rs crates/client-runtime/src/engine/rule_sets.rs crates/client-runtime/src/control/mod.rs crates/client-runtime/src/control/dispatch.rs crates/client-runtime/src/control/dispatch/tests.rs
  git commit -m "feat(rules): import and refresh rule-set snapshots"
  ~~~

### Task 3　规则页、命令与 Android 接入

**Files**

- 修改 `apps/desktop/src/application/intents.rs`、`apps/desktop/src/application/presentation.rs`、`apps/desktop/src/application/rules.rs`、`apps/desktop/src/application/ui_tests.rs`、`crates/client-ui/ui/pages/rules.slint`、`crates/desktop-protocol/src/models.rs`、`apps/cli/src/args.rs`、`apps/cli/src/commands/rules.rs`、`crates/mobile-ffi/src/lib.rs`、`apps/android/native/src/android.rs`、`crates/client-ui/ui/mobile/shared/pages.slint`、`translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po`、`translations/android/slint/en/LC_MESSAGES/clash-android.po`、`translations/cli/zh-CN.json`、`translations/cli/en.json`、`docs/subscriptions.md`、`docs/cli/profiles-and-rules.md`
- 测试 `apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`crates/mobile-ffi/src/lib.rs`

**Interfaces**

- 使用 任务 1 的 `RuleSetView` 与 `runtime_config_with_rule_sets`。任务 2 的规则集后台命令和 `RuleSetStatus`。
- 提供 规则页提供列表、添加、刷新、查看引用、预览、绑定和删除。`cor rule-set list`、`import`、`refresh`、`preview`、`bind --profile PROFILE` 和 `remove` 使用后台接口。
- 提供 Android `mobile-ffi` 的运行 YAML 接入同一 `RuleSetView`，通过移动文件授权将内容交给共享解析和事务。

- [ ] **第 1 步　写桌面、CLI 和移动宿主回归**

  新增 `rule_sets_show_update_errors_and_inactive_references`、`rule_set_commands_require_target_and_profile`、`mobile_rule_sets_round_trip_and_restore_on_reload_failure`。用受控更新和停用订阅验证规则库状态。用未识别的格式以及已移除的目标提交，断言显示各自的原因并保留输入。移动用例放在 `mobile-ffi`，验证保存和失败回滚。

  ~~~rust
  assert_eq!(status.last_success_unix, Some(1_800_000_000));
  assert!(status.last_error.is_some());
  assert_eq!(referenced_profile_ids, ["inactive"]);
  assert_eq!(form_after_invalid_target, form_before_submit);
  assert!(runtime_yaml.contains("RULE-SET,cor-set-"));
  assert_eq!(runtime_yaml_after_failed_reload, runtime_yaml_before);
  ~~~

- [ ] **第 2 步　运行桌面红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib rule_sets_show_update_errors_and_inactive_references
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli rule_set_commands_require_target_and_profile
  ~~~

  预期缺少规则库入口或绑定参数验证失败。

- [ ] **第 3 步　接入桌面与 CLI**

  在 `rules.slint` 增加规则库入口和格式、来源、目标选择。调度任务 2 后台命令。引用和更新时间与后台响应一致。CLI 复用参数、客户端鉴权和结构化错误。补齐中英文。

- [ ] **第 4 步　接入移动端**

  修改 `crates/mobile-ffi/src/lib.rs` 的运行配置调用。移动宿主读取用户授予的文档，使用现有事务、规则与运行配置校验。接入共享移动页面和中英文。

- [ ] **第 5 步　运行桌面绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib rule_sets_show_update_errors_and_inactive_references
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli rule_set_commands_require_target_and_profile
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-ui --test desktop_lists -- --test-threads=1
  ~~~

  预期状态、规则库编辑和参数边界通过。

- [ ] **第 6 步　核对 Android 同提交结果**

  通过同提交 CI 运行移动宿主和列表回归。在隔离环境验证授权文件被移动后副本仍可刷新状态，规则匹配到所选策略，运行 YAML 显示 provider 与 `RULE-SET`。

- [ ] **第 7 步　更新权威文档**

  在订阅和 CLI 文档记录可用格式、引用位置和缓存语义。

- [ ] **第 8 步　提交本任务改动**

  ~~~bash
  git add -- apps/desktop/src/application/intents.rs apps/desktop/src/application/presentation.rs apps/desktop/src/application/rules.rs apps/desktop/src/application/ui_tests.rs crates/client-ui/ui/pages/rules.slint crates/desktop-protocol/src/models.rs apps/cli/src/args.rs apps/cli/src/commands/rules.rs crates/mobile-ffi/src/lib.rs apps/android/native/src/android.rs crates/client-ui/ui/mobile/shared/pages.slint translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po translations/android/slint/en/LC_MESSAGES/clash-android.po translations/cli/zh-CN.json translations/cli/en.json docs/subscriptions.md docs/cli/profiles-and-rules.md
  git commit -m "feat(rules): manage rule sets across profile entry points"
  ~~~
