# 单订阅扩展与 Scripts 实施计划

> **For agentic workers**　逐项使用 `executing-plans`。经确认采用分派时使用 `subagent-driven-development`。用复选框跟踪验证。

**Goal**　用户能为一条订阅添加节点与策略组变更，可从多个来源创建自建配置，也能在预览后启用 JS。

**Architecture**　共享层从原始订阅产生候选，复用已有的单订阅附加规则、全局覆写与宿主管理。标准扩展先提供有类型的配置变换，Scripts 用有界 QuickJS 求值得到候选，宿主预检和事务共用。

**Tech Stack**　Rust、`yaml_serde`、`regex`、QuickJS、Slint、`cor`。

**Spec**　[功能设计中的单订阅扩展](../specs/2026-12-07-flclashx-feature-adoption.md#单订阅扩展)。

## Global Constraints

- 扩展状态按订阅稳定 ID 保存。标准、脚本、组合三种模式。旧配置用标准模式，并保留现有规则和订阅原始 YAML。
- 组合顺序为脚本、结构化变更、单订阅规则、全局覆写和宿主配置。候选可预览，校验及应用失败保留当前运行内容和最后成功脚本。
- JS 明确启用后使用 `main(config)`，源码最多 1 MiB、堆 32 MiB、执行 100 ms、栈 512 KiB。新的运行时须通过项目桌面与 Android 独立构建。

## Review Focus

- 改名同步可识别的引用，无法维系的组或规则保留旧配置并返回错误，见任务 1。
- 节点来源改名沿用稳定身份，来源消失时定位缺失引用，见任务 2。
- 前置代理成环、空组和重复来源在合成阶段拒绝，见任务 2。
- 脚本超限、抛错或产生不可序列化结果时保留最新有效快照，见任务 3。
- 订阅、保护状态或草稿摘要发生变化后要求重新预览，见任务 3 和 4。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `crates/client-core/src/config/{profile_extensions,mod}.rs` | 扩展模型、纯处理与运行配置接入。 |
| `crates/client-core/src/config/profile_extensions/custom.rs` | 自建配置、来源引用和前置代理。 |
| `crates/client-core/src/config/profile_extensions/script.rs`、`crates/client-core/Cargo.toml` | 受限脚本运行和依赖风险验证。 |
| `crates/client-runtime/src/engine/{mod,profile_extensions}.rs`、`control/{mod,dispatch}.rs` | 持久化、下载草稿、预览、验证和提交。 |
| `crates/client-ui/ui/pages/subscriptions.slint`、`crates/desktop-protocol/src/models.rs`、`apps/desktop/src/application/{intents,presentation}.rs`、`apps/cli/src/commands/profiles.rs` | 模式切换、节点/组表单、差异确认与 CLI。 |
| `crates/mobile-ffi/src/lib.rs`、`apps/android/native/src/{android,yaml_ui}.rs`、`crates/client-ui/ui/mobile/shared/pages.slint` | 共享模型、Android 配置合成和扩展入口。 |
| `docs/subscriptions.md`、`docs/cli/profiles-and-rules.md` | 扩展顺序、兼容与脚本行为。 |

### Task 1　标准扩展的节点和策略组变换

**Files**

- 新增 `crates/client-core/src/config/profile_extensions.rs`
- 修改 `crates/client-core/src/config/mod.rs`
- 测试 `crates/client-core/src/config/profile_extensions.rs`

**Interfaces**

- 使用 现有 `parse_profile(&str) -> Result<Mapping>`、`runtime_config_with_override`、配置引用校验和源码脱敏。
- 提供 `ExtensionMode { Standard, Script, Combined }`，默认 `Standard`。`StandardExtension { include: Option<String>, exclude: Option<String>, rename: BTreeMap<String, String>, groups: Vec<GroupEdit> }`，`GroupKind { Select, UrlTest, Fallback }`，`GroupEdit { name: String, kind: GroupKind, proxies: Vec<String>, providers: Vec<String>, health_check: Option<HealthCheck> }`，`HealthCheck { url: Url, interval_seconds: u32 }`。
- 提供 `ExtensionDiff { added: Vec<String>, removed: Vec<String>, changed: Vec<String> }`，`apply_standard(map: &mut Mapping, extension: &StandardExtension) -> Result<()>`，`preview_extension(raw: &str, extension: &StandardExtension) -> Result<ExtensionDiff>`。

- [ ] **第 1 步　写引用与原有行为回归**

  在 `profile_extensions.rs` 写 `rename_updates_group_and_rule_references_atomically` 与 `standard_empty_preserves_existing_runtime_config`。筛选、改名、策略组成员替换使用同一订阅夹具，覆盖旧标签、无目标、重复、自动策略组和隐含前置引用。

  ~~~rust
  assert_eq!(group_members, ["节点新名"]);
  assert_eq!(rules, ["DOMAIN,example.test,节点新名", "MATCH,DIRECT"]);
  assert_eq!(map_after_invalid_rename, map_before_invalid_rename);
  assert_eq!(runtime_with_empty_extension, original_runtime);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions::tests
  ~~~

  预期缺少标准扩展接口，或改名未同步引用。

- [ ] **第 3 步　实现标准扩展**

  实现静态节点筛选、按名称精确改名、组创建或替换。保留动态提供者引用，自动策略组新建时校验测速参数，未能安全解释的引用产生可定位错误。以独立候选保证一次性变更，预览复用已有脱敏。空扩展沿用既有原始和运行 YAML。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions::tests
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core config::overrides
  ~~~

  预期标准变换及旧覆写路径通过。

- [ ] **第 5 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/config/mod.rs crates/client-core/src/config/profile_extensions.rs
  git commit -m "feat(profiles): apply validated per-profile node and group extensions"
  ~~~

### Task 2　两个以上节点来源的自建配置

**Files**

- 新增 `crates/client-core/src/config/profile_extensions/custom.rs`
- 修改 `crates/client-core/src/config/profile_extensions.rs`
- 测试 `crates/client-core/src/config/profile_extensions/custom.rs`

**Interfaces**

- 使用 任务 1 的 `GroupEdit`、`GroupKind` 与共同的引用校验。现有普通订阅快照和已验证网络源。
- 提供 `CustomProfile { providers: Vec<ProviderRef>, groups: Vec<GroupEdit>, dialers: BTreeMap<String, String> }`，`ProviderRef { id: Uuid, label: String, source: ProviderSource }`，`ProviderSource { ProfileSnapshot { profile_id: String }, Https { url: Url } }`。
- 提供 `compile_custom(profile: &CustomProfile, sources: &BTreeMap<Uuid, Mapping>) -> Result<String>`，生成通过当前 Meow 校验的 YAML。

- [ ] **第 1 步　写来源组合与失效回归**

  写 `custom_groups_use_two_sources_and_reject_dialer_cycles`。每份来源都带同名节点，断言成员身份可区分，更改来源显示名后保持身份。覆盖重复来源、空组、未拥有的引用、来源更新后缺成员、前置代理循环以及有效原配置的保存。

  ~~~rust
  assert_eq!(provider_members.len(), 2);
  assert_ne!(provider_members[0].id, provider_members[1].id);
  assert!(compile_custom(&cyclic_profile, &sources).is_err());
  assert_eq!(saved_runtime_after_missing_source, saved_runtime_before);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions::custom
  ~~~

  预期新建组合配置失败，或循环引用被接受。

- [ ] **第 3 步　实现候选自建配置**

  用稳定 ID 生成 provider 键，以已验证的快照填充内联提供者。按来源及节点稳定身份解析组内成员。复用已有 `dialer-proxy` 与内核预检，检查组间成员、前置代理与来源的循环。HTTP 来源由现有订阅下载路径准备快照。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions::custom
  ~~~

  预期同名成员、引用失效和前置循环用例通过。

- [ ] **第 5 步　用固定内核预检虚构配置**

  将两份节点源合成后的 YAML 和前置链送到项目锁定 Meow 的隔离数据目录，检查实际构成的组和校验退出码。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/config/profile_extensions.rs crates/client-core/src/config/profile_extensions/custom.rs
  git commit -m "feat(profiles): assemble custom profiles from multiple sources"
  ~~~

### Task 3　受限 QuickJS 与内容审批

**Files**

- 新增 `crates/client-core/src/config/profile_extensions/script.rs`、`crates/client-runtime/src/engine/profile_extensions.rs`
- 修改 `crates/client-core/src/config/profile_extensions.rs`、`crates/client-core/Cargo.toml`、`Cargo.lock`、`crates/client-runtime/src/engine/mod.rs`
- 测试 `crates/client-core/src/config/profile_extensions/script.rs`、`crates/client-runtime/src/engine/profile_extensions.rs`

**Interfaces**

- 使用 任务 1 的候选配置和引用约束。FlClashX 重写版 `rquickjs 0.12.2` 作为可复用版本的起点。
- 提供 `ScriptDraft { id: Uuid, source: String, origin: Option<Url>, content_sha256: String }`，`ScriptApproval { script_id: Uuid, content_sha256: String }`。`evaluate(script: &str, input: &serde_json::Value) -> Result<serde_json::Value>`。
- 提供 `Engine::save_script_draft(&mut self, draft: ScriptDraft) -> Result<()>` 与 `Engine::read_approved_script(&self, approval: &ScriptApproval) -> Result<String>`。同一脚本的新哈希保存为新草稿。

- [ ] **第 1 步　写限制与草稿回归**

  写 `profile_script_returns_owned_config_with_no_host_capabilities` 和 `script_update_requires_approval_for_the_new_digest`。覆盖无入口、异常、循环结果、1 MiB＋1 字节、32 MiB 堆耗尽、100 ms 执行超限和 512 KiB 栈上限。用一个成功返回节点列表的脚本检查原值保留，用另一份草稿验证审批绑定哈希。

  ~~~rust
  let candidate = evaluate("function main(c) { c.proxies = c.proxies.slice(0, 1); return c; }", &input)?;
  assert_eq!(candidate["proxies"].as_array().unwrap().len(), 1);
  assert_eq!(input["proxies"].as_array().unwrap().len(), 2);
  assert_eq!(applied_digest_after_fetch, approved_digest_a);
  let no_network = "function main(c) { if (typeof fetch !== 'undefined') { throw new Error('fetch'); } return c; }";
  assert_eq!(evaluate(no_network, &input)?, input);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions::script
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime script_update_requires_approval_for_the_new_digest
  ~~~

  预期缺少 JS 候选执行或哈希审批判断失败。

- [ ] **第 3 步　接入受限脚本运行时**

  在核对工具链与许可后按现有依赖流程锁定 `rquickjs`。每次执行独立上下文，只供必要 JS 能力和无输出的 console。限制源码、运行时、栈和堆，含 Promise 作业。只接受配置对象或使用原配置的约定返回值，拒绝循环对象和尝试取得宿主管理权限的配置字段。

- [ ] **第 4 步　将审批绑定到内容**

  保存草稿和经过验证的脚本内容。载入时按订阅记录中的稳定脚本 ID 与 SHA-256 读取已认可内容，新下载稿交给后续审阅。异常发生时保留上次有效脚本和当前运行配置。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions::script
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime script_update_requires_approval_for_the_new_digest
  ~~~

  预期运行限额、脚本输出和审批快照测试通过。

- [ ] **第 6 步　核对平台构建**

  独立检查桌面包和同提交 Android CI 构建，记录脚本引擎版本及许可来源。

- [ ] **第 7 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/config/profile_extensions.rs crates/client-core/src/config/profile_extensions/script.rs crates/client-core/Cargo.toml Cargo.lock crates/client-runtime/src/engine/mod.rs crates/client-runtime/src/engine/profile_extensions.rs
  git commit -m "feat(profiles): evaluate explicitly approved profile scripts"
  ~~~

### Task 4　统一预览、保存与各端入口

**Files**

- 修改 `crates/client-core/src/config/mod.rs`、`crates/client-runtime/src/engine/mod.rs`、`crates/client-runtime/src/engine/profile_extensions.rs`、`crates/client-runtime/src/control/mod.rs`、`crates/client-runtime/src/control/dispatch.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`、`apps/desktop/src/application/intents.rs`、`apps/desktop/src/application/presentation.rs`、`apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`apps/cli/src/commands/profiles.rs`、`crates/desktop-protocol/src/models.rs`、`crates/client-ui/ui/pages/subscriptions.slint`、`crates/mobile-ffi/src/lib.rs`、`apps/android/native/src/android.rs`、`apps/android/native/src/yaml_ui.rs`、`crates/client-ui/ui/mobile/shared/pages.slint`、`translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po`、`translations/android/slint/en/LC_MESSAGES/clash-android.po`、`translations/cli/en.json`、`translations/cli/zh-CN.json`、`docs/subscriptions.md`、`docs/cli/profiles-and-rules.md`
- 测试 `crates/client-runtime/src/control/dispatch/tests.rs`、`apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`crates/mobile-ffi/src/lib.rs`

**Interfaces**

- 使用 任务 1 的 `StandardExtension` 和 `ExtensionDiff`。任务 2 的 `CustomProfile` 和 `compile_custom`。任务 3 的 `ScriptApproval`、`evaluate`、`read_approved_script`。保留现有优先级合成和事务。
- 提供 `ProfileExtension { mode: ExtensionMode, standard: StandardExtension, custom: Option<CustomProfile>, script: Option<ScriptApproval> }` 与 `ProfileExtensionPreviewResult { diff: ExtensionDiff, base_revision: u64, sha256: String }`。
- 提供 `ProfileExtensionPreview { profile_id: String, draft: ProfileExtension, expected: u64 }`、`ProfileExtensionApply { profile_id: String, draft: ProfileExtension, expected: u64, preview_sha256: String }`、`ProfileScriptFetch { url: Url }`。CLI 提供 `cor profile extension show PROFILE`、`preview PROFILE FILE` 和 `apply PROFILE FILE`。

- [ ] **第 1 步　写合成与过期预览回归**

  写 `combined_extension_preview_matches_committed_runtime`、`profile_extension_preview_reports_stale_candidate`、`profile_extension_commands_validate_intent` 和 `mobile_profile_extensions_preserve_existing_rules`。固定输入由脚本改节点、标准改名、单订阅规则引用新名、全局覆写产生前置规则。预览后换源、切换保护或修改脚本内容必须重新预览。

  ~~~rust
  assert_eq!(previewed_rules, applied_rules);
  assert_eq!(applied_rules[0], "DOMAIN,lan.example.test,DIRECT");
  assert_eq!(applied_rules[1], "DOMAIN,app.example.test,节点新名");
  assert_eq!(saved_extension_after_rejected_apply, saved_extension_before);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime combined_extension_preview_matches_committed_runtime
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli profile_extension_commands_validate_intent
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib profile_extension_preview_reports_stale_candidate
  ~~~

  预期预览与最终运行配置不一致，或入口尚未实现。

- [ ] **第 3 步　接入共享候选及后台事务**

  生成顺序为脚本、标准扩展、单订阅规则、全局覆写、宿主。已有规则集层时保持其合成位置。候选哈希绑定源版本、审批脚本内容和选择的配置。控制层预览和提交复用同一生成函数，重新核对保护状态与版本。用现有事务保存，不改原始订阅。

- [ ] **第 4 步　接入订阅详情与 CLI**

  提供三种模式、来源编辑、脚本草稿试运行与差异确认。CLI 复用同一预览和应用入口，状态不匹配时提示重新预览。补齐中英文。

- [ ] **第 5 步　接入 Android 的运行 YAML 入口**

  在 `mobile-ffi` 的 `android_safe_config` 调用前合成扩展。移动宿主读取同一格式的扩展和脚本审批，Android 权限和平台配置由已有路径刷新。

- [ ] **第 6 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime combined_extension_preview_matches_committed_runtime
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli profile_extension_commands_validate_intent
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib profile_extension_preview_reports_stale_candidate
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core profile_extensions
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-ui --test desktop_lists -- --test-threads=1
  ~~~

  预期共享、后台、页面和 CLI 用例通过。

- [ ] **第 7 步　核对同提交移动验收**

  检查订阅更新、脚本失效、电源切换及保护状态变更后的候选回滚。

- [ ] **第 8 步　同步文档**

  更新订阅和 CLI 文档，标出各模式合成顺序、脚本入口与授权范围。

- [ ] **第 9 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/config/mod.rs crates/client-runtime/src/engine/mod.rs crates/client-runtime/src/engine/profile_extensions.rs crates/client-runtime/src/control/mod.rs crates/client-runtime/src/control/dispatch.rs crates/client-runtime/src/control/dispatch/tests.rs apps/desktop/src/application/intents.rs apps/desktop/src/application/presentation.rs apps/desktop/src/application/ui_tests.rs apps/cli/src/args.rs apps/cli/src/commands/profiles.rs crates/desktop-protocol/src/models.rs crates/client-ui/ui/pages/subscriptions.slint crates/mobile-ffi/src/lib.rs apps/android/native/src/android.rs apps/android/native/src/yaml_ui.rs crates/client-ui/ui/mobile/shared/pages.slint translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po translations/android/slint/en/LC_MESSAGES/clash-android.po translations/cli/en.json translations/cli/zh-CN.json docs/subscriptions.md docs/cli/profiles-and-rules.md
  git commit -m "feat(profiles): preview and apply profile extensions across clients"
  ~~~
