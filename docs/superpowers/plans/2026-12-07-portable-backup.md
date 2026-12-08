# 便携备份与恢复实施计划

> **For agentic workers**　逐项使用 `executing-plans`。经确认采用分派时使用 `subagent-driven-development`。用复选框跟踪验证。

**Goal**　用户能在新设备预览并恢复 Clash of Rust 的订阅和允许迁移的设置，也能把加密备份上传到受支持的云端。

**Architecture**　共享 codec 负责清单和有界归档。宿主从现有 Store 生成便携快照，验证候选后走配置事务。WebDAV、GitHub Gist 和 Gitee 代码片段复用同一归档与预览合同。

**Tech Stack**　Rust、仓库已有版本 `zip 9.0.5` 与 `age 0.11.5`、SHA-256、reqwest、Slint、`cor`。

**Spec**　[功能设计中的备份恢复](../specs/2026-12-07-flclashx-feature-adoption.md#备份恢复)。

## Global Constraints

- 格式版本 1，归档文件上限 64 MiB，解压合计最多 128 MiB、2,048 个条目。条目名和目的路径由固定逻辑生成。载入失败保留旧数据。
- 用户选择「仅订阅」或「订阅与可移植设置」。设备路径、授权、当前代理状态、后台控制密钥和云端凭据留在设备自身。
- WebDAV 手动传输。Gist 和 Gitee 只传输口令加密的归档。凭据限本次操作传入，日志、进程参数和备份条目不携带它们。

## Review Focus

- 同名不同订阅追加后提示改名，同 ID 更新，见任务 2 和 3。
- 过大归档、未登记的条目、重复名称或摘要损坏在预览前拒绝，见任务 1。
- 预览后切换订阅会使票据过期，提交中断可恢复原数据，见任务 2。
- 错误口令或上传中断保留现有配置和有效归档，见任务 4。
- 服务权限和地址变化返回可读错误，跨站跳转不会携带授权，见任务 4。

## 文件布局

| 位置 | 职责 |
| --- | --- |
| `crates/client-core/src/config/backup.rs`、`config/mod.rs`、`crates/client-core/Cargo.toml` | 归档格式、字段和内容校验。 |
| `crates/client-runtime/src/engine/{backup,mod}.rs`、`control/{mod,dispatch}.rs`、`crates/client-core/src/storage/transaction.rs` | 捕获、候选校验、确认与恢复。 |
| `crates/client-runtime/src/engine/backup/remote.rs`、`crates/client-runtime/Cargo.toml` | HTTPS WebDAV、Gist/Gitee 传输与 age 口令。 |
| `crates/client-ui/ui/pages/settings.slint`、`crates/desktop-protocol/src/models.rs`、`apps/desktop/src/application/{intents,presentation}.rs`、`apps/cli/src/{args,commands}.rs` | 手动操作与预览确认。 |
| `crates/mobile-ffi/src/lib.rs`、`apps/android/native/src/android.rs`、`crates/client-ui/ui/mobile/shared/pages.slint` | 分享和文件选择、移动宿主恢复。 |
| `docs/subscriptions.md`、`docs/cli/maintenance.md` | 导出范围、账号和恢复说明。 |

### Task 1　有界备份编码与解码

**Files**

- 新增 `crates/client-core/src/config/backup.rs`
- 修改 `crates/client-core/src/config/mod.rs`、`crates/client-core/Cargo.toml`、`Cargo.lock`
- 测试 `crates/client-core/src/config/backup.rs`

**Interfaces**

- 使用 `Store` 的原始订阅、单订阅规则和全局覆写，以及 `Settings::validate()`。
- 提供 `PortableSnapshot { profiles: Vec<PortableProfile>, settings: Option<PortableSettings>, global_override: Option<String> }`，`PortableProfile { profile_id: String, name: String, remote_url: Option<Url>, source_yaml: String, rules: Option<ProfileRules> }`，`RestoreScope { ProfilesOnly, PortableSettingsAndProfiles }`。
- 提供 `write_zip<W: Write + Seek>(writer: W, snapshot: &PortableSnapshot) -> Result<()>` 和 `read_zip<R: Read + Seek>(reader: R) -> Result<PortableSnapshot>`。

- [ ] **第 1 步　写归档往返和拒绝数据回归**

  写 `backup_round_trip_excludes_device_state` 和 `backup_rejects_inconsistent_manifest_and_budget`。覆盖两个用户订阅、一个内置项、64 MiB 文件上限、128 MiB 解压总量和 2,048 个条目。构造未登记或重复条目、路径分量不合规、摘要损坏的虚构清单。测试归档可在同一目的目录安全读入。

  ~~~rust
  assert_eq!(decoded.profiles.len(), 2);
  assert_eq!(decoded.profiles[0].source_yaml, source_yaml_before);
  assert!(!manifest_text.contains("local-controller-secret-fixture"));
  assert!(read_zip(invalid_archive).is_err());
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core config::backup
  ~~~

  预期归档编解码或长度、摘要断言失败。

- [ ] **第 3 步　实现格式版本 1**

  在 `config/backup.rs` 写清单。用归档序号生成 `profiles/<index>.yaml`、`rules/<index>.json`，稳定 ID 存到清单。根据清单读取固定条目并校验 SHA-256，解析前逐层检查大小。便携设置收录语言、主题、强调色、字号、IPv6/UDP、DNS、Fake-IP 和订阅更新间隔。使用项目已有的 `zip 9.0.5`，增加启用归档所需的 Cargo 特性。

- [ ] **第 4 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core config::backup
  ~~~

  预期归档一致性与范围限制通过。

- [ ] **第 5 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-core/src/config/backup.rs crates/client-core/src/config/mod.rs crates/client-core/Cargo.toml Cargo.lock
  git commit -m "feat(backup): encode a bounded portable configuration archive"
  ~~~

### Task 2　本机事务、恢复预览与票据

**Files**

- 新增 `crates/client-runtime/src/engine/backup.rs`
- 修改 `crates/client-runtime/src/engine/mod.rs`、`crates/client-runtime/src/control/mod.rs`、`crates/client-runtime/src/control/dispatch.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`
- 测试 `crates/client-runtime/src/engine/backup.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`

**Interfaces**

- 使用 任务 1 的 `PortableSnapshot`、`RestoreScope`、`write_zip` 和 `read_zip`。已有 `Transaction::new`、`stage`、`prepare`、`commit` 与 `rollback`。
- 提供 `RestorePreview { ticket: Uuid, base_revision: u64, profiles_to_add: usize, profiles_to_update: usize, renamed: Vec<String>, warnings: Vec<String> }`。`Engine::portable_snapshot(&self) -> Result<PortableSnapshot>`，`async fn Engine::prepare_restore(&mut self, snapshot: PortableSnapshot, scope: RestoreScope) -> Result<RestorePreview>`，`async fn Engine::apply_restore(&mut self, ticket: Uuid, expected: u64) -> Result<()>`。
- 提供 本机命令 `BackupCreate { path: PathBuf }`、`BackupPreview { path: PathBuf, scope: RestoreScope }`、`BackupApply { ticket: Uuid, expected: u64 }`。

- [ ] **第 1 步　写恢复事务与失效回归**

  新增 `restore_preview_and_commit_preserve_old_state_on_failure`、`backup_wire_reports_expired_ticket`。同 ID 继续原订阅，不同 ID 同名时使用可用后缀。模拟预览后切换订阅、内核拒绝和半途失败，复用项目的事务重启恢复夹具。仅订阅保留原设置。

  ~~~rust
  assert_eq!((preview.profiles_to_add, preview.profiles_to_update), (1, 1));
  assert_eq!(preview.renamed, ["测试订阅 (2)"]);
  assert_eq!(files_after_failed_apply, files_before_preview);
  assert_eq!(settings_after_profiles_only, settings_before);
  assert!(expired_ticket_response.is_err());
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime restore_preview_and_commit
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime backup_wire_reports_expired_ticket
  ~~~

  预期缺少票据绑定、身份合并或回滚语义。

- [ ] **第 3 步　实现局部恢复**

  按稳定 ID 合并，重名从 ` (2)` 起查可用名。预览计算候选和资源引用，提示本地 rule provider 或扩展若缺少材料。候选通过内核预检后才给一次性票据。提交前校验票据和状态版本。保护锁定拒绝应用，实际写入通过现有事务。

- [ ] **第 4 步　接入本机控制命令**

  文件存取留在选取路径或安全暂存目录，IPC 传路径与票据。确认前没有 Store 写入，归档内容与凭据不进入错误或日志。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime restore_preview_and_commit
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime backup_wire_reports_expired_ticket
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-core config::backup
  ~~~

  预期受限解包、过期票据、失败恢复和重复导入回归通过。

- [ ] **第 6 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-runtime/src/engine/backup.rs crates/client-runtime/src/engine/mod.rs crates/client-runtime/src/control/mod.rs crates/client-runtime/src/control/dispatch.rs crates/client-runtime/src/control/dispatch/tests.rs
  git commit -m "feat(backup): preview and restore local configuration archives"
  ~~~

### Task 3　桌面、CLI 与 Android 的本地备份

**Files**

- 修改 `apps/desktop/src/application/intents.rs`、`apps/desktop/src/application/presentation.rs`、`apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`apps/cli/src/commands.rs`、`crates/desktop-protocol/src/models.rs`、`crates/client-ui/ui/pages/settings.slint`、`crates/mobile-ffi/src/lib.rs`、`apps/android/native/src/android.rs`、`crates/client-ui/ui/mobile/shared/pages.slint`、`translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po`、`translations/android/slint/en/LC_MESSAGES/clash-android.po`、`translations/cli/zh-CN.json`、`translations/cli/en.json`、`docs/subscriptions.md`、`docs/cli/maintenance.md`
- 测试 `apps/desktop/src/application/ui_tests.rs`、`apps/cli/src/args.rs`、`crates/mobile-ffi/src/lib.rs`

**Interfaces**

- 使用 任务 2 的 `BackupCreate`、`BackupPreview`、`BackupApply` 和 `RestorePreview`。任务 1 的共享归档与移动宿主事务。
- 提供 设置页本地导出、文档选择和确认。CLI 提供 `cor backup export FILE`、`cor backup preview FILE --scope profiles|portable` 和 `cor backup restore FILE --scope profiles|portable`。Android 用户文件通过相应授权读取，移动端执行同样的预览及范围选择。

- [ ] **第 1 步　写预览、范围和命令回归**

  写 `local_backup_scope_is_visible_before_apply`、`backup_commands_require_preview_and_confirmation`、`mobile_backup_preview_preserves_existing_configuration`。断言用户在应用前看到新增/更新和冲突，取消后无配置写入，旧预览提示重新读取。包含节点凭据的导出展示范围说明。

  ~~~rust
  assert_eq!(visible_scopes, ["仅订阅", "订阅与可移植设置"]);
  assert_eq!(apply_calls_before_confirmation, 0);
  assert_eq!(settings_after_cancel, settings_before);
  assert_eq!(second_restore_profile_count, first_restore_profile_count);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli backup_commands_require_preview_and_confirmation
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib local_backup_scope_is_visible_before_apply
  ~~~

  预期缺少本地入口、范围或确认状态。

- [ ] **第 3 步　接入现有文件选择与 CLI**

  桌面通过设置页发起备份、预览及确认。CLI 使用现有范围与退出语义。使用同一套候选摘要，重复恢复保持同 ID 的数量。补齐中英文文案。

- [ ] **第 4 步　接入 Android 事务与授权**

  在 `mobile-ffi` 使用共享 codec、移动 Store、配置预检和恢复。Android 原生文件选择把内容交给会话。保持 JNI 及桌面窗口协议独立。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-cli backup_commands_require_preview_and_confirmation
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-of-rust --lib local_backup_scope_is_visible_before_apply
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-ui --test desktop_lists -- --test-threads=1
  ~~~

  预期桌面和 CLI 回归通过。

- [ ] **第 6 步　核对同提交 Android 结果**

  从移动 CI 核对移动宿主、文件选择及设置范围。用两份虚构订阅验证全新目录、同名恢复和取消。

- [ ] **第 7 步　更新用户文档**

  记录本地备份内容、恢复范围与凭据处理，附 CLI 命令。

- [ ] **第 8 步　提交本任务改动**

  ~~~bash
  git add -- apps/desktop/src/application/intents.rs apps/desktop/src/application/presentation.rs apps/desktop/src/application/ui_tests.rs apps/cli/src/args.rs apps/cli/src/commands.rs crates/desktop-protocol/src/models.rs crates/client-ui/ui/pages/settings.slint crates/mobile-ffi/src/lib.rs apps/android/native/src/android.rs crates/client-ui/ui/mobile/shared/pages.slint translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po translations/android/slint/en/LC_MESSAGES/clash-android.po translations/cli/zh-CN.json translations/cli/en.json docs/subscriptions.md docs/cli/maintenance.md
  git commit -m "feat(backup): expose portable backup entry points"
  ~~~

### Task 4　WebDAV 与加密代码片段备份

**Files**

- 新增 `crates/client-runtime/src/engine/backup/remote.rs`
- 修改 `crates/client-runtime/src/engine/backup.rs`、`crates/client-runtime/Cargo.toml`、`Cargo.lock`、`crates/client-runtime/src/control/mod.rs`、`crates/client-runtime/src/control/dispatch.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`、`apps/desktop/src/application/presentation.rs`、`apps/desktop/src/application/intents.rs`、`crates/desktop-protocol/src/models.rs`、`crates/client-ui/ui/pages/settings.slint`、`translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po`、`docs/subscriptions.md`、`docs/cli/maintenance.md`
- 测试 `crates/client-runtime/src/engine/backup/remote.rs`、`crates/client-runtime/src/control/dispatch/tests.rs`

**Interfaces**

- 使用 任务 1 的归档格式与容量，任务 2 的恢复预览和票据，任务 3 的备份设置页。已有 HTTPS 客户端与 `age 0.11.5`。
- 提供 `BackupDestination { WebDav { file: Url }, GithubGist, GiteeSnippet }`，`BackupAuth { WebDav { username: String, password: SecretString }, Snippet { token: SecretString, passphrase: SecretString } }`，`BackupReceipt { destination: BackupDestination, object_id: String }`。
- 提供 `async fn upload(destination: &BackupDestination, archive: &Path, auth: BackupAuth) -> Result<BackupReceipt>` 和 `async fn download(receipt: &BackupReceipt, target: &Path, auth: BackupAuth) -> Result<()>`。下载归档复用任务 2 的 `RestorePreview`。

- [ ] **第 1 步　写远程传输回归**

  写 `cloud_backup_uploads_encrypted_archive_and_keeps_receipt_on_failure` 与 `remote_backup_download_enters_preview`。在模拟服务验证 WebDAV 上传读取、GitHub/Gitee 的创建与下载、错误口令、超时、跨站跳转和异常 ID。预览前不写配置。远端截断不能替换有效本地归档。

  ~~~rust
  assert_eq!(round_trip_archive, local_archive);
  assert!(!uploaded_body.contains("node-password-fixture"));
  assert!(wrong_password_result.is_err());
  assert_eq!(authenticated_requests_at_redirect, 0);
  assert_eq!(apply_calls_after_download, 0);
  ~~~

- [ ] **第 2 步　运行红灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime engine::backup::remote
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime remote_backup_download_enters_preview
  ~~~

  预期欠缺加密内容、认证跳转保护或下载预览行为。

- [ ] **第 3 步　实现远端编码与读取**

  WebDAV 使用用户选择的 HTTPS 文件路径以及 `PUT/GET`。代码片段固定服务 API，上传前使用 `age::Encryptor::with_user_passphrase`，创建时传 `public: false`。传输按大小读入，跨域跳转前剥离认证。错误保留本地文件，并且终止临时文件或会话。

- [ ] **第 4 步　接入备份页的远端操作**

  后台提供远端上传和下载到预览。备份页通过运作中的本机授权会话传入凭据，校验后写到数据目录之外的私有暂存路径。用任务 2 的票据确认恢复。

- [ ] **第 5 步　运行绿灯测试**

  ~~~bash
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime engine::backup::remote
  CARGO_TARGET_DIR=target/desktop cargo test --release --locked -p clash-client-runtime remote_backup_download_enters_preview
  ~~~

  预期三种存储的模拟传输、加密和预览回归通过。

- [ ] **第 6 步　核对隔离账号端到端行为**

  在有授权的测试账号下验收手动上传、下载和错误恢复，记录服务、加密格式和最小权限，不留账号或令牌。测试远端服务拒绝过大内容时本地归档仍可恢复。

- [ ] **第 7 步　同步远端入口文档**

  记录端点类型、备份口令用法、恢复确认与常见失败。

- [ ] **第 8 步　提交本任务改动**

  ~~~bash
  git add -- crates/client-runtime/src/engine/backup/remote.rs crates/client-runtime/src/engine/backup.rs crates/client-runtime/Cargo.toml Cargo.lock crates/client-runtime/src/control/mod.rs crates/client-runtime/src/control/dispatch.rs crates/client-runtime/src/control/dispatch/tests.rs apps/desktop/src/application/presentation.rs apps/desktop/src/application/intents.rs crates/desktop-protocol/src/models.rs crates/client-ui/ui/pages/settings.slint translations/desktop/slint/en/LC_MESSAGES/clash-client-ui.po docs/subscriptions.md docs/cli/maintenance.md
  git commit -m "feat(backup): support WebDAV and encrypted snippet destinations"
  ~~~
