# 参考 FlClashX 的五项功能设计

**依据**　FlClashX 正式发布 `v0.9.4`，源码对照固定到 `fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362`。这个提交同时包含 Flutter 应用与 `rewrite/` 的 Rust/Tauri 开发实现。连接诊断以该提交的重写版为准。Clash of Rust 计划复核基线为 `main@21e59319`，桌面 PAC 以 `codex/pac-mode@b2dda6dd` 为起点。 [FlClashX 正式发布](https://github.com/Ive4/FlClashX/releases/tag/v0.9.4) · [FlClashX 对照提交](https://github.com/Ive4/FlClashX/commit/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362)

## 功能对照

| 能力 | FlClashX 的可核实行为 | Clash of Rust 的实现落点 |
| --- | --- | --- |
| PAC | Flutter 版编辑 JavaScript 并从本机地址提供脚本，每次更新递增版本。重写版 Windows 也有绑定本机会话的 PAC 服务。 | 现有分支提供固定脚本，扩展为用户配置 GFWList 地址和例外规则。 [Flutter 编辑入口](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/lib/views/config/network.dart#L520-L560) · [重写版服务](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/rewrite/crates/platform-windows/src/pac.rs#L19-L63) |
| 规则集 | Flutter 版导入 URL 或文件、预览、刷新和查询引用。重写版给本地规则提供者单独登记文件授权。 | 在已有全局覆写和单订阅规则上增加规则集库。选中本地文件后导入受管副本。 [规则集管理](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/lib/views/config/providers.dart#L225-L260) · [文件授权](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/rewrite/crates/config-data/src/rule_provider_file.rs#L42) |
| 请求排障 | Flutter 版有请求和 DNS 记录。重写版区分实际出口、命中策略和路由、拨号、转发失败，详情展示 DNS 结果。 | 扩展现有连接页，接入 Meow 已有诊断字段、近期连接和 DNS 缓存。 [重写版连接详情](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/rewrite/ui/src/records/RecordsPage.tsx#L390-L410) · [Meow 诊断模型](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/crates/meow-common/src/conn_notes.rs#L41-L70) |
| 备份恢复 | 本地或 WebDAV 备份，允许只恢复订阅。重写版还支持加密后投递到 GitHub Gist 或 Gitee 代码片段。 | 在已有单订阅导入导出上增加便携整包、恢复预览、WebDAV 和加密云端投递。 [备份入口](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/lib/views/backup_and_restore.dart#L119-L164) · [重写版云端投递](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/rewrite/src-tauri/src/snippet_backup.rs#L148-L180) |
| 单订阅扩展 | 标准附加规则、JS 和组合模式。重写版以受限 QuickJS 执行 `main(config)`；自建配置支持多个节点提供者和成员筛选。 | 沿用既有单订阅规则，增加有预览的节点和组变更、节点来源组合及显式启用的脚本。 [三种模式](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/lib/views/profiles/extend/extend.dart#L164-L224) · [重写版脚本执行](https://github.com/Ive4/FlClashX/blob/fd3147657a9bfe9dcfef2bf4c42b2b7c986cb362/rewrite/crates/config-data/src/profile_script.rs#L74-L111) |

## 共用约束

- 桌面使用现有 Windows、macOS 14+、Linux 支持范围。桌面与 Android 各自编译。PAC 只在桌面接入系统代理。其他功能的共享数据和协议须与现有宿主兼容，移动入口按各计划末项接入。
- 下载和预览在宿主后台完成，复用现有 TLS 校验、本地控制端认证、拟生效配置校验及数据目录内的事务。后台下载完成后，按原请求的配置版本和资源身份核对是否仍可提交。保护状态或切换期间的操作遵守已有锁定规则。
- 旧数据默认保持原功能行为。资源更新、恢复与运行配置热更失败时，用户继续使用上次成功的数据，并能看到操作阶段和可公开的错误。保留原始订阅源，查看变更时复用现有凭据遮盖。
- 测试以本地虚构配置及 HTTP 夹具为主。真实系统代理、TUN 和平台权限只在可丢弃的环境测试。文档采用简体中文，界面接入现有中文和英文翻译。依赖变更沿用仓库锁定和许可证维护流程。 [开发约束](../../development.md) · [订阅和覆写](../../subscriptions.md)
- 桌面 Cargo 命令按 Bash 语法展示。PowerShell 中先设置 `$env:CARGO_TARGET_DIR = 'target/desktop'`，再执行同一条 `cargo` 命令。绿灯回执核对命名用例实际运行，执行数大于零。Android 验证使用同提交的移动 CI。

## PAC 订阅

桌面设置提供「内置默认」和「GFWList 订阅」两种来源。使用用户给出的 HTTPS 地址或同格式源。输入上限为 1 MiB 原文和 1 MiB 解码后内容，默认每 6 小时检查一次，可停用自动更新。用户可立即更新，看到有效规则和例外数量、最后成功时间及错误，并输入域名或 URL 查看模拟决策。

允许带 BOM 的明文和 Base64 编码 AutoProxy。忽略头部元数据和注释，保留 `@@`，本机例外优先。优先支持固定 GFWList 样本使用的域名后缀、URL 锚定、通配符、分隔符和两种可有界改写的正则形状。未知语法返回行号并保留上个版本，避免背离用户的直连或代理选择。以冻结样本 `ed9785b0` 验收 4,468 条有效规则（其中 33 条例外）。浏览器只提供主机名时，路径类规则仅基于它实际传入的 URL 匹配。 [冻结的规则样本](https://github.com/gfwlist/gfwlist/blob/ed9785b06db17e4d7b3c76224939361422227c1d/gfwlist.txt)

匹配后交给本机 Meow mixed 端口，未命中直连。首次下载失败保留原来源。脚本内容变化时更新 PAC URL，验证本机服务可达后再写系统代理。旧 URL 在新设置成功前保持可达。停用此功能回到原本的内置脚本逻辑。

## 规则集管理

支持 HTTPS 规则源和选取本地文件。先接 Meow 支持的 `yaml`、`text` 与 `mrs`，行为为 `domain`、`ipcidr` 或 `classical`，每份原始资源最多 8 MiB。导入的文件保存在数据目录内，规则源名称和位置不参与运行路径拼接。列表提供预览、明确的更新时间、刷新和引用查询。

可按订阅选择规则集与现有目标策略。规则应用于 Meow 的 `RULE-SET`，默认放在该订阅第一条无条件 `MATCH` 前，展示实际顺序。引用在停用订阅中同样保留。数据库中稳定 ID 对应内部 provider 名称。刷新或替换先校验格式与配置引用，旧缓存保留到提交完成。

## 请求排障

默认保持实时连接视图。用户开启本次运行的诊断后可以看活跃、已结束和失败，筛选应用、出口、规则或协议。在详情分别显示匹配规则、策略、实际出口、DNS 结果、失败阶段和耗时。诊断使用真实采集字段，缺失值显示「未知」。另可查看 Meow 的 DNS 缓存结果，关联到连接的 DNS 信息使用连接自身诊断。

近期结束记录最多 256 条，单页最多 128 条。本次运行标识变化或用户停用诊断时清空记录。列表通过认证的本机接口获取，不写持久化日志或备份。旧内核仍可使用实时视图，明确展示可用的诊断能力。 [已有单条详情与 DNS 缓存接口](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/crates/meow-api/src/routes.rs#L1222-L1232)

## 备份恢复

本地归档含格式版本、文件摘要、订阅、可移植设置及已保存的规则和覆写。恢复前展示订阅数量、同名冲突和将应用的内容，用户可选「仅订阅」或「订阅与可移植设置」。按稳定 ID 匹配同一订阅，不同订阅同名时另存并提示。可移植设置使用明确定义的字段，设备路径、授权、当前代理状态、后台控制密钥及云端凭据由各设备自身管理。导出的订阅可以包含节点凭据，导出界面明确显示归档范围。

归档最多 64 MiB 文件大小、128 MiB 解压总量、2,048 个条目。使用现有事务和候选配置校验，先预览再应用，失败时恢复旧状态。WebDAV 支持手动备份和恢复。GitHub Gist 与 Gitee 代码片段只接收由备份口令加密的归档，绑定凭据与恢复口令独立，跨站重定向请求不携带凭据。备份对象尽量采用新建方式，恢复时从用户所选备份下载。

## 单订阅扩展

订阅扩展由稳定订阅 ID 关联。界面提供「标准」「脚本」「组合」三种模式，旧订阅进入标准模式。标准包含现有附加规则，并增加筛选、改名和策略组成员编辑。筛选与引用完整性在同一次生成中校验，应用前展示脱敏的差异。自建配置可以通过显式引用的本地或 HTTP 节点提供者组装多个来源，并可配置已存在的前置代理。

脚本只在用户明确为该订阅开启后执行，签名为 `main(config)`。每次应用使用独立 QuickJS 上下文，源码上限 1 MiB、堆上限 32 MiB、执行上限 100 ms，调用栈上限 512 KiB。输入为订阅 YAML 的可 JSON 表示部分，应用宿主字段在后续合成。运行时只安装必要的 JS 和无输出的 console，输出按可修改字段、形状和配置引用校验。下载和试运行独立于应用操作。脚本失败保留当前运行配置与最后一次已验证脚本。

组合模式按脚本、结构化变更、单订阅规则、全局覆写和宿主配置的顺序合成。标准模式的存量规则行为沿用现有入口。所有模式仍由现有引擎预检后进入配置事务。

## 实施计划

主线具备基础 PAC 后优先交付 PAC 订阅。规则集库、请求排障、本地备份和标准订阅扩展可以基于当前主线验收各自的第一任务。请求历史需要任务内的 Meow 接口和锁定制品，远端备份建立在本地归档及恢复预览上。任何计划开始时从当前主线重新核对路径与依赖。

1. [桌面 GFWList PAC 订阅](../plans/2026-12-07-gfwlist-pac-subscription.md)
2. [规则集库](../plans/2026-12-07-rule-set-library.md)
3. [连接和 DNS 排障](../plans/2026-12-07-request-diagnostics.md)
4. [备份恢复](../plans/2026-12-07-portable-backup.md)
5. [单订阅扩展与 Scripts](../plans/2026-12-07-profile-extensions.md)
