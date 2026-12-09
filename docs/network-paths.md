# 更新、测速与跨用户 TUN 链路

[文档索引](README.md) · [内部诊断字段](diagnostics.md) · [下载回退与安装恢复](agent-failures/downloads.md)

## 各平台入口

| 操作 | Windows / macOS / Linux | Android |
| --- | --- | --- |
| 软件更新检查 | [运行时发现](../crates/client-runtime/src/update/discovery.rs)查询 GitHub API；正式版还可核对网页重定向 | [共享核心](../crates/client-core/src/update.rs)查询 GitHub API，不读取桌面代理设置 |
| 安装包下载 | [桌面下载器](../crates/client-runtime/src/update/mod.rs)，SHA256/长度校验后交平台安装器 | 共享核心下载器，校验后交系统安装页面 |
| Geo 更新 | [运行时入口](../crates/client-runtime/src/engine/assets.rs)读取桌面备用代理，调用共享核心 | 调用同一 [Geo 下载器](../crates/client-core/src/geodata/mod.rs) |
| 节点测速 | 本机 [控制 API](../crates/client-core/src/controller/mod.rs)让 Meow 经指定节点探测 | 同一控制 API，内核出站经 [Android 套接字保护器](../apps/android/native/src/mobile_core.rs) |

软件与 Geo 下载都使用[相同 HTTP/TLS 构建器及显式路线](../crates/client-core/src/subscription/routes.rs)、随包公共根证书、256 KiB 缓冲写盘和共享低速看门狗。未发现 Windows 专属限速；桌面安装包连接超时为 10 秒，Android 软件更新为 5 秒，Geo 各端为 10 秒。更新检查的请求预算和回退发现方式也不同，但 Windows/macOS/Linux 的安装包传输参数一致，不能用 Android 的超时差别解释桌面速度差异。

路线依次为内核代理、不同的系统代理、独立内核 DIRECT、系统网络，相同代理去重。桌面备用代理分别读取 Windows 当前用户 Internet Settings、macOS SystemConfiguration、Linux GNOME/KDE；不把环境代理隐式叠加进已经选择的路线。受管 mixed 入口都是本机 HTTP 代理，HTTPS 经 CONNECT；DIRECT 入口使用 `socks5h` 传递原域名，由内核解析并直连。没有应用层代理不代表绕过系统 TUN。

Geo 原先没有读取桌面备用系统代理，元数据及每个文件也各自创建客户端；现已补齐备用路线并复用同批连接池。缓冲写盘减少小网络块触发的磁盘任务。相关源码回归和桌面基础代理/TUN 已通过，证据见[最近复盘](agent-failures/reviews.md)；没有真实跨平台同时间下载对照，不能据此宣称已解决 Windows 慢速。

Android VPN 由系统建立接口和应用范围，内核新 socket 通过 `protect(fd)` 绕过自身 VPN。普通 Rust 请求与内核出站不是同一个 socket；仅应用分流、系统 DNS 和 VPN 状态也可能改变前者的系统网络路线。保护器失败计数保留在[诊断](diagnostics.md#android-现场)，不以 VPN 图标或内核运行为成功依据。

## 桌面代理模式

Windows、macOS、GNOME 和 KDE 可在首页、托盘、TUI 或通过 `cor proxy pac` 启用 PAC。桌面首页与托盘支持独立开关系统代理、TUN 与 PAC 模式：TUN 可与系统代理或 PAC 模式同时生效，三种方式均可单独开启与关闭；受操作系统系统代理状态约束，系统代理与 PAC 模式互相排斥，切换二者时保持 TUN 状态不变。遵循系统代理设置的应用从本机回环地址获取自动配置脚本。PAC 返回代理时，请求进入 Meow 的混合端口，实际出站由当前内核模式与规则决定。

### PAC 规则订阅

桌面「网络」页的「PAC 规则」可保存内置 PAC 或 HTTPS 订阅。选择订阅时会建议 [GFWList 地址](https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt)，也可输入其他兼容的 AutoProxy HTTPS 来源。编辑时若检测到其他入口更改来源，草稿会保留。点击「读取 PAC 状态」查看当前来源后可继续保存。内置 PAC 对回环地址及不带域后缀的主机名直连，其他请求走代理。订阅先应用相同的本机直连规则，再应用 `@@` 例外，命中代理规则时走混合端口，其余请求直连。

订阅默认每六小时检查一次，可关闭自动更新或手动刷新。下载会校验原文、解码大小和规则格式，再保存成功版本。本机已启用 PAC 时，新脚本通过回环读取检查并完成原生切换后才替代旧脚本。下载、解析或切换失败时保留上次成功规则，显示最近成功时间和失败原因。Claude 保护开启时可查看状态和预览，来源保存及刷新锁定。系统仅部分生效或状态未知时，界面隐藏版本及规则计数，预览会提示先检查系统代理。

预览按当前系统正在使用的版本计算，PAC 未启用时使用本机缓存。只输入域名时按 HTTPS 根路径测试，输入 HTTP(S) URL 时按提供的完整地址匹配路径。某些浏览器调用 HTTPS PAC 时会省略路径，此时路径规则只看到浏览器交给脚本的地址。两种受支持的 GFWList 正则形状按真实 HTTP(S) 主机名判断，Google 形状保留仅匹配结尾在主机名处的条件。预览不发起网络探测。

切换模式、退出客户端或恢复异常退出时，客户端按[系统代理恢复规则](agent-failures/desktop.md#系统代理状态与安全恢复)回收自身设置，保留用户后来修改的配置。下次启动恢复上次选中的模式。macOS 使用现有网络助手授权，Android 通过系统 VPN 接管流量。

### 桌面仅端口代理

首页点击电源按钮、托盘选择「仅端口代理」或单独关闭全部已启用的代理开关会解除操作系统的代理与 TUN 接管。Meow 继续在配置的混合端口上提供 HTTP 和 SOCKS5，使用该端口的应用继续走当前规则。终端可使用 `cor proxy off` 解除接管，`cor stop` 用于停止内核。

## 应用升级后的 Geo 数据

桌面后台和 Android 内核下次冷启动时，比较随安装包提供的 Geo 数据和本机数据。设置里的“数据版本”显示上游标签和发布时间。比较以清单中的上游发布时间为准，只有随包数据的发布时间严格较晚且四个数据库的大小和 SHA256 均通过校验时，才连同清单作为一组切换。时间相同、缺失或无法解析时保留通过校验的本机数据。

启动先恢复中断事务。随包数据损坏或切换失败时保留可验证的本机数据；本机数据缺失或损坏时，用通过校验的随包数据修复。Claude 保护开启或 Android 保护恢复尚未完成时，冷启动保留有效的本机数据，只修复不可用的数据。“本机上次更新”仍记录成功完成的手动 Geo 更新。

## 测速与下载为何不能直接比较

单节点测速通常访问 `https://www.gstatic.com/generate_204`，自动策略组可能采用订阅自定义目标；控制客户端总超时 8 秒、传给内核的探测超时 5 秒。`unified-delay` 的复用连接测量与新连接、安装包下载速率是不同指标。控制请求不读取系统代理，测试由内核指定的节点执行，不能拿下载器的 DIRECT 回退解释一次节点延迟。

同一节点名称不足以证明实际出站一致。软件更新进度只有匹配到自身 TCP 地址、源端口和目标对应的控制器记录后才显示出站；匹配失败保持未知，不使用当前选中节点代替。下载以 20 秒窗口检查速度，排除写盘、哈希及进度回调等响应块处理时间：低于 32 KiB/s，或曾在 5 秒样本中达到至少 256 KiB/s、此后降至 128 KiB/s 以下且不足峰值四分之一时，先在同一路线重连一次，再尝试后续路线。最后一路重连后允许慢网继续；一次慢速尝试与后续成功可能用了不同路线。

安装包、Geo 与订阅下载遇到持续低速、超时、连接重置或响应体中断时，每条路线最多重建一次连接，再沿上述顺序回退；Geo 重连使用新连接池，新连接交给自动策略组重新选择实际节点，不把下载绑定到最初选择的节点。安装包与 Geo 等待响应头最多 30 秒，订阅保留更短的单次请求期限。重试从头下载，丢弃本次部分文件；完整请求拒绝 HTTP 206 部分响应，安装包和 Geo 重新校验长度与 SHA256。摘要错误、磁盘权限或无效元数据不在同一路线重试。所有路线均失败时结束并保留错误，取消仍可立即终止；这些边界不能证明公网自动节点切换必然恢复。

APT 等外部程序经 Meow 代理转发。连接页可以关闭选中的单条连接。支持重试的外部程序会决定是否重新建立连接。普通 TCP 连接可能正在上传或处于空闲状态，观察时需要结合实际吞吐和应用日志。

TLS 握手提前关闭的 `UnexpectedEof` 也属于上述有界重连。[当前 hyper-rustls 连接器](https://github.com/rustls/hyper-rustls/blob/v/0.27.10/src/connector.rs)会再包一层 `io::ErrorKind::Other`，因此分类同时检查具体 I/O 错误内部的包装，不能只遍历通用错误来源或按错误文字匹配。证书校验、权限及数据完整性错误不会因此变为同路线重试；这修复恢复路径遗漏，不解释首次 TLS 断开的原因。

比较需固定版本、内核、目标文件与节点，记录代理模式、下载路线/实际出站、DNS 地址族、重定向目标、首字节、总耗时和落盘耗时，再分别比较 mixed HTTP、SOCKS 与系统网络；不关闭证书校验。GitHub CDN、运营商、IPv6、MTU、安全软件及已建立连接仍是候选，未经同时间证据不归因为某个操作系统。

现有[桌面 CI 回环测速](workflows/ci.md#桌面代理回环测速)可区分 HTTP、CONNECT/TLS、SOCKS 和落盘代价，并对复用客户端的连续下载重复十轮；结果限于 runner 本机，不经过用户节点或公网 CDN，不能代替 Windows/macOS 实机复现。共享源码回归另注入 TLS 握手 EOF、等待响应头超时、持续零碎低速数据及 Geo 响应体截断，核对错误原因保留、低速期限不被零碎数据重置、有界重连、旧文件与暂存清理；可控故障验证不等于已经复现用户的首次触发条件。

## 跨用户路由检查

同一网络命名空间中，TUN 覆盖取决于路由、UID、mark 与接口条件。核对其他用户的 TUN 时，以当前用户与当前目的地址的路由结果为准。[Meow TUN 设置](https://github.com/Ive4/meow-rs/blob/898daaf6126e31b19cfba7e63245291870e5c2b3/docs/tun.md)

[主机观察器](../crates/client-runtime/src/platform/host_network.rs)同时保留普通 IPv4/IPv6 查询和当前有效 UID 的 TCP/443 查询，后者用于普通覆盖检查。导出诊断另补 root 或 `SUDO_UID` 的对照及策略规则，不以另一用户身份发送请求。查询只读取路由，不修改 DNS、Tailscale、防火墙或任何用户的 TUN。

只用同 UID、TCP、443 的有效样本判断该样本；无法查询、元数据不匹配或权限不足保持未知，不借用 root 或普通样本冒充当前用户结论。旧报告没有 UID 样本时仍可读取普通路由。普通查询进 TUN、当前 UID 的 TCP 查询走物理网卡时记录 `tun_current_uid_route_bypass`，提示核对策略；不自动清除 UID 限制或重启外部实例。

启用 `auto-redirect` 时 TCP 可能经包过滤器标记/重定向，`ip route get` 看不到完整转发链；启动门禁保留原普通路由检查，不仅凭 UID TCP 样本回滚。`tun_configuration.auto_redirect` 用于辨别这类报告。任何路由样本都不等于真实 HTTPS 成功，不覆盖所有目标、源端口、带 mark/绑定网卡的 socket、旧连接或历史状态。长期 TLS 故障仍须结合同时段应用错误、DNS、控制响应与内核日志核对，见[网络恢复](agent-failures/network-recovery.md#长时间运行后的服务不可达)。
