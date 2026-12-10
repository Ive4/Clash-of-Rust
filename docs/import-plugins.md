# 导入插件规范（Import Plugin Protocol v1）

本文档定义 `Clash-of-Rust` 的导入插件接口契约、隔离会话模型与客户端接入行为。第三方/外部项目只需按本规范提供 `manifest.json` 与 `entry.js`，即可将自定义订阅协议、站点识别码、登录态续期或非标准配置格式转换为标准 Clash Meta YAML，并交由 `Clash-of-Rust` 全面接管后续管理。

## 设计边界

1. **插件只做导入与按需拉取，管理权 100% 归 Clash-of-Rust**：插件产出标准 Clash Meta YAML（或标准远程订阅 URL）后即退出。订阅切换、源码查看、订阅扩展、自定义规则、规则集库、全局覆写、备份恢复与 Meow 内核运行均由 `Clash-of-Rust` 原生管理。
2. **启用前强制获取新配置（可选生命周期）**：声明 `lifecycle.before_activate = true` 的插件订阅，每次启用、切换激活或冷启动拉起内核前都会触发插件重新获取最新 YAML，不默认沿用旧缓存；拉取失败或登录态失效时中止启用，防止拿着过期凭据连接节点触发服务端风控。
3. **隔离会话与凭据保护**：插件的 `secret` 输入字段与 `session` 会话态（如 `access_token`、`refresh_token`、`expires_at`、`device_id`）按订阅单独隔离存储，不写入 YAML，不出现在「订阅源码」、元数据序列化或诊断输出中。
4. **受控网络与审批机制**：插件运行在独立 QuickJS 沙箱中，无法直接访问文件系统或发起裸网络请求；所有 HTTP 请求由宿主校验域名白名单后代发，并复用现有代理/直连多路线下载器。插件安装或内容变更后须经用户核对摘要（SHA-256）并显式批准方可运行。

---

## 插件目录结构

一个插件是一个本地目录（开发与安装入口），包含：

```text
my-importer/
├── manifest.json   # 插件清单、匹配规则、输入字段与网络权限
└── entry.js        # QuickJS 入口脚本，导出 resolve(ctx)
```

资源上限：
- `manifest.json` + `entry.js` 合计不超过 **1 MiB**。
- 单次 `resolve(ctx)` 调用：堆上限 **32 MiB**、栈上限 **512 KiB**、单步 CPU 超时 **150 ms**。
- 单次宿主代发 HTTP 响应正文上限 **10 MiB**。

---

## 清单契约：`manifest.json`

```json
{
  "api_version": 1,
  "id": "example.nextin-importer",
  "name": "Nextin 导入插件",
  "version": "0.1.0",
  "description": "将 nextin:// 链接或站点识别码转换为标准 Clash YAML",
  "entry": "entry.js",
  "match": {
    "schemes": ["nextin"],
    "url_prefixes": []
  },
  "lifecycle": {
    "before_activate": true
  },
  "fields": [
    {
      "key": "uri",
      "label": "链接或识别码",
      "type": "text",
      "required": true,
      "placeholder": "nextin://install?url=..."
    },
    {
      "key": "token",
      "label": "访问令牌",
      "type": "secret",
      "required": false
    }
  ],
  "permissions": {
    "network": {
      "allowed_hosts": ["*input-host*", "api.example.invalid"],
      "https_only": true,
      "max_requests": 3
    }
  }
}
```

### 字段说明

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `api_version` | `number` | 是 | 固定为 `1`。 |
| `id` | `string` | 是 | 插件唯一标识，仅允许 ASCII 字母、数字、`.`、`-`、`_`，长度 1～64，不得包含路径分隔符或 `..`。 |
| `name` | `string` | 是 | 显示名称（非空，≤ 128 字节）。 |
| `version` | `string` | 是 | 版本字符串（非空，≤ 64 字节）。 |
| `description` | `string` | 否 | 插件用途简述（≤ 512 字节）。 |
| `entry` | `string` | 否 | 入口脚本相对路径，默认 `"entry.js"`，必须是同目录内的纯文件名。 |
| `match.schemes` | `string[]` | 否 | 自动匹配的 URL scheme 列表（小写，不含 `://`，如 `["nextin"]`）。 |
| `match.url_prefixes` | `string[]` | 否 | 自动匹配的 URL 前缀列表。 |
| `lifecycle.before_activate` | `boolean` | 否 | 默认 `false`。设为 `true` 时，每次启用/切换/冷启动该订阅前都会触发插件的 `before_activate` 事件拉取最新 YAML，失败即中止启用。 |
| `fields` | `FieldSpec[]` | 否 | 声明式输入字段，供各端渲染或 CLI 传参。 |
| `permissions.network.allowed_hosts` | `string[]` | 否 | 允许宿主代发请求的目标域名白名单：支持精确域名（`api.example.invalid`）、通配子域（`*.example.invalid`）、用户输入同域（`*input-host*`）或任意域名（`*`，审批时重点提示）。 |
| `permissions.network.https_only` | `boolean` | 否 | 默认 `true`。设为 `false` 才允许 `http://`。 |
| `permissions.network.max_requests` | `number` | 否 | 单次事件允许发起的 HTTP 请求次数上限，默认 `1`，最大 `8`。 |

### `FieldSpec` 字段

| 属性 | 类型 | 说明 |
| --- | --- | --- |
| `key` | `string` | 字段键名（非空，字母/数字/`_`/`-`）。 |
| `label` | `string` | 展示标签。 |
| `type` | `"text" \| "secret" \| "checkbox"` | `secret` 字段隔离存储、遮盖显示、不进源码与诊断输出。 |
| `required` | `boolean` | 是否必填，默认 `false`。 |
| `placeholder` | `string` | 可选占位提示。 |

---

## 运行时契约：`entry.js`

入口脚本必须定义全局同步函数 `resolve(ctx)`。宿主以状态机循环驱动执行：首次调用传入 `phase: "init"`；若插件返回 `action: "fetch"`，宿主完成域名白名单校验并通过订阅下载路线发出请求后，以 `phase: "after_http"` 再次调用 `resolve(ctx)`，直至返回终态动作或达到 `max_requests` 上限。

### 输入上下文 `ctx`

```ts
interface ResolveContext {
  event: "import" | "refresh" | "before_activate";
  phase: "init" | "after_http";
  raw_input: string | null;            // 自动匹配粘贴导入时的原始输入
  fields: Record<string, string>;      // 公开字段与本机隔离的 secret 字段
  session: Record<string, any> | null; // 上次持久化保存的隔离会话态
  state: any;                          // 同一次事件中上一步 fetch 透传的临时状态
  step: number;                        // 已完成的 HTTP 请求次数（初始为 0）
  now_unix: number;                    // 当前 UTC Unix 秒级时间戳
  response: null | {
    status: number;
    url: string;
    headers: Record<string, string>;   // 小写 header 名
    body_text: string | null;          // 合法 UTF-8 文本，非 UTF-8 时为 null
    body_base64: string;               // 原始响应字节的标准 Base64
  };
  http_error: string | null;           // 当 phase === "after_http" 且请求失败时的脱敏错误描述
}
```

### 返回动作 `Action`

`resolve(ctx)` 必须返回一个对象，包含 `action` 字段：

1. **发起受控 HTTP 请求 (`fetch`)**
   ```json
   {
     "action": "fetch",
     "request": {
       "method": "GET",
       "url": "https://api.example.invalid/v1/profile",
       "headers": {
         "Authorization": "Bearer ...",
         "User-Agent": "my-importer/0.1"
       },
       "body": null
     },
     "state": { "step": "fetch_profile" }
   }
   ```
   - `method` 支持 `GET`、`POST`、`PUT`、`PATCH`、`DELETE`（默认 `GET`）。
   - `request.url` 必须通过 `permissions.network` 的 `https_only` 与 `allowed_hosts` 校验，且不能访问回环/链路本地管理端口。

2. **交付最终配置 (`result`)**
   - 方式 A：交付标准 Clash Meta YAML（`before_activate` 必须采用此方式）
     ```json
     {
       "action": "result",
       "yaml": "proxies:\n  - name: demo\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n",
       "name": "示例订阅",
       "usage": "已用 10 GB / 总计 100 GB",
       "warnings": ["已跳过 1 个不受支持的节点"],
       "session": {
         "access_token": "tok_xxx",
         "refresh_token": "rt_xxx",
         "expires_at": 1799999999,
         "device_id": "dev_stable_01"
       }
     }
     ```
   - 方式 B：交付标准 Clash 远程订阅 URL（仅适用于 `import` 事件；交付后直接转为原生远程订阅，与插件完全解耦）
     ```json
     {
       "action": "result",
       "subscription_url": "https://example.invalid/clash.yaml",
       "name": "示例订阅"
     }
     ```
   - `session` 规则：
     - 省略或为 `undefined`：保持原有 `session` 不变；
     - 设为对象：以新对象原子替换本地 `session`；
     - 设为 `null`：清除本地 `session`。

3. **登录态彻底失效 (`reauth_required`)**
   ```json
   {
     "action": "reauth_required",
     "message": "登录已失效，请重新认证后再启用该订阅",
     "clear_session": true
   }
   ```
   - 中止本次导入、刷新或启用，绝不降级复用旧 YAML。

4. **返回可读错误 (`error`)**
   ```json
   {
     "action": "error",
     "message": "无法解析订阅响应"
   }
   ```
   - 返回的 `message` 面向用户展示，插件不得在错误文本中拼接密码、令牌或订阅私钥。

---

## 宿主内置工具：`cor`

宿主在 QuickJS 全局上下文中注入同步对象 `cor`，外部项目无需打包第三方 polyfill：

| 函数 | 说明 |
| --- | --- |
| `cor.urlParse(url)` | 解析 URL，返回 `{ scheme, host, port, path, query }`（`query` 为解码后的键值对象）。 |
| `cor.base64Encode(text)` | 将 UTF-8 字符串编码为标准 Base64。 |
| `cor.base64Decode(b64)` | 解码标准或 URL-safe Base64 为 UTF-8 字符串。 |
| `cor.yamlParse(yamlText)` | 使用宿主 `yaml_serde` 将 YAML 字符串解析为 JS 对象。 |
| `cor.yamlStringify(value)` | 使用宿主 `yaml_serde` 将 JS 对象序列化为规范 YAML 字符串。 |
| `cor.sha256Hex(text)` | 返回 UTF-8 字符串的小写十六进制 SHA-256 摘要。 |

---

## 最小对接示例

下面演示一个支持 `nextin://` 识别与登录态续期的最小 `entry.js` 骨架：

```js
function resolve(ctx) {
  if (ctx.phase === "init") {
    const session = ctx.session || {};
    const expired = !session.access_token || !session.expires_at || ctx.now_unix >= session.expires_at - 60;

    if (expired) {
      return {
        action: "fetch",
        request: {
          method: "POST",
          url: "https://api.example.invalid/auth/token",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            uri: ctx.fields.uri || ctx.raw_input,
            token: ctx.fields.token || "",
            device_id: session.device_id || "cor-device-1"
          })
        },
        state: { stage: "auth", device_id: session.device_id || "cor-device-1" }
      };
    }

    return {
      action: "fetch",
      request: {
        method: "GET",
        url: "https://api.example.invalid/profile/clash",
        headers: { Authorization: "Bearer " + session.access_token }
      },
      state: { stage: "download", session: session }
    };
  }

  if (ctx.http_error) {
    return { action: "error", message: "请求失败：" + ctx.http_error };
  }

  if (ctx.state && ctx.state.stage === "auth") {
    if (ctx.response.status === 401 || ctx.response.status === 403) {
      return { action: "reauth_required", message: "登录凭证无效或已过期", clear_session: true };
    }
    const auth = JSON.parse(ctx.response.body_text || "{}");
    const nextSession = {
      access_token: auth.access_token,
      expires_at: auth.expires_at,
      device_id: ctx.state.device_id
    };
    return {
      action: "fetch",
      request: {
        method: "GET",
        url: "https://api.example.invalid/profile/clash",
        headers: { Authorization: "Bearer " + nextSession.access_token }
      },
      state: { stage: "download", session: nextSession }
    };
  }

  if (ctx.response.status === 401 || ctx.response.status === 403) {
    return { action: "reauth_required", message: "会话已过期，请重新登录", clear_session: true };
  }
  if (ctx.response.status < 200 || ctx.response.status >= 300) {
    return { action: "error", message: "服务端返回异常状态码：" + ctx.response.status };
  }

  return {
    action: "result",
    yaml: ctx.response.body_text || "",
    name: "Nextin 订阅",
    session: ctx.state ? ctx.state.session : undefined
  };
}
```

---

## 本地存储、审批与 CLI 联调

1. **存储路径**：
   - 插件包与审批记录：`<data_dir>/import-plugins/installed/<plugin_id>/`（含 `manifest.json`、`entry.js`、`approval.json`）。
   - 订阅绑定与隔离会话：`<data_dir>/import-plugins/bindings/<profile_id>.json`（含 `plugin_id`、公开字段、隔离 `secret_fields` 与 `session`；删除订阅时自动清理）。
2. **桌面插件管理与 CLI 命令**：
   - **桌面 GUI**：在「订阅」页点击顶栏的「插件管理」，支持直接输入 GitHub 仓库（如 `ive4/Clash-Plugins`、`ive4/Clash-Plugins/子目录@分支`、`https://github.com/ive4/Clash-Plugins`）或本地目录路径新增插件，并在列表内一键启用、禁用或删除。
   - **CLI 管理与联调命令**：
     - `cor plugin install <SOURCE>`：从 GitHub 仓库（如 `ive4/Clash-Plugins`）或本地目录安装插件并输出 `manifest` / `entry` SHA-256 及声明的网络权限。
     - `cor plugin list`：列出已安装插件、启用与审批状态、匹配规则与生命周期配置。
     - `cor plugin enable <PLUGIN_ID>` / `cor plugin approve <PLUGIN_ID>`：核对当前 SHA-256 摘要并启用插件。
     - `cor plugin disable <PLUGIN_ID>`：禁用插件（保留本地文件，不再自动匹配或参与启用前刷新）。
     - `cor plugin remove <PLUGIN_ID>`：移除已安装插件。
     - `cor plugin test <DIR> [--input TEXT] [--fields-json JSON] [--event import|refresh|before_activate]`：直接对本地开发目录执行干跑（无需安装审批），打印脱敏后的请求轨迹、YAML 校验结果、`warnings` 与会话键名，方便外部项目快速开发联调。
     - `cor plugin import <PLUGIN_ID> [--name NAME] [--input TEXT] [--fields-json JSON]`：使用已启用插件导入订阅并交由 `Clash-of-Rust` 接管。
     - 若粘贴的来源匹配到唯一已启用插件的 `match.schemes` 或 `match.url_prefixes`，直接使用 `cor profile add <SOURCE>`（或桌面导入入口）也会自动触发该插件完成导入。
