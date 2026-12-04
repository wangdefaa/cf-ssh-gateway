# 管理接口与终端协议

中文 | [English](en/web-ui-api.md)

管理网页（`public/`）经同源 HTTP 和 WebSocket 与 Worker 通信。客户端接口见 [clients.md](clients.md)。

## 约定

管理请求带 `Authorization: Bearer <管理 token>` 和 `X-CFSSH-Web: 1`，有请求体时带 `content-type: application/json`。前端把管理 token 存在 `sessionStorage`（`cfssh.adminToken`）。

英文界面请求附带 `X-CFSSH-Lang: en`：网关将失败响应的 `error`、审计列表的 `outcome` / `detail`（终端命令子记录为用户输入，不翻译）和总览 `recentFailures` 的 `outcome` 译为英文，库内仍存中文。CLI 和 MCP 不带此头，固定返回中文。

启用 Access 单点登录（配齐 `ACCESS_TEAM_DOMAIN`、`ACCESS_AUD`、`ACCESS_ADMIN_EMAILS`）时，启动先无 token 调 `GET /v1/whoami`；命中管理员邮箱返回 `sso: true`，后续同源请求免 `Authorization`，退出跳 `/cdn-cgi/access/logout`。

时间戳均为毫秒级 Unix 时间，路径中连接名须 `encodeURIComponent`。成功返 200 / 201 JSON，失败返 `{"error": "...", ...}`：

| 状态码 | 含义 |
|---|---|
| `400` | 参数或正则非法、改了 AAD 绑定字段未重填凭据 |
| `401` | token 无效或已吊销（`token 无效`）、已过期（`token 已过期`），或 Access 邮箱不在管理员名单 |
| `403` | 权限不足、命令策略或令牌范围拒绝、提权失败、令牌次数用完（`token 的使用次数已用完`） |
| `404` | 资源不存在 |
| `409` | 重名、主机公钥不符、资源仍被引用、乐观锁冲突、VPC 网络仍有机器在用 |
| `412` | 主机公钥未登记，附 `fingerprint`、`keyType`（经跳板附 `hop`、`host`、`port`） |
| `502` / `504` | SSH 连接/认证失败或超时；调 Cloudflare API 失败（改 VPC 绑定时） |
| `503` | 审计或令牌扣次写失败，操作被拒 |

## 身份

### `GET /v1/whoami`

返回 `{"name": "admin", "admin": true, "sso": false, "version": "0.5.0"}`。无 token 且非 Access 管理员返 401。

网页签发的令牌多返回 `expiresAt`（毫秒时间戳，`null` 永不过期）、`maxUses`（`null` 不限）、`useCount`。管理 token、静态 token 和 SSO 管理员不含这三个字段。次数用完的令牌仍可调本接口和列机器；过期令牌一律 401。

管理网页（带 `X-CFSSH-Web: 1`）以管理身份调用时另带 `actorAliases`（设置里的身份别名），用于页面展示；命令行调用不返回该字段。

## 总览

### `GET /v1/admin/overview?range=24h|7d|30d`

只读不写审计。`range` 默认 `7d`；`24h` 按 UTC 整点分 24 格，`7d` / `30d` 按 UTC 整天分 7 / 30 格，最后一格含 `now`。

```json
{
  "range": "7d", "from": 1764028800000, "now": 1764595200000, "bucketMs": 86400000,
  "machines": { "total": 4 },
  "tokens": { "active": 3, "expiringSoon": 1, "nearLimit": 1, "exhausted": 0, "expired": 0, "revoked": 1 },
  "activity": [{ "t": 1764028800000, "ok": 42, "fail": 2, "running": 0 }],
  "totals": { "ok": 308, "fail": 12, "running": 0 },
  "topMachines": [{ "name": "web-1", "count": 120, "fail": 3 }],
  "topActors": [{ "name": "laptop", "count": 180, "fail": 4 }],
  "topActions": [{ "action": "exec", "count": 210 }],
  "recentFailures": [
    { "id": 98, "ts": 1764594000000, "actor": "laptop/mcp", "action": "exec", "connection": "web-1", "outcome": "error 403: 命令命中黑名单，拒绝执行", "parent_id": null }
  ],
  "retention": { "days": 90, "lastPrune": null }
}
```

- 统计覆盖窗口内的顶层审计（不含终端子记录），任务（`run`）本身不计，改计其内部各步骤（按步骤时间分格，通过 `audit_run` 往前多查 4 小时开的任务）。窗口按 UTC 对齐，从总览跳审计页时会带上 `from` 保持口径一致。
- `tokens.active` 含 `API_TOKENS` 静态令牌；`expiringSoon` 为 7 天内到期的有效令牌；`nearLimit` 为限次且已用 ≥80%、尚未用完的有效令牌。
- 三个排行各取前 5（`topActors` 合并 `/mcp` 与 `(邮箱)` 后缀，`topMachines` 忽略无机器记录）；`recentFailures` 取最近 10 条失败（含任务步骤，附 `parent_id`），无 `detail`，`outcome` 上限 200 字。

## 机器

### `GET /v1/admin/connections`

返回全部机器配置数组（不含凭据明文）：

```json
[
  {
    "name": "web-1", "group": "prod", "tags": ["web", "cn"],
    "host": "10.0.0.5", "port": 22, "username": "deploy",
    "authType": "password", "keyId": null, "keyName": null, "keyCert": false, "pty": null,
    "commandWhitelist": [], "commandBlacklist": ["^rm\\s"],
    "jumpHosts": ["bastion"], "usedAsJumpBy": [], "network": null,
    "privilegeEnabled": true, "sudoUser": null, "suUser": "oracle",
    "hasSudoPassword": false, "hasSuPassword": true,
    "sysinfo": {
      "os": { "id": "debian", "idLike": [], "name": "Debian GNU/Linux", "version": "13", "pretty": "Debian GNU/Linux 13 (trixie)" },
      "arch": "x86_64", "at": 1764480000000
    },
    "updatedAt": 1764480000000
  }
]
```

`authType` 为 `"password"` 或 `"key"`（`keyId` 非空即引用密钥库）；`keyCert: true` 表示用该密钥签短期证书登录；`sysinfo` 未读过为 `null`，读不到架构时带 `archNote`（`denied` 或 `failed`）；`pty: null` 默认不分配；`sudoUser` / `suUser` 为 `null` 即 `root`；`network` 为 Workers VPC 绑定名，`null` 表示公网直连。

### `GET /v1/admin/networks`

返回当前生效的 VPC 网络绑定名 `{"networks": ["VPC_HOME"]}`（来自 `wrangler.jsonc` 或[网页配置](#vpc-网络绑定)），未配为空数组。

### `PUT /v1/admin/connections/:name`

新增或整条更新（除凭据外，未传字段按默认值覆盖），连接名不可改。

请求体含 `host`、`port`、`username`，可选 `group`、`tags`、`pty`、`commandWhitelist`、`commandBlacklist`、`jumpHosts`、`network`、`privilegeEnabled`、`sudoUser`、`suUser`、`sudoPassword`、`suPassword`、`keyCert`、`expectedUpdatedAt`，以及凭据三选一：

- `password`、`privateKey`（可附 `passphrase`，PEM / OpenSSH 格式）或 `keyId`。修改时全不传则沿用原凭据；非密钥库凭据改了 `host` / `port` / `username` / `network` / `jumpHosts` 须重填，否则 400。
- `keyCert`：仅配合 `keyId` 使用，和 `password` / `privateKey` 同传返 400。传 `keyId` 时省略即 `false`，未传 `keyId` 时省略则沿用。
- `sudoPassword` / `suPassword`：传串设置（无换行，≤1024 字符）、传 `null` 清除、省略沿用；改绑定字段且原存有提权密码时须重填或清除，同时关提权则直接丢弃。目标用户名须满足 `^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`。
- `jumpHosts` 最多 3 台、不重不含自身且均已存在；与 `network` 互斥（经跳板时由首跳决定网络）。`network` 指向不存在的绑定返 400。正则名单含 POSIX 字符类返 400。
- `expectedUpdatedAt`（乐观锁）：编辑传原 `updatedAt`，新建传 `null`，不传不检查；冲突返 409 `{"error", "code": "conflict", "updatedAt"}`。

返回 `{"ok": true, "created": true|false, "updatedAt": ...}`。若作为跳板且改了 `host` / `port` / `username` / `network`，另附 `credentialsInvalidated: ["db-1"]`。

### `DELETE /v1/admin/connections/:name`

返回 `{"ok": true}`；仍被作跳板返 409 `{"error", "usedBy": ["db-1"]}`。同事务从各令牌 `connections` 中移除该机。

### `POST /v1/admin/test`

请求 `{"connection": "web-1", "sysinfo"?: true}`，只握手和认证，返 `{"ok": true, "latencyMs": 312, "keyType": "ssh-rsa", "fingerprint": "SHA256:...", "kex": "mlkem768x25519-sha256"}`，`kex` 是协商出的密钥交换算法。凭主机 CA 证书通过时附 `hostCa`；经跳板遇 412 / 409 附 `hop`（目标机自身为 `null`）、`host`、`port`（受限令牌遇范围外跳板不返回）。`sysinfo: true` 时顺带读系统和架构并写库（见 [security.md](security.md#读取系统信息)），结果附 `sysinfo`。保存机器（新建或改地址/跳板）后网关也会在后台读一次。

### `POST /v1/admin/test-draft`

按表单配置试连不落库。请求体同 `PUT`（忽略 `expectedUpdatedAt` 和提权字段），另加可选 `name` 和 `existing`（编辑时沿用原凭据）。返回同 `test`，成功附 `route: [{"name", "host", "port"}, ...]`。

### `POST /v1/admin/trust-draft`

配合 `test-draft` 登记路线上某一跳指纹。请求体同 `test-draft` 加 `trust: {"host", "port", "fingerprint", "keyType?"}`，重握手核对后按 `host:port` 登记，返 `{"ok": true, "result": "added"|"exists", "host", "port", "keyType", "fingerprint"}`。不在路线或指纹不符返 400，冲突 409，前置跳板未登记 412（附 `hop`）。

### `POST /v1/session/close`

请求 `{"connection"?: "web-1", "jobs"?: true}`（省略 `connection` 则断开全部，受限令牌仅断范围内），返 `{"ok": true, "closed": ["web-1"], "busy": []}`。有后台命令在跑的机器不断开，列在 `busy` 里。`jobs: true` 先停掉这台机器上在跑的后台命令再断开，返回另带 `stoppedJobs`；仅管理身份可用（令牌返 403），且须指明 `connection`（否则 400）。

## 命令执行

### `POST /v1/exec`

请求 `{"connection", "command", "directory"?, "timeoutMs"?, "pty"?, "privilege"?, "run"?}`（`timeoutMs` 默认 30000、上限 3600000；`privilege` 为 `"sudo"` / `"su"`）。

返回 `{"ok": true, "exitCode", "signal"?, "timedOut", "abnormal", "truncated", "stdout", "stderr"}`（每路输出上限 2 MiB）。开了命令输出留存时，返回后在后台加密写入 R2，不影响响应（见[留存的命令输出](#留存的命令输出)）。

提权失败返 403 并附 `privilegeError`（`wrong_password`、`password_required`、`not_allowed`、`need_tty`、`auth_failed`），超时 504，断连 502。

## 交互式终端

### `POST /v1/admin/shell/ticket`

仅管理身份。请求 `{"connection": "web-1"}`，返 30 秒一次性票据 `{"ticket": "...", "expiresAt": ...}`。

### WebSocket `GET /v1/shell?ticket=<票据>&cols=<10..500>&rows=<5..200>&lang=<zh|en>`

基于当前 `location` 拼 `ws:` / `wss:`，`binaryType` 设 `'arraybuffer'`。`lang=en` 时 `error` 消息译为英文。重连须重申票据，无效或过期拒握手。

客户端 → 服务端（文本 JSON）：

| 帧 | 说明 |
|---|---|
| `{"t":"i","d":"ls\r"}` | 键盘输入（xterm `onData`） |
| `{"t":"b","d":"..."}` | 二进制输入（xterm `onBinary`，每字符 0–255） |
| `{"t":"r","c":120,"r":40}` | 终端尺寸变化 |
| `{"t":"p"}` | 心跳，建议每 25 秒一次（90 秒无消息断开） |

服务端 → 客户端（二进制帧为 UTF-8 输出，文本 JSON 如下）：

| 帧 | 说明 |
|---|---|
| `{"t":"rec","on":true}` | 正在录像（开录时在 `ready` 前发送） |
| `{"t":"rec","on":false,"reason":"truncated"\|"failed"}` | 录像中途停止，终端照常 |
| `{"t":"ready"}` | shell 就绪，此前输入会缓冲 |
| `{"t":"error","status":412,"error":"...","fingerprint"?,"keyType"?}` | 出错并断开；`status` 同 HTTP，另含 `408` 超 12 小时、`410` 机器被改/删、`503`/`500` 审计失败 |
| `{"t":"exit","code":0,"signal":null}` | 远端退出并断开 |
| `{"t":"p"}` | 心跳回应 |

## 主机公钥与主机 CA

**主机公钥**

- `GET /v1/admin/known-hosts`：返 `[{host, port, key_type, fingerprint, added_at, added_by}]`。
- `POST /v1/admin/probe`：`{"connection", "keyTypes"?}`，只握手不发凭据，返 `{"ok": true, "host", "port", "keyType", "fingerprint", "kex", "registered": "match"|"none"|"mismatch"}`（前置跳板缺指纹返 412 + `hop`）。不给 `keyTypes` 时按 RSA、P-384、P-521、Ed25519、P-256 的顺序协商。
- `POST /v1/trust-host`：`{"connection", "fingerprint", "keyType"?}`，返 `{"ok": true, "result": "added"|"exists", "keyType", "fingerprint"}`，不覆盖已有记录（不一致 409）。
- `POST /v1/admin/known-hosts/delete`：`{"host", "port"?, "keyType"?}`（`port` 默认 22，省 `keyType` 删该主机全部），返 `{"ok": true, "deleted": 1}`。

**主机 CA**

- `GET /v1/admin/host-cas`：返 `[{id, name, keyType, publicKey, fingerprint, hosts, comment, addedAt, addedBy}]`。
- `POST /v1/admin/host-cas`：`{"name", "publicKey", "hosts"?}`，返 201 同上对象。`publicKey` 支持标准 `.pub` 单行或 `@cert-authority 主机名单 类型 base64` 行；`hosts` 为通配数组（`*`、`?`，最多 32 条），省则取 `@cert-authority` 行里的，皆空返 400。两种来源同样校验：只认字母、数字、`. _ : -` 和通配符，OpenSSH 的 `!排除` 和 `[主机]:端口` 写法不支持，返 400。支持 ed25519、ECDSA、RSA；重名或同公钥返 409；先写 `host-ca.add` 审计再入库。
- `DELETE /v1/admin/host-cas/:id`：返 `{"ok": true}`（不存在 404），断开匹配它的缓存连接和终端（连同在跑的后台命令）。有机器没断开时另带 `closeIncomplete: true` 和 `closeFailed`（机器名数组），审计结果记 `ok close-failed=N`；这些连接到空闲超时或终端关闭才断。

## 密钥库

- `GET /v1/admin/keys`：返 `[{id, name, keyType, fingerprint, publicKey, comment, encrypted, createdAt, createdBy, usedBy}]`，不含私钥或口令。
- `POST /v1/admin/keys`：返 201 密钥对象（重名 409，解析失败 400），二选一：
  - 生成：`{"name", "generate": true, "algorithm"?, "comment"?}`，`algorithm` 默认 `ecdsa-p384`，支持 `ed25519`、`ecdsa-p256/384/521`、`rsa-2048/3072/4096`。
  - 导入：`{"name", "privateKey", "passphrase"?, "comment"?}`。
- `DELETE /v1/admin/keys/:id`：返 `{"ok": true}`；被引用返 409 `{"error", "usedBy"}`。
- `POST /v1/admin/keys/:id/install`：`{"connection", "switchAuth"?}`，用现有凭据把公钥写入 `~/.ssh/authorized_keys` 并用新密钥验登，`switchAuth` 默认 `true` 时切认证方式，返 `{"ok": true, "installed": "added"|"exists", "verified": true, "switched": true}`；写入成功但验登失败返 502 且不切换。

## API 令牌

- `GET /v1/admin/tokens`：返回 `source: "d1"`（可改可吊，`lastUsedAt` 每分钟最多更一次）、`source: "secret"`（`API_TOKENS`，只读无范围，期限和次数均 `null`）和已吊销记录。字段：`id, name, prefix, source, createdAt, createdBy, lastUsedAt, revokedAt, connections, commandWhitelist, commandBlacklist, expiresAt, maxUses, useCount`。`connections` 为 `null` 表全部、`[]` 表无。
- `POST /v1/admin/tokens`：`{"name", "connections"?, "commandWhitelist"?, "commandBlacklist"?, "expiresAt"?, "maxUses"?}`。`name` 1–64 字符无空白/控制字符/括号/斜杠/`@`，不能是 `admin`、`system`，不能以 `oauth:` 开头，也不能和某条身份别名的显示名相同（409）；`expiresAt` 须在未来且 ≤3650 天；`maxUses` 为 1–1000000 整数；两者传 `null` 或省略为不限。返 201 含一次性明文 `token`（`cfs_` + 43 字符）及 `useCount: 0`。未吊销重名返 409（含已过期未吊销的）。
- `PATCH /v1/admin/tokens/:id`：更新 `connections` / `commandWhitelist` / `commandBlacklist` / `expiresAt` / `maxUses` 任意非空子集（不可改 `name`，传 `useCount` 返 400，清空名单传 `[]`），下次请求生效。不存在 404，已吊销 409，改动记 `token.update`。改了范围（三个名单任一）时停掉这个令牌在跑的后台命令，返回另带 `stoppedJobs` 和 `jobsNotStopped`（没通知到的机器数）。
- `DELETE /v1/admin/tokens/:id`：立即吊销，并停掉它在跑的后台命令，返 `{"ok": true, "stoppedJobs": 0, "jobsNotStopped": 0}`（`jobsNotStopped` 是没通知到的机器数，不为 0 时审计详情里写明）。
- `POST /v1/admin/tokens/:id/purge`：删除已吊销的令牌，从列表去掉，返 `{"ok": true}`，记 `token.delete`；审计记录不动。未吊销返 409，不存在返 404。

范围、有效期和次数只约束 `source: "d1"` 令牌。计次覆盖所有先写审计 `started` 的机器操作：`exec`、`jobs`、`trust-host`、`upload/prepare`、`download`、`fs/mkdirp`，以及 MCP 的 `ssh_exec`、`ssh_job_start`、`ssh_read_file`、`ssh_write_file`、`ssh_trust_host`；列机器、`whoami`、`fs/stat`、`fs/walk`、分块 `PUT /v1/upload`、`session/close`、`runs`、`jobs/poll`、`jobs/stop` 不计次。原子扣次、次数用完后的 403、上传分块校验和范围防探测规则见 [security.md](security.md#令牌有效期和次数)。

## OAuth 授权

claude.ai 这类客户端经 OAuth 接入时用，流程见 [clients.md](clients.md#claudeai-自定义连接器)，规则见 [security.md](security.md#oauth-授权)。下面的接口都要管理身份。

授权页 `GET /oauth/authorize?...` 返回管理网页的外壳，页面把地址里的参数放进 `request`（字段名改成驼峰，值不动）交给网关校验：`{"clientId", "redirectUri", "responseType", "codeChallenge", "codeChallengeMethod", "state"?, "resource"?, "scope"?}`。同一个参数出现多次时传数组，网关拒绝。

- `POST /v1/admin/oauth/authorize/check`：`{"request"}`。校验参数并取客户端元数据文档，返回 `{"client": {"id", "host", "name"}, "redirect": {"uri", "host"}, "resource", "suggestedName", "takenNames"}`。不合规返 400，页面上直接显示，不跳回客户端。只读，不记审计。
- `POST /v1/admin/oauth/authorize`：`{"request", "grant": {"name", "connections", "expiresAt", "commandWhitelist"?, "commandBlacklist"?}}`。`name` 1–64 字符，无空白/控制字符/括号/斜杠/`@`（审计身份是 `oauth:<name>`，所以不像令牌名那样禁用 `admin`、`system`）。`connections` 和 `expiresAt` 必须写明，不限传 `null`，漏传返 400；取值规则同 `POST /v1/admin/tokens`，不支持 `maxUses`。先写审计 `oauth.authorize` 再建授权，返 201 `{"id", "name", "redirectTo", "codeExpiresAt"}`，页面跳到 `redirectTo`（回调地址带一次性授权码、`state` 和 `iss`）。已有未吊销的同名授权（过期了没吊销的也算），或已有令牌、`API_TOKENS` 名字、身份别名叫 `oauth:<name>`，返 409。同名但还没连上的旧授权会被这次替换。
- `POST /v1/admin/oauth/authorize/deny`：`{"request"}`。记 `oauth.deny`，返 `{"redirectTo"}`（回调地址带 `error=access_denied`、`state` 和 `iss`）。
- `GET /v1/admin/oauth/grants`：授权列表（含已吊销的）。字段：`id, name, actor, clientId, clientHost, redirectUri, resource, createdAt, createdBy, activatedAt, expiresAt, lastUsedAt, revokedAt, revokedReason, connections, commandWhitelist, commandBlacklist`。`activatedAt` 为 `null` 表示批准了但客户端还没来换令牌；`revokedReason` 为 `admin`（手动吊销）、`code-reuse`、`code-failed` 或 `refresh-reuse`（自动吊销，见 security.md）。
- `DELETE /v1/admin/oauth/grants/:id`：立即吊销，并停掉它在跑的后台命令，返 `{"ok": true, "stoppedJobs": 0, "jobsNotStopped": 0}`，记 `oauth.revoke`。不存在或已吊销返 404。
- `POST /v1/admin/oauth/grants/:id/purge`：删除已吊销的授权，从列表去掉，返 `{"ok": true}`，记 `oauth.delete`；审计记录不动。未吊销返 409，不存在返 404。

## 审计日志

### `GET /v1/admin/audit?limit=100&connection=web-1`

按 `id` 倒序返回顶层记录数组（下划线字段）。`limit` 1–5000；`before` 按 `id < before` 游标翻页；`offset` 在 `before` 后跳页；`count=1` 在响应头返回 `X-Total-Count`（最多往后计 1000 条，未完附 `X-Total-More: 1`）。数完时再附 `X-Total-Outcomes: success=169,failure=11,denied=5,running=1`（`denied` 为 `error 403` 及仅有被拒步骤的任务，不计入 `failure`）。

筛选参数（可组合，AND；非法返 400）：

| 参数 | 说明 |
|---|---|
| `connection` | 机器名精确匹配（走 `(connection, id)` 索引） |
| `from` / `to` | 毫秒时间戳闭区间，`from <= to`（经 `ts` 索引换 `id` 边界，留 10 分钟余量） |
| `q` | 关键字（≤200 字符），不分 ASCII 大小写子串匹配 `detail`、`actor`、`connection`，同时命中终端命令和任务步骤并返回其顶层记录 |
| `actor` | 身份精确匹配；写基础名如 `laptop` 会同时匹配 `laptop/mcp` 和 `laptop(a@b.com)`，写 `laptop/mcp` 则只匹配 MCP |
| `action` | 精确匹配，以 `.` 结尾按前缀匹配（如 `token.`）；包含对应步骤的任务一并返回（≤64 字符，限字母数字及 `. _ -`） |
| `outcome` | `running`（`started`）、`failure`（`error*`、`timeout`、`abnormal`、`stopped`、`missing`、`cmd-audit-failed`、含失败/被拒步骤的任务）、`success`（其余全部，含命令和终端的任意退出码：命令跑完就不算失败） |

仅 `connection` 和 `from`/`to` 有索引（避免多索引占 D1 每日 10 万行写入额度），大表查询建议配合时间或机器筛选。审计页仅输关键字即时搜索时不带 `count=1`（多取 1 条探下一页），回车或到尾页才计数。

```json
[
  { "id": 42, "ts": 1764480000000, "actor": "admin", "action": "exec", "connection": "web-1",
    "detail": "mysql -u app -p*** -e 'select 1'", "outcome": "exit=0", "duration_ms": 120, "parent_id": null,
    "exec_output": "saved" },
  { "id": 40, "ts": 1764479000000, "actor": "admin", "action": "shell", "connection": "web-1",
    "detail": "交互式终端 120x40", "outcome": "exit=0 in=812 out=20488 cmds=3", "duration_ms": 492000, "parent_id": null,
    "exec_output": null, "recording": "saved", "command_count": 3,
    "commands": [{ "id": 41, "ts": 1764479010000, "detail": "sudo systemctl restart nginx", "outcome": "cmd" }] },
  { "id": 30, "ts": 1764478000000, "actor": "laptop", "action": "run", "connection": "web-1",
    "detail": "升级 nginx", "outcome": "steps=2 failed=0 denied=0 nonzero=1", "duration_ms": 61000, "parent_id": null,
    "exec_output": null, "command_count": 2, "run": { "steps": 2, "failed": 0, "denied": 0, "nonzero": 1, "last_ts": 1764478050000 },
    "commands": [
      { "id": 31, "ts": 1764478001000, "action": "exec", "detail": "nginx -t", "outcome": "exit=1", "duration_ms": 80, "exec_output": "saved" },
      { "id": 33, "ts": 1764478050000, "action": "exec", "detail": "apt-get install -y nginx", "outcome": "exit=0", "duration_ms": 9000, "exec_output": "truncated" }
    ] }
]
```

记录附加字段说明：

- `exec_output`（仅 `exec` 可能有值，后台写入所以刚完的命令略有延迟）：`null`（未开留存或未执行）、`saved`、`truncated`（超 256 KiB 仅留头尾）、`empty`（无输出）、`failed`（存失败）、`expired`（按当前保留期限和清理水位即时换算）。
- `recording`（仅开了录像的 `shell` 带此字段）：`recording`（正在录或网关重启中断）、`saved`、`truncated`（超 8 MiB）、`failed`、`expired`（换算同 `exec_output`）。
- `shell` 附最近 200 条正序 `commands` 和 `command_count`，子记录 `outcome` 为 `cmd` / `cmd-screen` / `cmd-keys` / `hidden`。
- `run`（任务）进行中 `outcome` 为 `started`，结束后为 `steps=N failed=N denied=N nonzero=N`（自动结束附 ` idle` 或 ` expired`，超期未结算的在列表返回前补写）。`failed` 只数网关层面的失败（连接、认证、指纹、超时、异常断开、后台命令被停掉、网关出错），被拒绝的数在 `denied`，命令跑完但退出码非 0 的数在 `nonzero`、不算失败；早先的汇总没有 `nonzero`，非零退出算在 `failed` 里。附实时统计 `run` 及最近 200 步 `commands`（`command_count` 含上传完成记录，`run.steps` 不含）。

### `GET /v1/admin/audit?parent=40&limit=5000&after=0`

按时间正序取终端会话命令（`action: "shell.cmd"`）或任务全部步骤。超 `limit` 时把上一页末条 `id` 传入 `after` 翻页。

常见 `action`：`exec`、`shell`、`run`、`read-file`、`write-file`、`upload.prepare`、`upload`、`download`、`mkdirp`、`walk`、`test`、`probe`、`trust-host`、`session.close`、`conn.create|update|delete`、`key.create|delete|install`、`token.create|update|revoke|delete`、`oauth.authorize|deny|connect|revoke|delete`、`known-hosts.delete`、`host-ca.add|delete`、`settings.update`、`vpc.update`、`audit.export`、`audit.prune`（`actor: "system"`）、`audit.archive.download`、`exec.output.view`（旧版本留下的）、`exec.output.prune`（`system`）、`exec.output.purge`、`recording.view`、`recording.prune`（`system`）。

### 留存的命令输出

#### `GET /v1/admin/audit/exec-output?id=42`

取单条 `exec` 留存的输出（仅管理身份，响应带 `Cache-Control: no-store`）。不写审计，由 DO 从 R2 解密解压返回：

```json
{
  "id": 42, "exitCode": 0, "signal": null, "timedOut": false, "abnormal": false,
  "captureTruncated": false, "truncated": true,
  "stdout": { "text": "开头……", "tail": "……结尾", "bytes": 812345, "omitted": 400000 },
  "stderr": { "text": "", "tail": "", "bytes": 0, "omitted": 0 }
}
```

`text` 为开头（未省略时即全部），`tail` 为结尾，`bytes` 为原 UTF-8 字节数，`omitted` 为省略字节数；`truncated` 指保存超 256 KiB，`captureTruncated` 指执行时超 2 MiB。`id` 非法返 400；记录不存在、无输出、已过期、未配 `ARCHIVE` 或对象缺失返 404；解密失败返 500。

#### `GET /v1/admin/audit/run-output?run=77&id=78`

取任务内某一步 `exec` 的留存输出（仅管理身份，`Cache-Control: no-store`），结构与错误码同上，不写审计；只认归属该任务的步骤，单条命令不可调用。网页任务详情和任务回放共用此接口。

#### `POST /v1/admin/exec-output/purge`

清空所有已存命令输出和终端录像（仅管理身份，未配 `ARCHIVE` 返 400）。先写 `exec.output.purge`（fail-closed 503），用同一时间点删除 `exec/` 和 `rec/` 下截至当前的对象并更新 `execOutputLastPrune` / `recordingLastPrune`，任一边出错返 502。

返回 `{"deleted": 120, "more": false, "recordingsDeleted": 3, "recordingsMore": false, "settings": {...}}`（两边单次各最多删 20000 对象，`more` / `recordingsMore` 为真时再调一次继续）。

### 终端录像

仅管理身份可调，分两步拉取（格式与加密见 [security.md](security.md#终端录像)）：

#### `GET /v1/admin/audit/recording?id=40`

取 `shell` 录像元数据并发放查看票据（`Cache-Control: no-store`）。`id` 非法 400；无录像、已过期、未配 `ARCHIVE` 或一块未写成返 404（不写审计）。其余先写 `recording.view`（fail-closed 503），再列对象，无对象返 404 并记 `missing`：

```json
{
  "id": 40, "connection": "web-1", "ts": 1764479000000, "status": "saved",
  "chunks": 7, "bytes": 183245,
  "ticket": "<查看票据>", "ticketExpiresAt": 1764479600000
}
```

`chunks` 为从 0 起连续块数，`bytes` 为加密后总大小，`ticket` 10 分钟有效且绑定记录和身份（过期需重调本接口）。

#### `GET /v1/admin/audit/recording/chunk?id=40&seq=0&ticket=<查看票据>`

取第 `seq` 块（0 起），不写审计。票据非法、过期或与记录/身份不符直接 403；每次重验记录和保留期限（失效返 404）；解密失败 500。返回解密后的原始 gzip 字节（`Content-Type: application/gzip`，`Cache-Control: no-store`，无 `Content-Encoding`），浏览器用 `DecompressionStream('gzip')` 解压。

解压后为 asciicast v3 风格 NDJSON：第 0 块首行是头 `{"version":3,"term":{"cols":80,"rows":24,"type":"xterm-256color"},"timestamp":<Unix 秒>}`，其余每行 `[间隔秒数, 事件码, 数据]`（跨块连续计时）：

| 事件码 | 数据 |
|---|---|
| `o` | UTF-8 输出文字（坏字节换 U+FFFD） |
| `r` | 窗口尺寸，如 `"120x40"` |
| `x` | 退出码或信号名（断连无退出码为空串），最多一条在末尾 |
| `m` | 标记，`"truncated"` 表示超上限停录 |

### 导出

网页按筛选条件以 `before` 游标每页拉 1000 条（配 `X-CFSSH-Lang: zh` 取原文），终端子记录不全时用 `parent` + `after` 补齐，在浏览器本地生成 CSV（UTF-8 BOM，防公式注入）或 JSON Lines（上限 10 万行）。导出前后留痕：

- `POST /v1/admin/audit/export`：传 `{"format": "csv"|"jsonl", ...筛选条件}`，先写 `audit.export`（`started`，写不进返 503），返 201 `{"id", "before"}`，导出按 `before` 做快照边界。
- `POST /v1/admin/audit/export/finish`：传 `{"id", "rows", "status": "done"|"truncated"|"cancelled"|"failed"}`，回填结果和耗时；只认同身份且仍在 `started` 的记录，否则 404。

### 归档（R2）

仅管理身份可访问：

- `GET /v1/admin/audit/archives?cursor=&limit=50`：倒序列出 `audit/` 下 `.jsonl.gz` 归档（`limit` 1–1000，`cursor` 为上页末条 key），返 `{"enabled": true, "items": [{"key", "size", "uploaded", "rows", "minId", "maxId", "minTs", "maxTs"}], "cursor": "..." | null}`。未配 `ARCHIVE` 返 `{"enabled": false, "items": []}`；停用归档后已有文件仍可列出下载。对象自定义元数据含 `rows`、`minId`、`maxId`、`minTs`、`maxTs` 及未压缩 `sha256`。
- `GET /v1/admin/audit/archives/download?key=...`：校验 `key`（`audit/` 开头、`.jsonl.gz` 结尾、无 `..`、≤256 字符，非法 400；无桶或无对象 404），先写 `audit.archive.download`（503 fail-closed），原样流式返回 `application/gzip`。

## 设置与定时任务

### `GET /v1/admin/settings`

```json
{
  "auditRetentionDays": 90,
  "auditLastPrune": { "at": 1764529200000, "cutoff": 1756753200000, "deleted": 12, "more": false, "archived": 12, "objects": 1 },
  "auditPruneMax": 5000,
  "archiveBucket": true,
  "auditArchive": true, "auditArchiveEnabled": true,
  "execOutput": false, "execOutputEnabled": false,
  "execOutputRetentionDays": 30, "execOutputEffectiveDays": 30, "execOutputMaxBytes": 262144,
  "execOutputLastPrune": null,
  "recording": false, "recordingEnabled": false, "recordingMaxBytes": 8388608,
  "recordingLastPrune": null,
  "actorAliases": [{ "identity": "alice@example.com", "name": "小王" }],
  "updatedAt": 1764480000000, "updatedBy": "admin"
}
```

`actorAliases` 为身份别名列表（按 `identity` 排序），用于把 Access 邮箱或以 `.access` 结尾的服务令牌 ID 在网页上显示为易读名称；仅影响展示，审计、筛选、导出及其他接口保留原值。

`auditRetentionDays` 为 `null` 表永久保留；`archiveBucket` 表示是否绑定 `ARCHIVE`；`*Enabled` 为 `archiveBucket && 对应开关`；`execOutputEffectiveDays` 取输出天数与审计天数的较小值；`execOutputLastPrune` / `recordingLastPrune` 含 `{at, cutoff, deleted, more, through, error?}`（录像多 `objects`，`deleted` 按段计），`through` 用于列表实时换算 `expired`；`updatedAt` / `updatedBy` 记录上次改审计保留期限的时间与身份。

### `PATCH /v1/admin/settings`

传任意非空子集，返回更新后的设置；每项有变化记一条 `settings.update`：

| 字段 | 取值 |
|---|---|
| `auditRetentionDays` | 1–3650 整数，或 `null`（永久） |
| `auditArchive` | 布尔（`false` 时清理直接删库） |
| `execOutput` | 布尔 |
| `execOutputRetentionDays` | 1–3650 整数（同时管终端录像） |
| `recording` | 布尔（仅对之后新开终端生效） |
| `actorAliases` | 整份替换，最多 100 条：`identity` 为邮箱或 `.access` 结尾的服务令牌 ID（≤128 字符，存小写、不重复）；`name` 为 1–32 字符，不含括号、斜杠和不可见字符；不能是 `admin`、`system`，不能以 `oauth:` 开头，不能是邮箱或服务令牌 ID 的样子，新起或改过的不能和令牌同名（409，不分大小写）；几个身份可以用同一个显示名。每条增删改记一条 `settings.update`，单次超 10 条合记一条 |

未知字段、空体、类型错，或未配 `ARCHIVE` 却开启任一 R2 开关均返 400（关闭随时允许）。请求体上限 32 KiB。

### 定时任务

`wrangler.jsonc` 配置每天 UTC 19:00（北京时间 03:00）触发，用同一基准时间依次清理：过期命令输出（最多 20000 份，记 `exec.output.prune`）→ 过期终端录像（最多 20000 对象，记 `recording.prune`）→ 超期审计及终端子记录（最多 5000 条，开归档则由 `AuditArchiver` DO 先写 R2 再删，记 `audit.prune`）。从未开启过留存/录像时跳过对应步骤；停用后旧数据仍照常到期清理。同一次任务还会清掉过期的 OAuth 令牌、过期一天以上的授权码、批准后一天都没连上的授权（不记审计）；已吊销的授权不清，留到管理员删除。

## VPC 网络绑定

安全模型见 [security.md](security.md#在网页上配置网络绑定)，配置见 [deploy.md](deploy.md#在网页上配置网络绑定可选)。

### `GET /v1/admin/vpc`

仅管理身份（令牌 403）：

```json
{
  "editable": true, "blocked": null,
  "bindings": [
    { "name": "VPC", "target": "cf1:network", "machines": ["db-ro"], "live": true },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6", "machines": [], "live": false }
  ],
  "saved": [
    { "name": "VPC", "target": "cf1:network" },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6" }
  ],
  "drift": false,
  "snippet": "\"vpc_networks\": [...]",
  "readError": null,
  "lastApplied": { "at": 1764560000000, "by": "admin(a@b.com)", "versionId": "...", "fromVersionId": "..." }
}
```

- `editable` 等价于 `blocked === null`。`blocked` 按优先级取首个不满足项：`no-access`（未配 Access）、`no-access-user`（JWT 无 `email`，如服务令牌）、`not-admin`、`no-api-token`（缺 `CF_API_TOKEN` 或 `CF_ACCOUNT_ID`）、`read-failed`（读 Cloudflare 失败，原因见 `readError`）。
- `bindings` 按名排序：可编辑时以 Cloudflare API 为准，不可编辑时不调 API 只列 env 里的绑定名（`target: null`）。`target` 为小写 `cf1:network`、`cf1:vnet:<uuid>` 或隧道 UUID；`machines` 为直连该网络的机器（不含跳板下游）；`live` 表示当前运行版本是否已生效。
- `saved` 为上次网页保存的列表；`drift` 表示 `saved` 与当前线上不一致（如被 `wrangler deploy` 覆盖）；`snippet` 为可贴进 `wrangler.jsonc` 的 `vpc_networks` 片段；`lastApplied` 含新旧版本 id（`fromVersionId` 供回滚）。

### `PUT /v1/admin/vpc`

仅管理网页同源请求（带 `X-CFSSH-Web: 1`）。请求体整体替换目标绑定，并须附上次 `GET` 拿到的 `bindings` 作为 `base`（「重新应用」即用 `saved` 作 `bindings`、当前 `bindings` 作 `base`）：

```json
{
  "bindings": [{ "name": "VPC", "target": "cf1:network" }],
  "base": [{ "name": "VPC", "target": "cf1:network" }]
}
```

`name` 须为 `VPC` 或 `VPC_[A-Z0-9_]+`（不重复，最多 20 个，不可改名）；`target` 接受 `cf1:network`、`cf1:vnet:<uuid>` 或隧道 UUID（统一存小写）；空数组清空全部 VPC 绑定；数组项内多余字段忽略，`base` 比较忽略顺序与大小写。

返回码：

| 情况 | 返回 |
|---|---|
| 门槛不满足 / 非同源管理页请求 | `403`（门槛错附 `blocked`），记失败 `vpc.update` |
| 参数非法或缺 `base` | `400` |
| 缺 `version_metadata` 或 `CF_SCRIPT_NAME` 非当前 Worker | `409`，不做修改 |
| 读部署或现有绑定失败 | `502`，记失败 `vpc.update` |
| 现有绑定与 `base` 不符 | `409` `{"error", "stale": true}`，刷新后重改 |
| 名字撞上其他类型绑定 | `409` |
| 待删网络仍有机器在用 | `409` `{"error", "inUse": [{"name", "machines"}]}` |
| 审计 `started` 写不进 | `503`，不发 PATCH |
| Cloudflare 4xx 拒绝（含 10214/10215 未部署版本或灰度中） | `502`，不重试，记失败 |
| PATCH 无响应/5xx，重读确认未生效 | `502`，记失败 |
| PATCH 无响应/5xx，重读也失败 | `504` `{"error", "unknown": true}`，只提示刷新勿重试 |
| 线上已改但未写进设置 | `500`，审计仍记 `ok … settings-not-saved` |
| 成功（含重读确认生效） | `200`，结构同 `GET`（刚保存时新绑定 `live` 通常为 `false`） |

审计 `vpc.update` 的 `detail` 记录改前到改后的绑定对照，成功 `outcome` 以 `ok` 开头并按需附 `version=<id>`、`from=<id>`、`rechecked`、`settings-not-saved`。底层按顺序调 `api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/workers/scripts/{脚本名}` 下的 `GET /deployments` → `GET /settings` → `PATCH /settings`（`multipart/form-data`，非 VPC 绑定以 `{"type":"inherit","name":"…"}` 保留，只发一次）→ `GET /deployments`（PATCH 结果不明时先重查 `GET /settings`）。
