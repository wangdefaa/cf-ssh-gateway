# 管理接口与终端协议

中文 | [English](en/web-ui-api.md)

管理网页（`public/`）通过同源 HTTP 接口和 WebSocket 与 Worker 通信。客户端接口见 [clients.md](clients.md)。

## 约定

管理请求带 `Authorization: Bearer <管理 token>` 和 `X-CFSSH-Web: 1`，有请求体时带 `content-type: application/json`。前端把管理 token 存在 `sessionStorage`（`cfssh.adminToken`）。

界面是英文时请求再带 `X-CFSSH-Lang: en`：网关把失败响应的 `error`、审计列表的 `outcome` 和 `detail`（终端命令子记录的 `detail` 是用户输入，不翻）以及总览 `recentFailures` 的 `outcome` 翻成英文，数据库里存的仍是中文。不带这个头时返回中文，命令行和 MCP 都不带。

启用 Access 单点登录（配齐 `ACCESS_TEAM_DOMAIN`、`ACCESS_AUD`、`ACCESS_ADMIN_EMAILS`）时，启动先不带 token 调 `GET /v1/whoami`；命中管理员邮箱返回 `sso: true`，后续同源请求免 `Authorization`，退出跳 `/cdn-cgi/access/logout`。

时间戳均为毫秒级 Unix 时间；路径中的连接名需 `encodeURIComponent`。成功返回 JSON（200 / 201），失败返回 `{"error": "...", ...}`：

| 状态码 | 含义 |
|---|---|
| `400` | 参数或正则非法、修改绑定地址未重填凭据 |
| `401` | token 无效或已吊销（`token 无效`）、已过期（`token 已过期`），或 Access 邮箱不在管理员名单 |
| `403` | 权限不足、命令策略或令牌范围拒绝、提权失败、令牌次数用完（`token 的使用次数已用完`） |
| `404` | 资源不存在 |
| `409` | 重名、主机公钥不一致、资源仍被引用、乐观锁冲突、要删的 VPC 网络还有机器在用 |
| `412` | 主机公钥未登记，附 `fingerprint`、`keyType`（经跳板附 `hop`、`host`、`port`） |
| `502` / `504` | SSH 连接/认证失败或超时；调 Cloudflare API 失败（改 VPC 网络绑定时） |
| `503` | 审计或令牌使用次数写失败，操作被拒绝 |

## 身份

### `GET /v1/whoami`

返回 `{"name": "admin", "admin": true, "sso": false, "version": "0.4.0"}`。不带 token 且 Access 身份非管理员返回 401。

网页签发的令牌多三个字段：`expiresAt`（毫秒时间戳，`null` 永不过期）、`maxUses`（`null` 不限）、`useCount`（已用次数）。管理 token、`API_TOKENS` 里的静态 token 和 SSO 管理员不返回这三个字段。次数用完的令牌仍能调 whoami 和列机器，看得到原因；过期的令牌一律 401。

## 总览

### `GET /v1/admin/overview?range=24h|7d|30d`

只读，不写审计。`range` 省略或不认识时默认 `7d`；`24h` 按小时分 24 格，`7d` / `30d` 按 UTC 天分 7 / 30 格，最后一格包含 `now`。

```json
{
  "range": "7d",
  "from": 1764028800000,
  "now": 1764595200000,
  "bucketMs": 86400000,
  "machines": { "total": 4 },
  "tokens": { "active": 3, "expiringSoon": 1, "nearLimit": 1, "exhausted": 0, "expired": 0, "revoked": 1 },
  "activity": [{ "t": 1764028800000, "ok": 42, "fail": 2, "running": 0 }],
  "totals": { "ok": 308, "fail": 12, "running": 0 },
  "topMachines": [{ "name": "web-1", "count": 120, "fail": 3 }],
  "topActors": [{ "name": "laptop", "count": 180, "fail": 4 }],
  "topActions": [{ "action": "exec", "count": 210 }],
  "recentFailures": [
    { "id": 98, "ts": 1764594000000, "actor": "laptop/mcp", "action": "exec", "connection": "web-1", "outcome": "error 403: 命令命中黑名单，拒绝执行" }
  ],
  "retention": { "days": 90, "lastPrune": null }
}
```

- 审计统计只看 `ts >= from` 且在窗口内的顶层记录（`parent_id IS NULL`，不含终端命令子记录），通过 `audit_ts` 找 `id` 下界后走 `audit_top` 索引扫描。活动和三个排行共用这一次扫描。成功、失败、进行中的分类规则与审计页一致。
- 窗口按 UTC 整点、整天对齐，和审计页从现在往前滚动的「最近 7 天」不一样。网页从总览点进审计页时，用自定义范围的起点 `from` 对齐，两边的数一致。
- `tokens.active` 包含 `API_TOKENS` 里的静态令牌；`expiringSoon` 为 7 天内到期且仍有效的令牌，`nearLimit` 为设了次数上限、已用 80% 以上且未用完的有效令牌。
- `topMachines`（不含 `connection` 为空的记录）、`topActors`（合并 `名字/mcp`、`名字(邮箱)`、`名字(邮箱)/mcp`）、`topActions` 各取前 5 名；`recentFailures` 取最近 10 条失败记录，不返回 `detail`，`outcome` 最多 200 字。

## 机器

### `GET /v1/admin/connections`

返回全部机器配置数组（不含任何密码或私钥明文）：

```json
[
  {
    "name": "web-1", "group": "prod", "tags": ["web", "cn"],
    "host": "10.0.0.5", "port": 22, "username": "deploy",
    "authType": "password", "keyId": null, "keyName": null, "pty": null,
    "commandWhitelist": [], "commandBlacklist": ["^rm\\s"],
    "jumpHosts": ["bastion"], "usedAsJumpBy": [], "network": null,
    "privilegeEnabled": true, "sudoUser": null, "suUser": "oracle",
    "hasSudoPassword": false, "hasSuPassword": true, "updatedAt": 1764480000000
  }
]
```

`authType` 为 `"password"` 或 `"key"`（`keyId` 非空表示引用密钥库）；`pty` 为 `null` 时默认不分配；`sudoUser` / `suUser` 为 `null` 时表示 `root`；`network` 是经哪个 Workers VPC 网络连接，`null` 是公网直连。

### `GET /v1/admin/networks`

返回已配置的 Workers VPC 网络 `{"networks": ["VPC_HOME"]}`，即现在生效的 `vpc_networks` 绑定名（以 `VPC` 开头，写在 `wrangler.jsonc` 里或者[在网页上配的](#vpc-网络绑定)），没配就是空数组。配置方法见 [deploy.md](deploy.md#连内网机器workers-vpc)。

### `PUT /v1/admin/connections/:name`

新增或整条更新（除凭据外，未传字段按默认值覆盖），连接名不可改。

请求体包含 `host`、`port`、`username`、可选 `group`、`tags`、`pty`、`commandWhitelist`、`commandBlacklist`、`jumpHosts`、`network`、`privilegeEnabled`、`sudoUser`、`suUser`、`sudoPassword`、`suPassword`、`expectedUpdatedAt`，以及凭据三选一：

- `password`、`privateKey`（可带 `passphrase`，PEM / OpenSSH 格式）或 `keyId`。修改时三者都不传则沿用原凭据；原凭据非密钥库时，改 `host` / `port` / `username` / `network` / `jumpHosts` 必须重填凭据，否则 400。
- `sudoPassword` / `suPassword` 传串设置（不含换行，最长 1024）、传 `null` 清除、不传沿用；改上述绑定字段且原存有提权密码时须重填或清除，同时设 `privilegeEnabled: false` 时直接丢弃。`sudoUser` / `suUser` 须匹配 `^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`。
- `jumpHosts` 最多 3 台，不可重复、不含自身、均须已存在。正则名单按 JS 解析，含 `[[:space:]]` 等 POSIX 字符类返 400。
- `network`：`null` 或不传是公网直连；传绑定名（如 `"VPC_HOME"`）就经这个 Workers VPC 网络连，绑定不存在返 400。和 `jumpHosts` 不能同时设：经跳板时第一跳走哪个网络由第一台跳板决定。
- `expectedUpdatedAt`（可选乐观锁）：编辑传原 `updatedAt`，新建传 `null`，不传不检查。冲突返 409 `{"error": "...", "code": "conflict", "updatedAt": <当前值或 null>}`。

返回 `{"ok": true, "created": true|false, "updatedAt": 1764480000001}`。若该机器是别人的跳板且改了 `host` / `port` / `username` / `network`，额外返回 `credentialsInvalidated: ["db-1"]`。

### `DELETE /v1/admin/connections/:name`

返回 `{"ok": true}`；仍被其他机器当跳板时返 409 `{"error": "...", "usedBy": ["db-1"]}`。同事务从所有令牌的 `connections` 里移除该机器。

### `POST /v1/admin/test`

请求 `{"connection": "web-1"}`，仅做握手与认证，返回 `{"ok": true, "latencyMs": 312, "keyType": "ssh-ed25519", "fingerprint": "SHA256:..."}`。经跳板遇 412 / 409 时额外带 `hop`（目标机本身为 `null`）、`host`、`port`；受限令牌遇到范围外跳板时不返回这些字段。

### `POST /v1/admin/test-draft`

保存前按表单配置试连，不落库。请求体同 `PUT`（忽略 `expectedUpdatedAt` 和提权字段），另加可选 `name`（提示用）和 `existing`（编辑中沿用原凭据，非密钥库改地址仍需重填）。返回同 `test`，成功多 `route: [{"name", "host", "port"}, ...]`。

### `POST /v1/admin/trust-draft`

配合 `test-draft` 登记某一跳指纹。请求体同 `test-draft`，加 `trust: {"host", "port", "fingerprint", "keyType?"}`（`host` / `port` 必须在路线上）。重握手比对一致后按 `host:port` 登记，返回 `{"ok": true, "result": "added"|"exists", "host", "port", "keyType", "fingerprint"}`。不在路线或指纹不符返 400，已有不同指纹返 409，前置跳板未登记返 412（带 `hop`）。

### `POST /v1/session/close`

请求 `{"connection": "web-1"}`（省略则断开全部，受限令牌只断范围内），返回 `{"ok": true, "closed": ["web-1"]}`。

## 命令执行

### `POST /v1/exec`

请求 `{"connection": "web-1", "command": "uptime", "directory"?, "timeoutMs"?, "pty"?, "privilege"?}`（`timeoutMs` 默认 30000、上限 3600000；`privilege` 为 `"sudo"` / `"su"`）。

返回 `{"ok": true, "exitCode": 0, "signal"?, "timedOut": false, "abnormal": false, "truncated": false, "stdout": "...", "stderr": "..."}`（每路输出上限 2 MiB）。

「设置」页启用命令输出留存后，网关在返回之后把输出加密存进 R2，请求和响应都不变，存不上也不影响这次调用。见下面的[留存的命令输出](#留存的命令输出)。

提权需机器开 `privilegeEnabled`；提权失败返 403 并带 `privilegeError`（`wrong_password`、`password_required`、`not_allowed`、`need_tty`、`auth_failed`），超时 504，断连 502。机制见 [security.md](security.md#提权)。

## 交互式终端

### `POST /v1/admin/shell/ticket`

仅管理员可调。请求 `{"connection": "web-1"}`，返回 30 秒有效的一次性票据 `{"ticket": "...", "expiresAt": 1764480030000}`。

### WebSocket `GET /v1/shell?ticket=<票据>&cols=<10..500>&rows=<5..200>&lang=<zh|en>`

地址基于当前 `location` 拼接 `ws:` / `wss:`，`binaryType` 设 `'arraybuffer'`。WebSocket 不能带请求头，界面语言放在 `lang` 参数里，`lang=en` 时 `error` 消息是英文。每次重连须重申票据；票据无效或过期直接拒握手。

客户端 → 服务端（文本 JSON）：

| 帧 | 说明 |
|---|---|
| `{"t":"i","d":"ls\r"}` | 键盘输入（xterm `onData`） |
| `{"t":"b","d":"..."}` | 二进制输入（xterm `onBinary`，每字符 0–255） |
| `{"t":"r","c":120,"r":40}` | 终端尺寸变化 |
| `{"t":"p"}` | 心跳，建议每 25 秒发一次（90 秒无消息断开） |

服务端 → 客户端：二进制帧为 UTF-8 终端输出；文本 JSON 如下：

| 帧 | 说明 |
|---|---|
| `{"t":"rec","on":true}` | 这个终端在录像（「设置」页开了终端录像时，在 `ready` 之前发） |
| `{"t":"rec","on":false,"reason":"truncated"}` | 录像中途停了：`truncated` 超过上限，`failed` 写入失败。终端照常 |
| `{"t":"ready"}` | shell 就绪，此前输入会缓冲 |
| `{"t":"error","status":412,"error":"...","fingerprint"?, "keyType"?}` | 出错并随后断开。`status` 同 HTTP，另含 `408` 超 12 小时、`410` 机器被改或删、`503`/`500` 审计失败 |
| `{"t":"exit","code":0,"signal":null}` | 远端退出并断开 |
| `{"t":"p"}` | 心跳回应 |

## 主机公钥

- `GET /v1/admin/known-hosts`：返回下划线字段数组 `[{host, port, key_type, fingerprint, added_at, added_by}]`。
- `POST /v1/admin/probe`：请求 `{"connection": "web-1", "keyTypes"?}`，仅握手不发凭据，返回 `{"ok": true, "host", "port", "keyType", "fingerprint", "registered": "match"|"none"|"mismatch"}`（前置跳板缺指纹返 412 + `hop`）。
- `POST /v1/trust-host`：请求 `{"connection", "fingerprint", "keyType"?}`，返回 `{"ok": true, "result": "added"|"exists", "keyType", "fingerprint"}`。必须等于新握手指纹，不覆盖已有记录（不一致 409）。
- `POST /v1/admin/known-hosts/delete`：请求 `{"host", "port"?, "keyType"?}`（`port` 默认 22，不传 `keyType` 删该主机全部记录），返回 `{"ok": true, "deleted": 1}`。

## 密钥库

- `GET /v1/admin/keys`：返回 `[{id, name, keyType, fingerprint, publicKey, comment, encrypted, createdAt, createdBy, usedBy}]`，不返回私钥或口令。
- `POST /v1/admin/keys`：返回 201 密钥对象（重名 409，解析失败 400）。二选一：
  - 生成：`{"name", "generate": true, "algorithm"?, "comment"?}`，`algorithm` 默认 `ed25519`，支持 `ecdsa-p256/384/521`、`rsa-2048/3072/4096`。
  - 导入：`{"name", "privateKey", "passphrase"?, "comment"?}`。
- `DELETE /v1/admin/keys/:id`：返回 `{"ok": true}`；仍被引用返 409 `{"error": "...", "usedBy": ["web-1"]}`。
- `POST /v1/admin/keys/:id/install`：用现有凭据把公钥追加到 `~/.ssh/authorized_keys`，再用新密钥登录验证；`switchAuth` 为真（默认）时切换认证方式。请求 `{"connection", "switchAuth"?}`，返回 `{"ok": true, "installed": "added"|"exists", "verified": true, "switched": true}`。写入成功但新密钥验失败返 502 `{"error", "installed"}` 且不切换。

## API 令牌

- `GET /v1/admin/tokens`：列出 `source: "d1"`（可改范围、可吊销，`lastUsedAt` 每分钟最多更新一次）、`source: "secret"`（来自 `API_TOKENS`，只读无范围限制）及已吊销记录（名字可复用）。字段：`id, name, prefix, source, createdAt, createdBy, lastUsedAt, revokedAt, connections, commandWhitelist, commandBlacklist, expiresAt, maxUses, useCount`。`connections` 中 `null` 表示全部、`[]` 表示无；`expiresAt` 为 `null` 永不过期，`maxUses` 为 `null` 不限；`secret` 来源的这三项都是 `null`。
- `POST /v1/admin/tokens`：请求 `{"name", "connections"?, "commandWhitelist"?, "commandBlacklist"?, "expiresAt"?, "maxUses"?}`（仅 `name` 必填，1–64 字符无空白/控制字符/括号；名单不可传 `null` 且不含换行）。`expiresAt` 是毫秒时间戳，必须在未来、最多 3650 天后；`maxUses` 是 1–1000000 的整数；两者传 `null` 或不传表示不限，不合法返 400。返回 201，含一次性明文 `token`（`cfs_` + 43 字符）和 `expiresAt`、`maxUses`、`useCount: 0`。重名 409；同名的令牌已过期但没吊销时报错会提示先吊销它（同名唯一只看是否吊销）。
- `PATCH /v1/admin/tokens/:id`：更新 `connections` / `commandWhitelist` / `commandBlacklist` / `expiresAt` / `maxUses` 中任意非空子集（不可改 `name`，清空名单传 `[]`），下一次请求立即生效。`expiresAt`、`maxUses` 规则同签发，传 `null` 改成不限；已过期的可以延长，上限可以调低到已用次数以下（立即用完）。不能改已用次数（传 `useCount` 返 400）。不存在 404，已吊销 409。改动记 `token.update` 审计，`detail` 写明改了什么。
- `DELETE /v1/admin/tokens/:id`：立即吊销，返回 `{"ok": true}`。

有效期和次数上限也只约束 `source: "d1"` 的令牌。次数的口径：会先写审计 `started` 的操作各算一次，即 `exec`、`trust-host`、`upload/prepare`、`download`、`fs/mkdirp`，以及 MCP 的 `ssh_exec`、`ssh_read_file`、`ssh_write_file`、`ssh_trust_host`；列机器、`whoami`、`fs/stat`、`fs/walk`、分块 `PUT /v1/upload`、`session/close` 不算。占次数在写审计之前、用一条带条件的 `UPDATE` 原子完成，被策略拒绝或执行失败也不退回，语义见 [security.md](security.md#令牌有效期和次数)。

次数用完后，`fs/stat`、`fs/walk` 也返回 403「token 的使用次数已用完」，`session/close` 照常。除管理身份外，分块 `PUT /v1/upload` 只认这个令牌自己 prepare 过的上传：对不上时，次数用完返回 403，否则返回 409（`expectedOffset: 0`，客户端重新 prepare，限次的令牌再算一次）；最后一次 prepare 的上传在次数用完后仍能传完。网关重启后续传也要重新 prepare。

范围只约束 `source: "d1"` 的令牌，完全由服务端按鉴权结果判断。`GET /v1/connections` 和 MCP `ssh_list_connections` 只返回范围内机器；其余按机器名操作的接口遇到范围外或不存在的机器统一返 403（防探测）。机器与令牌命令名单同时生效（AND），任一方带白名单时禁用文件接口；删机器时自动从各令牌 `connections` 移除（删空为 `[]`）。被拒请求照常记审计（`/v1/fs/stat` 除外）。

## 审计日志

### `GET /v1/admin/audit?limit=100&connection=web-1`

返回顶层记录数组（下划线字段，按 `id` 倒序）。`limit` 范围 1–5000；`before` 按 `id < before` 游标翻页；`offset` 在 `before` 后跳页；`count=1` 在响应头返回 `X-Total-Count`（最多往后计 1000 条，未完带 `X-Total-More: 1`），计数按筛选条件算。数完时（没有 `X-Total-More`）再带 `X-Total-Outcomes: success=169,failure=11,denied=5,running=1`：数到的这些记录按结果分类，`denied` 是 `error 403` 的记录，不算在 `failure` 里；分类和计数在同一次扫描里算，不多读行。

筛选参数（可以组合，都是 AND）：

| 参数 | 说明 |
|---|---|
| `connection` | 机器名，精确匹配 |
| `q` | 关键字，最长 200 个字符。在 `detail`、`actor`、`connection` 里按子串找，不分 ASCII 大小写，`%`、`_`、`\` 都是普通字符。也找终端里敲过的命令：命中子记录时返回它所属的 `shell` 会话 |
| `actor` | 身份名，精确匹配。MCP 调用记成 `名字/mcp`，经 Access 的记成 `名字(邮箱)`，这几种写法一起算：`actor=laptop` 也返回 `laptop/mcp` 和 `laptop(a@b.com)` 的记录；只要 MCP 的就写 `actor=laptop/mcp` |
| `action` | 精确匹配；以点结尾是前缀：`token.` 匹配 `token` 和所有 `token.xxx`，`upload.` 匹配 `upload` 和 `upload.prepare`。只能由字母、数字和 `. _ -` 组成，最长 64 |
| `from` / `to` | 毫秒时间戳，`ts` 在这个范围内（含两端），`from` 不能晚于 `to` |
| `outcome` | `success`、`failure` 或 `running`，分法见下表 |

结果的分法：

| `outcome` 参数 | 记录的 `outcome` |
|---|---|
| `running` | `started`：还没结束，或网关中途出错没补上结果 |
| `failure` | 以 `error` 开头（被拒绝、连接或认证失败、网关报错，含导出中断）；`timeout`、`abnormal`；`missing`（要删的东西不存在）；命令退出码不是 0 的 `exit=N`；终端带 `cmd-audit-failed` |
| `success` | 其余全部：`exit=0`、`ok`、`added`、`exists`、`created`、`offset=N`、`started size=N`（下载已开始）、`deleted=N`、终端会话的任何退出码（列表里显示中性的 exit N，Ctrl-C 退出是 130）、终端被断开等 |

能用上索引的筛选：
- 时间范围：用 `ts` 索引在 `from` 之前、`to` 之后各找一条记录，换成 `id` 范围，只扫这段时间里的记录。
- 机器：走 `(connection, id)` 索引。

关键字、身份、动作、结果没有索引，在上面圈出的范围里逐行比较。不带时间范围和机器时就是全表扫：找满一页就停，但符合的记录不到一页、或者要计数时会扫到底。D1 按扫描的行数扣读取额度（免费版每天 500 万行），所以表大时配合时间范围或机器一起用。

审计页只按关键字搜（没有时间范围和机器）时，打字停顿的那次查询不带 `count=1`，改成多取一条（`limit` 是每页条数加 1）看后面还有没有；按回车、或者翻到已知的最后一页时才计数。

时间换 `id` 边界时留了 10 分钟余量。顶层记录的 `ts` 都是写入那一刻取的，和 `id` 同序，误差远小于余量；直接往库里补写 `ts` 很早的记录，会被边界漏掉。

没有为这些筛选加索引：每多一个索引，每写一条审计就多写一行，免费版每天只有 10 万行写入。参数不合法返 400。

```json
[
  { "id": 42, "ts": 1764480000000, "actor": "admin", "action": "exec", "connection": "web-1",
    "detail": "mysql -u app -p*** -e 'select 1'", "outcome": "exit=0", "duration_ms": 120, "parent_id": null,
    "exec_output": "saved" },
  { "id": 40, "ts": 1764479000000, "actor": "admin", "action": "shell", "connection": "web-1",
    "detail": "交互式终端 120x40", "outcome": "exit=0 in=812 out=20488 cmds=3", "duration_ms": 492000, "parent_id": null,
    "exec_output": null, "recording": "saved", "command_count": 3,
    "commands": [{ "id": 41, "ts": 1764479010000, "detail": "sudo systemctl restart nginx", "outcome": "cmd" }] }
]
```

`exec_output` 是命令输出留存的标记，只有 `exec` 记录可能有值，和 `outcome` 互不影响（结果筛选只看 `outcome`）：

| `exec_output` | 含义 |
|---|---|
| `null` | 执行时没启用留存，或者命令没跑成（被拒绝、连不上），或者不是 `exec` |
| `saved` | 输出已保存，可以查看 |
| `truncated` | 输出超过上限，只保存了开头和结尾，可以查看 |
| `empty` | 命令没有输出，没有对象 |
| `failed` | 保存失败（命令本身照常执行了） |
| `expired` | 保存过，已经过了保留期限或者被删掉。库里存的仍是 `saved` / `truncated`，列表按当前的保留期限和上次删到的时间点换算，缩短期限后不等清理就算过期 |

留存在命令返回之后才做，刚执行完的记录要过一小会儿才带上标记。

`recording` 是终端录像的标记，只有 `shell` 记录可能有，没有录像时不带这个字段：

| `recording` | 含义 |
|---|---|
| `recording` | 正在录（第一块写进去时标上）。网关中途重启时会停在这个值，已录的部分能看 |
| `saved` | 录好了 |
| `truncated` | 超过上限（压缩后 8 MiB），后面没录 |
| `failed` | 写入失败：一块都没写上，或者中途写失败（前面写上的部分能看） |
| `expired` | 录过，已经过了保留期限或者被删掉。换算方法同 `exec_output` |

`shell` 记录附最近 200 条 `commands`（正序）与 `command_count`；子记录 `outcome` 为 `cmd`（按键还原）、`cmd-screen`（屏幕还原）、`cmd-keys`（仅按键文字）或 `hidden`（不回显输入，仅记提示符）。`detail` 脱敏规则见 [security.md](security.md#审计与脱敏)。

### `GET /v1/admin/audit?parent=40&limit=5000&after=0`

取该终端会话的命令（`action: "shell.cmd"`，时间正序）。`after` 只和 `parent` 一起用，取 `id` 大于它的子记录：命令超过 `limit` 条时拿上一页最后一条的 `id` 接着取。

顶层 `outcome` 为 `started` 表示未结束或异常中断，`error ...` 表示失败。常见 `action`：`exec`、`shell`、`upload`、`download`、`trust-host`、`probe`、`conn.create|update|delete`、`key.create|delete|install`、`token.create|update|revoke`、`known-hosts.delete`、`session.close`、`settings.update`、`audit.prune`（`actor: "system"`）、`audit.export`、`audit.archive.download`、`exec.output.view`、`exec.output.prune`（`actor: "system"`）、`exec.output.purge`、`recording.view`、`recording.prune`（`actor: "system"`）。

### 留存的命令输出

#### `GET /v1/admin/audit/exec-output?id=42`

取一条 `exec` 记录留存的输出，`id` 是审计记录的 id。仅管理身份可调，令牌返回 403。先写一条 `exec.output.view`（`connection` 是那台机器，`detail` 是 `#<id> <那条命令>`），写不进去返回 503；再由 Durable Object 从 R2 取出、解密、解压。响应带 `Cache-Control: no-store`：

```json
{
  "id": 42, "exitCode": 0, "signal": null, "timedOut": false, "abnormal": false,
  "captureTruncated": false, "truncated": true,
  "stdout": { "text": "开头……", "tail": "……结尾", "bytes": 812345, "omitted": 400000 },
  "stderr": { "text": "", "tail": "", "bytes": 0, "omitted": 0 }
}
```

- `stdout` / `stderr`：`text` 是开头，没省略时就是全部；`tail` 是结尾，没省略时是空串；`bytes` 是原输出的 UTF-8 字节数；`omitted` 是中间省略的字节数。
- `truncated`：保存时超过了单次上限（压缩后 256 KiB），有省略。`captureTruncated`：执行时某一路输出超过 2 MiB，当时就截断了。
- `id` 不合法返回 400。记录不存在、不是 `exec`、没有保存输出（`exec_output` 不是 `saved` / `truncated`）、已过保留期限、没配 `ARCHIVE`、对象已经不在，都返回 404；只有最后一种会留下 `exec.output.view`（`outcome` 是 `missing`）。
- 解不开（`MASTER_KEY` 变了，或者 R2 里的对象被改动、被挪动过）返回 500，`exec.output.view` 的 `outcome` 记成 `error 500: ...`。

对象存在 R2 的 `exec/YYYY/MM/DD/<13 位毫秒时间戳>-<12 位 id>.bin`，格式和加密见 [security.md](security.md#命令输出留存)。没有列出全部输出的接口：按审计记录一条一条看。

#### `POST /v1/admin/exec-output/purge`

删除全部留存的输出和终端录像（「设置」页的「删除全部输出和录像」）。仅管理身份可调，令牌返回 403；没配 `ARCHIVE` 返回 400。先写一条 `exec.output.purge`（`detail` 是「删除全部留存的命令输出和终端录像」），写不进去返回 503；再用同一个时间点删掉 `exec/` 和 `rec/` 下到现在为止的对象，结果和定时清理一样分别记进 `execOutputLastPrune` 和 `recordingLastPrune`，之前的记录都显示 `expired`。任一边出错返回 502，那条审计的 `outcome` 记成 `error: ...`。

返回 `{"deleted": 120, "more": false, "recordingsDeleted": 3, "recordingsMore": false, "settings": {...}}`。`deleted` 是输出份数，`recordingsDeleted` 是录像段数（一个终端会话一段）。两边一次各最多删 20000 个对象，`more` 或 `recordingsMore` 为 `true` 时再调一次接着删；`settings` 同 `GET /v1/admin/settings`。

删除时还开着的终端，之后录的块会在删除之后写进去，那段录像同样算已删除、看不了，终端结束时整段删掉。`through` 只增不减，和定时清理同时跑也不会倒退。两边都出错时，错误信息里两边的原因都有。

### 终端录像

「设置」页开了终端录像后，网页终端显示的内容（输出、窗口大小变化、退出）分块加密存进 R2 的 `rec/YYYY/MM/DD/<13 位毫秒时间戳>-<12 位 id>/<6 位序号>.bin`，时间戳和 id 取自那条 `shell` 审计记录。格式和加密见 [security.md](security.md#终端录像)。读取分两步，都只给管理身份，令牌返回 403。

#### `GET /v1/admin/audit/recording?id=40`

取一段录像的概况，同时发一张查看票据。`id` 是 `shell` 记录的 id，不合法返回 400。记录不存在、不是 `shell`、没有录像、已过保留期限、没配 `ARCHIVE` 返回 404，不写审计；标成 `failed` 而且一块都没写上的也一样。

其余情况先写一条 `recording.view`（`connection` 是那台机器，`detail` 是 `#<id>`），写不进去返回 503；再列出这段录像的块（只列，不解密）。块都不在了返回 404「录像已经不在了」，`recording.view` 的 `outcome` 记 `missing`。响应带 `Cache-Control: no-store`：

```json
{
  "id": 40, "connection": "web-1", "ts": 1764479000000, "status": "saved",
  "chunks": 7, "bytes": 183245,
  "ticket": "<查看票据>", "ticketExpiresAt": 1764479600000
}
```

- `status` 是审计记录上的标记（不会是 `expired`）。`chunks` 是从第 0 块起连续的块数，`bytes` 是这些对象的大小之和（加密后）。
- `ticket` 10 分钟内有效，只能取这条记录、只能由申请它的身份用。过期后再调一次本接口拿新的，会再记一条 `recording.view`。

#### `GET /v1/admin/audit/recording/chunk?id=40&seq=0&ticket=<查看票据>`

取第 `seq` 块（0 起）。票据不对、过期、不是这条记录的、不是当前身份申请的，都返回 403，先于其他检查（不会透露记录存不存在）。之后每次都重新检查记录和保留期限，期限缩短或删除全部之后，手里的票据也取不到了（404）。

返回解密后的块：`Content-Type: application/gzip`，`Cache-Control: no-store`，不带 `Content-Encoding`，由浏览器用 `DecompressionStream('gzip')` 解压。块不存在返回 404；解不开（`MASTER_KEY` 变了，或者 R2 里的对象被改动、挪动过）返回 500。取块不再写审计。

解压后是 NDJSON，一行一个事件 `[间隔秒数, 事件码, 数据]`（asciicast v3 风格），间隔相对上一个事件，跨块接着算。第 0 块第一行是头 `{"version":3,"term":{"cols":80,"rows":24,"type":"xterm-256color"},"timestamp":<开始时间，Unix 秒>}`。事件码：

| 事件码 | 数据 |
|---|---|
| `o` | 输出文字（UTF-8，坏字节换成 U+FFFD） |
| `r` | 窗口大小，如 `"120x40"` |
| `x` | 退出码或信号名；连接断开没有退出码时是空串。最多一个，在最后 |
| `m` | 标记，`"truncated"` 表示到这里因为超上限停止录了 |

### 导出

免费版 Worker 每个请求只有 10ms CPU，网关不拼文件：网页按筛选条件用 `before` 游标每页取 1000 条，终端会话的命令不全时用 `parent` + `after` 整份取，在浏览器里生成 CSV（UTF-8 带 BOM，公式字符开头的格子前加 `'`）或 JSON Lines，最多 10 万行，超了截断并提示。导出请求带 `X-CFSSH-Lang: zh`，拿库里存的原文，不逐条翻译。

导出前后各调一次接口，留下记录：

- `POST /v1/admin/audit/export`：请求 `{"format": "csv"|"jsonl", "q"?, "connection"?, "actor"?, "action"?, "from"?, "to"?, "outcome"?}`（筛选规则同列表）。先写一条 `audit.export`，`outcome: "started"`，`detail` 是格式和筛选条件（如 `csv q="rm" connection="web-1" from=2026-11-30T00:00:00.000Z`）；写不进去返 503，网页不导出。返回 201 `{"id": 123, "before": 123}`，`before` 是快照游标，只导出比这条记录早的。
- `POST /v1/admin/audit/export/finish`：请求 `{"id", "rows", "status": "done"|"truncated"|"cancelled"|"failed"}`，把那条记录的 `outcome` 补成 `rows=N`、`rows=N truncated`、`cancelled rows=N` 或 `error: 导出中断（已导出 N 行）`，`duration_ms` 从开始算。只认同一身份开的、还在 `started` 的 `audit.export`，否则 404。

文件是浏览器生成的，网关没法强制网页回报：中途关掉页面，那条记录停在 `started`（结果筛选里算「进行中」）。取消时不生成文件，`rows` 是已经取到的行数。

### 归档（R2）

配置了 `ARCHIVE` 桶、设置里的 `auditArchive` 又开着时，定时清理会先把超期记录分批写成 `audit/YYYY/MM/DD/<12位最小id>-<12位最大id>.jsonl.gz`（按首条记录的 UTC 日期分目录，每行一条 JSON，自定义元数据存 `rows`、`minId`、`maxId`、`minTs`、`maxTs` 和未压缩内容的十六进制 `sha256`），写入成功后再从 D1 删除。仅管理员可访问以下接口：

- `GET /v1/admin/audit/archives?cursor=&limit=50`：按对象 key 倒序（新的在前）列出 `audit/` 下的 `.jsonl.gz` 归档。`limit` 范围 1–1000（默认 50），`cursor` 传上一页返回的 `cursor`（即上一页最后一条的 `key`，只返回 key 严格更小的对象）。返回 `{"enabled": true, "items": [{"key", "size", "uploaded", "rows", "minId", "maxId", "minTs", "maxTs"}], "cursor": "..." | null}`；未配置 `ARCHIVE` 时返回 `{"enabled": false, "items": []}`。`enabled` 只表示配了桶：归档停用后照样能列出、下载以前的文件。
- `GET /v1/admin/audit/archives/download?key=...`：校验 `key` 须以 `audit/` 开头、以 `.jsonl.gz` 结尾、不含 `..` 且长度不超过 256（非法返 400）；未配置桶或对象不存在返 404。先写 `audit.archive.download`（`detail` 为 `key`，写不进返 503），再原样流式返回（`Content-Type: application/gzip`，`Content-Disposition: attachment; filename=...`），不在 Worker 内解压。

## 设置

### `GET /v1/admin/settings`

```json
{
  "auditRetentionDays": 90,
  "auditLastPrune": { "at": 1764529200000, "cutoff": 1756753200000, "deleted": 12, "more": false, "archived": 12, "objects": 1 },
  "auditPruneMax": 5000,
  "archiveBucket": true,
  "auditArchive": true,
  "auditArchiveEnabled": true,
  "execOutput": false,
  "execOutputEnabled": false,
  "execOutputRetentionDays": 30,
  "execOutputEffectiveDays": 30,
  "execOutputMaxBytes": 262144,
  "execOutputLastPrune": null,
  "recording": false,
  "recordingEnabled": false,
  "recordingMaxBytes": 8388608,
  "recordingLastPrune": null,
  "updatedAt": 1764480000000,
  "updatedBy": "admin"
}
```

| 字段 | 说明 |
|---|---|
| `auditRetentionDays` | 审计保留天数，`null` 表示永久保留 |
| `auditLastPrune` | 上次清理审计的结果，没清理过是 `null`。`more` 为真表示触及单次上限；归档时带 `archived`（归档条数）和 `objects`（写入对象数），直接删除时没有这两项；失败时带 `error` |
| `auditPruneMax` | 每次最多清理多少条 |
| `archiveBucket` | 是否配置了 R2 桶（`ARCHIVE` 绑定）。审计归档、命令输出留存和终端录像都要用它 |
| `auditArchive` | 审计归档的开关，没设置过是 `true` |
| `auditArchiveEnabled` | 清理时实际会不会归档：`archiveBucket && auditArchive` |
| `execOutput` | 命令输出留存的开关，没设置过是 `false` |
| `execOutputEnabled` | 实际会不会保存输出：`archiveBucket && execOutput` |
| `execOutputRetentionDays` | 输出和终端录像的保留天数，默认 30 |
| `execOutputEffectiveDays` | 实际按多少天清理输出和录像：和 `auditRetentionDays` 取短的 |
| `execOutputMaxBytes` | 一条命令最多保存多少字节（压缩后） |
| `execOutputLastPrune` | 上次清理输出的结果 `{"at", "cutoff", "deleted", "more", "through", "error"?}`，没清理过是 `null`。`through` 之前的输出都已经删掉，审计列表据此显示 `expired`。手动删除全部输出的结果也记在这里 |
| `recording` | 终端录像的开关，没设置过是 `false` |
| `recordingEnabled` | 实际会不会录：`archiveBucket && recording` |
| `recordingMaxBytes` | 一个终端会话最多保存多少字节（压缩后） |
| `recordingLastPrune` | 上次清理录像的结果，形状同 `execOutputLastPrune`，多一个 `objects`（删掉的 R2 对象数）；`deleted` 按段算（一个终端会话一段） |
| `updatedAt` / `updatedBy` | 上次修改审计保留期限的时间和身份 |

### `PATCH /v1/admin/settings`

请求体是下面几项的任意非空子集，返回更新后的设置。每一项值变了记一条 `settings.update` 审计（`detail` 如 `审计归档：开启 → 关闭`），没变不记。

| 字段 | 取值 |
|---|---|
| `auditRetentionDays` | 1–3650 的整数，或 `null`（永久保留） |
| `auditArchive` | 布尔值。`false`：清理时直接删除，不写 R2 |
| `execOutput` | 布尔值 |
| `execOutputRetentionDays` | 1–3650 的整数，同时管终端录像 |
| `recording` | 布尔值。只对之后打开的终端生效 |

不认识的字段、空请求体、类型不对返回 400。没配 `ARCHIVE` 时把 `auditArchive`、`execOutput` 或 `recording` 设成 `true` 返回 400；设成 `false` 随时可以。

### 定时任务

`wrangler.jsonc` 配置了每天 UTC 19:00（北京时间 03:00）的 Cron Trigger，用同一个时间点依次做三件事：

1. 删除超过 `execOutputEffectiveDays` 的命令输出（R2 的 `exec/` 下，每次最多 20000 份），删了东西或出错时记 `exec.output.prune`。停用留存后照样清理；从没启用过时跳过。
2. 删除超过同一期限的终端录像（R2 的 `rec/` 下，每次最多 20000 个对象），删了东西或出错时记 `recording.prune`。停用录像后照样清理；从没启用过时跳过。
3. 按 `auditRetentionDays` 清理审计记录，连同终端子记录，每次最多处理 5000 条（控 D1 免费写入额度）。`auditArchiveEnabled` 为真时交给 `AuditArchiver` DO 先归档到 R2 再删库，否则直接删除；实际处理了记录或出错时记 `audit.prune`。

先删输出和录像再清审计，它们不会比自己的审计记录留得更久。

## VPC 网络绑定

在「设置」页看、改 Workers VPC 网络绑定。改绑定是网关拿着 `CF_API_TOKEN` 调 Cloudflare API 修改这个 Worker 自己的 `settings`，只动类型是 `vpc_network`、名字是 `VPC` 或 `VPC_…` 的绑定，别的绑定原样继承。安全上的考虑见 [security.md](security.md#在网页上配置网络绑定)，配置步骤见 [deploy.md](deploy.md#在网页上配置网络绑定可选)。

### `GET /v1/admin/vpc`

管理身份才能调，令牌 403。

```json
{
  "editable": true,
  "blocked": null,
  "bindings": [
    { "name": "VPC", "target": "cf1:network", "machines": ["db-ro"], "live": true },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6", "machines": [], "live": false }
  ],
  "saved": [
    { "name": "VPC", "target": "cf1:network" },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6" }
  ],
  "drift": false,
  "snippet": "\"vpc_networks\": [\n  { \"binding\": \"VPC\", \"network_id\": \"cf1:network\" },\n  { \"binding\": \"VPC_HOME\", \"tunnel_id\": \"2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6\" }\n]",
  "readError": null,
  "lastApplied": {
    "at": 1764560000000, "by": "admin(a@b.com)",
    "versionId": "11111111-1111-4111-8111-111111111111", "fromVersionId": "00000000-0000-4000-8000-000000000000"
  }
}
```

| 字段 | 说明 |
|---|---|
| `editable` | 能不能改，等于 `blocked === null` |
| `blocked` | 不能改的原因，按顺序取第一个，能改时是 `null`，见下表 |
| `bindings` | 现在生效的 VPC 绑定，按名字排序。能改时以 Cloudflare API 返回的为准；不能改时不调 API，只列 env 里的绑定名，`target` 为 `null` |
| `bindings[].target` | `cf1:network`（整个账号网络）、`cf1:vnet:<uuid>`（虚拟网络）或隧道 id（UUID），都是小写。Cloudflare 返回了认不出的写法时原样给出或为 `null` |
| `bindings[].machines` | 直连时用这个网络的机器名，按名字排序。经跳板的机器不算 |
| `bindings[].live` | 运行中的这个版本有没有这个绑定。刚保存完新版本还没生效时是 `false` |
| `saved` | 上次在网页上应用的列表 `[{"name", "target"}]`，没应用过是 `null` |
| `drift` | `saved` 不是 `null`，而且和现在生效的对不上（名字或目标），比如被 `wrangler deploy` 覆盖了。读不到目标时只比名字 |
| `snippet` | 可以贴进 `wrangler.jsonc` 的 `vpc_networks` 文本。按 `saved` 生成；没有 `saved` 就按 `bindings`，这时有读不到目标的绑定则是空串 |
| `readError` | `blocked` 是 `read-failed` 时，转述的 Cloudflare 报错（不含 Token，界面是英文时已翻译）；否则 `null` |
| `lastApplied` | 最近一次成功应用的时间、身份、新版本 id（`versionId`）和改之前的版本 id（`fromVersionId`，要退回去就回滚到它），没有是 `null`。两个版本 id 没查到时各自是 `null` |

| `blocked` | 含义 |
|---|---|
| `no-access` | 没配 Cloudflare Access |
| `no-access-user` | 配了 Access，但这次请求不是经 Access 登录的人发的：JWT 里没有 `email`，比如用的是 Access 服务令牌 |
| `not-admin` | 不是管理身份（令牌到不了这个接口，留着防御） |
| `no-api-token` | 没配 `CF_API_TOKEN` 或 `CF_ACCOUNT_ID` |
| `read-failed` | 前四条都满足，但读 Cloudflare 上的现有绑定失败，原因在 `readError` |

### `PUT /v1/admin/vpc`

只能从管理网页发（同源请求，带 `X-CFSSH-Web: 1`）。请求体是完整的目标列表，整体替换，另外带上页面上次 `GET` 看到的 `bindings` 当 `base`。「重新应用」就是把 `saved` 当 `bindings`、把现在的 `bindings` 当 `base` 发一次。

```json
{
  "bindings": [ { "name": "VPC", "target": "cf1:network" }, { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6" } ],
  "base": [ { "name": "VPC", "target": "cf1:network" } ]
}
```

- `bindings[].name`：`VPC`，或 `VPC_` 后面跟大写字母、数字、下划线；不能重复；最多 20 个。不支持改名（凭据密文绑定了网络名），只能新增、删除、改目标。
- `bindings[].target`：`cf1:network`、`cf1:vnet:<uuid>` 或隧道 UUID，大小写都收，存小写。空数组表示删掉全部 VPC 绑定。
- `base`：必填。上次 `GET` 返回的 `bindings`，每项只看 `name` 和 `target`（`target` 可以是 `null`）。网关拿它和刚从 Cloudflare 读到的现有绑定比，不看顺序、不分大小写，对不上就是别人改过了。
- 两个数组里每一项多余的字段都忽略，所以 `GET` 返回的 `bindings` 可以原样当 `base`。

处理顺序和返回：

| 情况 | 返回 |
|---|---|
| 门槛不满足 | `403`，`{"error", "blocked"}`，`blocked` 同上表的前四项。记一条失败的 `vpc.update` |
| 不是管理网页发的同源请求 | `403`，没有 `blocked`。记一条失败的 `vpc.update` |
| 请求体不合法、没带 `base` | `400` |
| 没有 `version_metadata` 绑定，或者 `CF_SCRIPT_NAME` 指向的不是当前这个 Worker（当前版本的 id 不在那个脚本的部署里） | `409`，什么都没改 |
| 查部署、读 Cloudflare 上的现有绑定失败 | `502`，`error` 转述 Cloudflare 的状态码、错误码和消息。记一条失败的 `vpc.update` |
| 现有绑定和 `base` 对不上 | `409`，`{"error", "stale": true}`。刷新后再改，不要自动重试 |
| 新名字撞上了别的绑定（比如同名的变量） | `409` |
| 要去掉的网络还有机器在用 | `409`，`{"error", "inUse": [{"name", "machines"}]}`。`error` 里最多列 5 台机器，多了写「等 N 台」 |
| 审计 `started` 写不进去 | `503`，修改请求没有发出去 |
| Cloudflare 明确拒绝修改（4xx） | `502`，审计记失败。不自动重试 |
| 修改请求没收到结果（超时、断连、5xx），重读发现没改成 | `502`，审计记失败。刷新后再试 |
| 修改请求没收到结果，重读也失败 | `504`，`{"error", "unknown": true}`，`error` 以「结果未知，请刷新确认」结尾。只提示刷新，不要重试 |
| 改好了但结果没存进设置 | `500`，提示刷新后把现在的列表再保存一次；审计结果仍是 `ok …`，带 `settings-not-saved` |
| 成功（包括没收到结果、重读确认已经生效的） | `200`，结构同 `GET`。新版本生效要几秒，新加的绑定这时 `live` 多半还是 `false` |

有还没部署的版本或者正在按比例灰度时，Cloudflare 拒绝修改（错误码 10214 / 10215），`error` 会说明「有还没部署的版本或正在灰度，先部署再改」，后面附上原始报错。

审计动作是 `vpc.update`，先写 `started` 再改：`detail` 如 `修改 VPC 网络绑定：VPC=cf1:network → VPC=cf1:network、VPC_HOME=2f0c…`（空列表写「无」）。成功的 `outcome` 以 `ok` 开头，后面按情况跟这几项：

| 片段 | 含义 |
|---|---|
| `version=<id>` | 新版本的 id，没查到就没有这一项 |
| `from=<id>` | 改之前的版本 id，回滚用 |
| `rechecked` | 修改请求没收到结果，重读后确认已经生效 |
| `settings-not-saved` | 绑定改好了，但结果没存进设置（接口返回 500） |

任何报错、审计和日志里都不含 Token。

修改走的 Cloudflare 接口，都在 `https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/workers/scripts/{脚本名}` 下：

1. `GET /deployments`：确认当前版本在里面，记下改之前的版本。
2. `GET /settings`：读现有的全部绑定。
3. `PATCH /settings`：`multipart/form-data`，一个 `settings` 部分（`application/json`），内容 `{"bindings": [...]}`，非 VPC 绑定写成 `{"type": "inherit", "name": "…"}`。只发一次。
4. `GET /deployments`：查新版本的 id。第 3 步没收到结果时，先再 `GET /settings` 一次确认。
