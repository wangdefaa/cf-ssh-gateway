# 客户端与接口

中文 | [English](en/clients.md)

命令行、MCP 和 HTTP 接口共用「令牌」鉴权，在管理页「令牌」栏签发。按设备或客户端分开签，名字记进审计、随时单吊。令牌可限定机器范围和命令黑白名单（与机器名单同时生效，任一方带白名单就关闭文件接口），也可以设有效期和使用次数上限；令牌不能登管理页，不能开终端。

## 有效期和次数

- 过期后所有请求返回 401 `{"error": "token 已过期"}`（和 `token 无效` 分开）。
- 次数按机器操作算：`exec`、`trust-host`、`upload/prepare`、`download`、`fs/mkdirp` 和 MCP 的 `ssh_exec`、`ssh_read_file`、`ssh_write_file`、`ssh_trust_host` 各算一次，被拒绝或失败也算。列机器、`whoami`、`fs/stat`、`fs/walk`、上传分块、`session/close` 不算。
- 换成 `cfssh` 命令：`exec` 一次；单文件 `upload` 一次（prepare），`--recursive` 是每个文件一次加每个目录一次（含目标目录本身）；`download` 每个文件一次；中断后续传、或网关要求重新 prepare 时，每次重来再算一次。
- 用完后这些操作返回 403 `{"error": "token 的使用次数已用完"}`，MCP 返回 `错误 403: token 的使用次数已用完`；`fs/stat`、`fs/walk` 也返回 403。列机器、`whoami`、`session/close` 照常能用。
- 上传分块不计次，但只认这个令牌自己 prepare 过的上传，所以最后一次 prepare 的上传用完次数后也能传完。
- 这两种报错重试没有用，要人去管理网页延长有效期、调高上限或签发新令牌。`cfssh` 遇到时会在报错下面多打一行提示（`--json` 带 `hint` 字段）。

## cfssh 与 Skill

`skills/cf-ssh-gateway/` 包含给 AI 看的 `SKILL.md` 和单文件客户端 `scripts/cfssh.py`（Python 3.8+ 纯标准库，零依赖）。访问网关走 `HTTPS_PROXY` 和系统代理，本机地址直连。

把 [README](../README.md#3-接-ai)（或管理页「说明」）里的安装提示发给智能体即可装好，令牌由你在终端跑 `init` 手动粘贴。下文 `cfssh` 指 `python3 <技能目录>/scripts/cfssh.py`：

```bash
cfssh init --url https://cf-ssh-gateway.<子域>.workers.dev --token-stdin
cfssh list
cfssh exec web-1 "uptime"
```

| 命令 | 说明 |
|---|---|
| `list [--group g] [--tag t]` | 列出可访问的机器 |
| `exec [选项] <机器> "<命令>"` | 远端执行：`--json --timeout <ms> --directory <dir> --pty --no-pty --sudo --su --command-file <文件> --no-cache --cache-ttl <ms>` |
| `upload [--recursive] <机器> <本地> <远端>` | 上传，支持断点续传 |
| `download [--recursive] <机器> <远端> <本地>` | 下载，支持断点续传 |
| `trust-host --fingerprint SHA256:... <机器>` | 登记主机公钥（先核对目标机指纹） |
| `stop-daemon [机器]` | 断开网关缓存的 SSH 连接 |
| `whoami` | 当前令牌的名字、有效期和已用次数（JSON） |
| `admin list\|put\|rm\|probe\|known-hosts\|forget-host\|audit` | 管理命令，需要管理 token |

选项写在机器名之前，命令用引号包住。

### client.json

默认路径 `~/.cf-ssh-gateway/client.json`（权限 600），可用 `CFSSH_CONFIG` 改。`init` 只写 `url` 和 `token`，其余按需手动补；同名环境变量优先。

| 字段 | 环境变量 | 说明 |
|---|---|---|
| `url` | `CFSSH_URL` | 网关地址，必须 https（本机除外），不跟随重定向 |
| `token` | `CFSSH_TOKEN` | 网关令牌 |
| `adminToken` | `CFSSH_ADMIN_TOKEN` | 可选，仅 `cfssh admin` 用，别长期写进 AI 配置 |
| `accessClientId` | `CFSSH_ACCESS_CLIENT_ID` | 可选，Cloudflare Access 服务令牌 ID |
| `accessClientSecret` | `CFSSH_ACCESS_CLIENT_SECRET` | 可选，Cloudflare Access 服务令牌 Secret |

## MCP

端点 `POST /mcp`，无状态 Streamable HTTP，直接返回 JSON。

提供 5 个工具：`ssh_list_connections`、`ssh_exec`（支持 `privilege: "sudo" | "su"`）、`ssh_read_file`、`ssh_write_file`（上限 1 MiB，默认不覆盖）、`ssh_trust_host`。

```bash
claude mcp add --transport http cf-ssh https://cf-ssh-gateway.<子域>.workers.dev/mcp \
  --header "Authorization: Bearer <令牌>"
```

claude.ai 网页版自定义连接器要求 OAuth，暂不支持。配了 Access 时多带两个服务令牌头，见 [access.md](access.md#cli-与-mcp)。

## HTTP 接口

请求带 `Authorization: Bearer <令牌>`。管理接口（`/v1/admin/*`）和终端 WebSocket 见 [web-ui-api.md](web-ui-api.md)。

| 接口 | 说明 |
|---|---|
| `GET /v1/connections?group=&tag=` | 列出可访问的机器 |
| `POST /v1/exec` | `{connection, command, directory?, timeoutMs?, pty?, privilege?, noCache?, cacheTtl?}` → `{exitCode, stdout, stderr, timedOut, abnormal, truncated, signal?}`，每路输出上限 2 MiB |
| `POST /v1/trust-host` | `{connection, fingerprint, keyType?}` 登记主机公钥 |
| `POST /v1/upload/prepare` | `{connection, path, size, mtime, fileId}` → `{offset}` |
| `PUT /v1/upload?connection&path&size&mtime&fileId&offset&final` | 从 offset 起提交数据块（每块 32 MiB） |
| `GET /v1/download?connection&path&offset` | 流式下载，响应头带 `x-file-size`、`x-file-mtime`、`x-offset` |
| `POST /v1/fs/stat` `/v1/fs/mkdirp` `/v1/fs/walk` | `{connection, path}` 查元数据、建目录、遍历 |
| `POST /v1/session/close` | `{connection?}` 断开缓存连接，不传则断开全部 |
| `GET /v1/whoami` | 当前令牌名、是否管理员、版本号；网页签发的令牌另带 `expiresAt`（毫秒时间戳，`null` 永不过期）、`maxUses`（`null` 不限）、`useCount` |

## 提权与跳板

提权需先在机器设置里开启（`list` 的 `privilegeEnabled` 字段可见）。开启后通过 `--sudo` / `--su` 或 `privilege` 参数，以配置的目标用户（默认 root）非交互执行，密码由网关输入；密码错、缺密码或无权限返回 403 且不执行，边界与风险见 [security.md](security.md#提权)。

跳板只在网关侧配，客户端用法和直连一样。某跳报 412 / 409 时，错误里带 `hop`（出错的跳板机器名，目标机本身为 `null`）和该跳的 `host` / `port`；跳板缺指纹时直接对那台跳板跑 `trust-host`。
