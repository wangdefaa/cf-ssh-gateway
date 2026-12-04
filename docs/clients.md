# 客户端与接口

中文 | [English](en/clients.md)

命令行、MCP 和 HTTP 接口统一使用「令牌」鉴权，在管理页「令牌」栏按设备或客户端分别签发，名字记进审计，随时可单吊。令牌可限定机器范围、命令正则黑白名单（与机器名单同时生效，任一方带白名单则关闭文件接口）、有效期和使用次数上限；令牌不能登管理页，不能开终端。

## 有效期和次数

过期后所有请求返回 401 `{"error": "token 已过期"}`（与 `token 无效` 区分）。

次数按机器操作计：`exec`、开后台命令（`jobs`）、`trust-host`、`upload/prepare`、`download`、`fs/mkdirp`，以及 MCP 的 `ssh_exec`、`ssh_job_start`、`ssh_read_file`、`ssh_write_file`、`ssh_trust_host` 各计一次，被拒或失败不退回。列机器、`whoami`、`fs/stat`、`fs/walk`、上传分块、`session/close`、开/结束任务（`runs`）、轮询和停止后台命令不计次。

对应到 `cfssh`：`exec` 和 `job start` 各一次；单文件 `upload` 一次，`--recursive` 每个文件加每个目录（含目标目录）各一次；`download` 每个文件一次；中断续传或重新 prepare 再计一次。

次数用完后上述操作和 `fs/stat`、`fs/walk` 一律返回 403 `{"error": "token 的使用次数已用完"}`（MCP 为 `错误 403: token 的使用次数已用完`）。列机器、`whoami`、`session/close` 照常可用；已经 prepare 完的最后一次上传分块也能传完。遇到过期或次数用完重试无效，需管理员在网页延期、调高上限或重签，`cfssh` 会附带提示（`--json` 含 `hint`）。

## cfssh 与 Skill

`skills/cf-ssh-gateway/` 包含给 AI 看的 `SKILL.md` 和单文件客户端 `scripts/cfssh.py`（Python 3.8+ 纯标准库，零依赖）。请求遵循 `HTTPS_PROXY` 和系统代理，本机地址直连。

把 [README](../README.md#3-接-ai) 或管理页「说明」里的安装提示发给智能体即可安装，令牌在本地终端跑 `init` 粘贴。下文 `cfssh` 指 `python3 <技能目录>/scripts/cfssh.py`：

```bash
cfssh init --url https://cf-ssh-gateway.<你的子域>.workers.dev --token-stdin
cfssh list
cfssh exec web-1 "uptime"
```

| 命令 | 说明 |
|---|---|
| `list [--group g] [--tag t]` | 列出可访问的机器 |
| `exec [选项] <机器> "<命令>"` | 远端执行：`--json --timeout <ms> --directory <dir> --pty --no-pty --sudo --su --command-file <文件> --no-cache --cache-ttl <ms>` |
| `upload [--recursive] <机器> <本地> <远端>` | 上传，支持断点续传；覆盖已有文件时权限照旧 |
| `download [--recursive] <机器> <远端> <本地>` | 下载，支持断点续传 |
| `run start <机器> "<目的>"` / `run end <任务 id>` | 开、结束任务，输出 JSON |
| `job start [选项] <机器> "<命令>"` | 后台跑长耗时命令，输出 job id（选项同 `exec`，`--timeout` 默认 30 分钟，最长 4 小时） |
| `job wait <机器> <job id>` | 持续输出直到结束，退出码同 `exec` |
| `job poll [--wait <ms>] [--stdout-offset N] [--stderr-offset N] <机器> <job id>` | 按偏移取一段输出（JSON） |
| `job stop <机器> <job id>` | 停掉后台命令 |
| `trust-host --fingerprint SHA256:... <机器>` | 登记主机公钥（先核对目标机指纹） |
| `stop-daemon [机器]` | 断开网关缓存的 SSH 连接 |
| `whoami` | 当前令牌的名字、有效期和已用次数（JSON） |
| `admin list\|put\|rm\|probe\|known-hosts\|forget-host\|audit` | 管理命令，需要管理 token |

选项写在机器名之前，命令用引号包住。`exec`、`job start`、`upload`、`download` 加 `--run <任务 id>` 可挂进任务。

### client.json

默认路径 `~/.cf-ssh-gateway/client.json`（权限 600），可用 `CFSSH_CONFIG` 更改。`init` 只写 `url` 和 `token`，其余按需手动补；`init --force` 换令牌时保留手动补的其他项；网关地址也换了时不保留 `adminToken` 和 Access 服务令牌（它们是旧网关的凭据），需要的话重新填。同名环境变量优先。

| 字段 | 环境变量 | 说明 |
|---|---|---|
| `url` | `CFSSH_URL` | 网关地址，必须 https（本机除外），不跟随重定向 |
| `token` | `CFSSH_TOKEN` | 网关令牌 |
| `adminToken` | `CFSSH_ADMIN_TOKEN` | 可选，仅 `cfssh admin` 用，别长期写进 AI 配置 |
| `accessClientId` | `CFSSH_ACCESS_CLIENT_ID` | 可选，Cloudflare Access 服务令牌 ID |
| `accessClientSecret` | `CFSSH_ACCESS_CLIENT_SECRET` | 可选，Cloudflare Access 服务令牌 Secret |

## MCP

端点 `POST /mcp`，无状态 Streamable HTTP，直接返回 JSON。

共 10 个工具：`ssh_list_connections`、`ssh_exec`（支持 `privilege: "sudo" | "su"`）、`ssh_read_file`、`ssh_write_file`（上限 1 MiB，默认不覆盖；覆盖已有文件时权限照旧）、`ssh_trust_host`，任务工具 `ssh_run_start`、`ssh_run_end`，以及后台命令工具 `ssh_job_start`、`ssh_job_poll`、`ssh_job_stop`。其中 `ssh_exec`、`ssh_job_start`、`ssh_read_file`、`ssh_write_file` 接受可选 `runId`。

改已有文件防覆盖别人改动时，`ssh_read_file` 返回末尾附有 `sha256: …`，回写时填进 `ssh_write_file` 的 `expectSha256` 即可（无需再设 `overwrite`）。网关会在写前和替换前各核对一次远端内容，不符返 409 并附当前 sha256，原文件不动。两次核对间远端仍可能变动（SFTP 协议做不到原子比较替换），校验文件上限 8 MiB。

```bash
claude mcp add --transport http cf-ssh https://cf-ssh-gateway.<你的子域>.workers.dev/mcp \
  --header "Authorization: Bearer <令牌>"
```

套了 Access 时多加两个服务令牌头，见 [access.md](access.md#cli-与-mcp)。

### claude.ai 自定义连接器

claude.ai 要用 `Request headers` 接入（现在是 beta，部分账号没有；网关不支持 OAuth，没有这一栏就暂时接不了）：

1. 设置 → Customize → Connectors → 添加自定义连接器，地址填 `https://<网关域名>/mcp`。初次检测不带请求头，提示连不上或找不到登录方式就点 Continue anyway 手动配置。
2. Authentication 选 No sign-in。
3. Request headers 加 `authorization`，值为 `Bearer <令牌>`。签发弹窗里有现成的整串，**一次粘进去**：先手敲 `Bearer ` 再粘令牌，空格会被吞掉，网关返 401，claude.ai 只提示连不上。
4. 套了 Access 的，再加 `cf-access-client-id` 和 `cf-access-client-secret` 两个请求头，填入服务令牌。

请求从 Anthropic 服务器（`160.79.104.0/21`）发出，不经本机。连不上时看 `wrangler tail`：网关返 401 会记一行 `auth failed`（只记请求头格式和前缀，不含令牌原文，见 [security.md](security.md#身份与鉴权)）；一条请求都没有多半是被 Access 拦住了。

连接器图标无法显示网关 logo：claude.ai 不读 MCP 图标，只按域名最后两段查 favicon，挂在 `workers.dev` 上的网关只会显示通用图标。

## HTTP 接口

请求带 `Authorization: Bearer <令牌>`。管理接口（`/v1/admin/*`）和终端 WebSocket 见 [web-ui-api.md](web-ui-api.md)。

| 接口 | 说明 |
|---|---|
| `GET /v1/connections?group=&tag=` | 列出可访问的机器 |
| `POST /v1/exec` | `{connection, command, directory?, timeoutMs?, pty?, privilege?, noCache?, cacheTtl?}` → `{exitCode, stdout, stderr, timedOut, abnormal, truncated, signal?}`，每路输出上限 2 MiB；`directory` 不能带换行等控制字符 |
| `POST /v1/jobs` | 参数同 `exec`（`timeoutMs` 默认 30 分钟，最长 4 小时）开后台命令 → 201 `{job, timeoutMs}` |
| `POST /v1/jobs/poll` | `{connection, job, stdoutOffset?, stderrOffset?, waitMs?}` 取输出 → `{job, state, exitCode, signal?, durationMs, stdout, stderr, stdoutOffset, stderrOffset, stdoutTotal, stderrTotal, stdoutSkipped, stderrSkipped, more}` |
| `POST /v1/jobs/stop` | `{connection, job}` 停掉后台命令 → 同上，多 `stopped`（本次停掉为 `true`，已结束为 `false`） |
| `POST /v1/runs` | `{connection, purpose?}` 开任务 → 201 `{run, idleTimeoutMs, maxDurationMs, maxSteps}` |
| `POST /v1/runs/end` | `{run}` 结束任务 → `{run, steps, failed, denied, reason, durationMs}` |
| `POST /v1/trust-host` | `{connection, fingerprint, keyType?}` 登记主机公钥 |
| `POST /v1/upload/prepare` | `{connection, path, size, mtime, fileId}` → `{offset}` |
| `PUT /v1/upload?connection&path&size&mtime&fileId&offset&final` | 从 offset 起提交数据块（每块 32 MiB） |
| `GET /v1/download?connection&path&offset` | 流式下载，响应头带 `x-file-size`、`x-file-mtime`、`x-offset` |
| `POST /v1/fs/stat` `/v1/fs/mkdirp` `/v1/fs/walk` | `{connection, path}` 查元数据、建目录、遍历 |
| `POST /v1/session/close` | `{connection?, jobs?}` 断开缓存连接，省略则断开全部；返 `{closed, busy}`，`busy` 是有后台命令在跑、所以没断开的机器。`jobs: true`（仅管理身份，须指明机器）连后台命令一起停 |
| `GET /v1/whoami` | 当前令牌名、是否管理员、版本号；网页签发令牌另带 `expiresAt`（`null` 永不过期）、`maxUses`（`null` 不限）、`useCount` |

`exec`、`jobs`、`upload/prepare`、`download`、`fs/mkdirp`、`fs/walk` 和分块 `PUT /v1/upload` 均可带 `run` 参数挂进任务。

## 任务

同一台机器上的多步操作可以归到一个任务下，审计页里折成一条，展开看每一步。只跑一两步没必要开。

1. `POST /v1/runs` 开任务，写一条 `action=run` 审计（`purpose` 最多 120 字，合并多余空白），不连机器不计次。机器须存在且在令牌范围内，次数用完的令牌开不了。
2. 后续步骤带上 `run`。网关校验是同一身份所开（审计身份原样相等，CLI 开的 MCP 不能用）、同一机器、未结束未超时且不满 500 步。校验在计次和写 `started` 之前：身份不符或不存在返 404，其余返 409，记一条失败审计但不扣次数，也不会降级成单独执行。
3. `POST /v1/runs/end` 结束，写入 `steps`、`failed`、`denied` 汇总和时长。只能结束自己开的，重复调用返回相同汇总。

任务内每一步仍是独立审计、照常计次和验策略，只是 `parent_id` 指向任务。空闲 15 分钟（按最后一步做完的时间算，无步骤按开始算；有步骤还在跑时不算空闲）或总时长满 4 小时自动结束（`reason` 为 `idle` / `expired`，主动结束为 `end`），汇总在列表查询、同身份同机开新任务或每日定时任务时补写。上传分块不校验任务的空闲时限，最后一块或出错时若归属匹配、任务没过最长时间就挂上，不匹配则单记一条。任务结束后才出结果的步骤（后台命令等）会让汇总重算一遍。

## 后台命令

编译、安装、备份这类长耗时操作适合走后台命令：启动后立刻拿到 `job`，之后按偏移分段取输出，避免单个 HTTP / MCP 请求超时。

1. `POST /v1/jobs` 发起：权限、计次、审计和 `exec` 一致，确认远端已启动（提权已过输密码）才返回 201。
2. `POST /v1/jobs/poll` 轮询：每路每次最多返回 128 KiB，下次传回新的 `stdoutOffset` / `stderrOffset`；`more` 为 `true` 表示还有数据可立刻继续取；`waitMs`（最长 25 秒）可长轮询等新输出或结束。
3. 结束时 `state` 变为 `exited`（带 `exitCode`）、`timeout`、`stopped` 或 `abnormal`（连接异常断开）。
4. `POST /v1/jobs/stop` 终止：向命令进程组发 `KILL` 并关通道，最多等 10 秒收尾。

仅发起者本人可轮询和终止（审计身份原样匹配，他人或管理 token 拿 id 也返 404）；令牌吊销后同名重签的不能接手旧令牌的任务和后台命令。单机同时最多 4 条（超限 429），每路内存仅留最近 1 MiB（取太慢时 `stdoutSkipped` / `stderrSkipped` 报告跳过字节数）；若开了输出留存，按 `exec` 同样规则存前 2 MiB。

结束后结果留存 10 分钟（最多留最近 8 条），超时后轮询返 404。有后台命令在跑时，`session/close` 不断开该机缓存连接（返回里的 `busy` 会列出这台机器，`stop-daemon` 也会单独说明）。收权时在跑的后台命令会被停掉（记 `abnormal`）：管理员改机器的地址、凭据、路线、命令名单或提权设置，删机器，删主机指纹/主机 CA，带 `jobs` 强制断开；令牌被吊销或改了范围时，停它开的那些。

审计里后台命令仍是普通 `exec`（停掉的记 `stopped`，算失败）。运行期间 DO 每 30 秒唤醒保活并按时长计费；网关重启或部署新版本会丢掉运行中的任务（轮询返 404，远端进程未必自动结束），实例下次被唤醒时把它的审计补成 `abnormal`。如果挂进了任务，命令还在跑时任务不算空闲，空闲从它结束时算起。提权的后台命令最多等 60 秒进入执行，等不到（比如远端要二次验证）返 504。

## 提权与跳板

提权需先在机器设置里开启（`list` 返回 `privilegeEnabled`）。客户端传 `--sudo` / `--su` 或 `privilege` 后，网关按配置的目标用户（默认 root）非交互执行并自动输入密码；缺密码、密码错或无权限返 403 且不执行，风险与边界见 [security.md](security.md#提权)。

跳板只在网关侧配，客户端用法和直连一样。某跳报 412 / 409 时，错误里带 `hop`（跳板机器名，目标机自身为 `null`）和该跳的 `host` / `port`；跳板缺指纹时直接对该跳板运行 `trust-host`。
