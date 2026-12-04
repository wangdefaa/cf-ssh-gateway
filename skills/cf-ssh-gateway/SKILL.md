---
name: cf-ssh-gateway
description: 通过部署在 Cloudflare 上的 SSH 网关（cfssh 命令行或 cf-ssh MCP）操作远端服务器：列出连接、远程执行命令、上传下载文件、登记主机公钥。用户要在服务器上执行命令、查看日志、传文件，或提到 cfssh / SSH 网关时使用。
---

# cfssh 使用说明

命令行客户端就在本技能目录里：`scripts/cfssh.py`，只要 Python 3.8+，不用装任何包。**下文的 `cfssh` 都指 `python3 <本技能目录>/scripts/cfssh.py`**，执行时换成实际路径。

连接配置和凭据保存在 Cloudflare 网关上，本机只保存网关地址和令牌（`~/.cf-ssh-gateway/client.json`）。

如果会话里有 `cf-ssh` MCP 工具（`ssh_exec` 等），可以直接用它们，规则相同。

## 安全确认

以下操作执行前，必须向用户说明目标连接名、命令或路径、可能的影响，并等用户明确同意：

- 删除、清空、覆盖文件或目录（`rm`、`truncate`、重定向覆盖、批量删除）
- 清理缓存、日志、临时目录或业务数据
- 重启、关机、停止服务、杀进程（`reboot`、`systemctl stop`、`kill`）
- 修改权限、所有者、系统配置或启动项（`chmod`、`chown`、改 `/etc`）
- 上传覆盖远端已有文件、下载覆盖本地已有文件
- 其他不可逆、影响线上服务或数据完整性的操作

黑白名单在网关端执行。被拒绝时向用户说明原因，不要换写法绕过。

## 环境检查

```bash
cfssh --version
cfssh list
```

报“缺少网关地址或 token”时，把下面这条命令（换成实际路径和网关地址）交给用户，让用户在自己的终端运行，按提示粘贴令牌：

```bash
python3 <本技能目录>/scripts/cfssh.py init --url <网关地址> --token-stdin
```

令牌由用户在管理网页的「令牌」页签发。不要让用户把令牌发到对话里，也不要自己去找或生成令牌。

`client.json` 的字段：

| 字段 | 说明 |
|---|---|
| `url` | 网关地址，https（本机地址除外） |
| `token` | 网关签发的令牌 |
| `adminToken` | 可选，管理 token，只有 `cfssh admin` 用 |
| `accessClientId` / `accessClientSecret` | 可选，网关前加了 Cloudflare Access 时的服务令牌 |

环境变量 `CFSSH_URL`、`CFSSH_TOKEN`、`CFSSH_ADMIN_TOKEN`、`CFSSH_ACCESS_CLIENT_ID`、`CFSSH_ACCESS_CLIENT_SECRET` 覆盖同名字段，`CFSSH_CONFIG` 指定别的配置文件。报 401、403 或被跳到登录页时，多半是令牌被吊销或 Access 服务令牌没配，交给用户处理。

## 令牌的有效期和次数

令牌可能设了有效期和使用次数上限。`cfssh whoami` 输出当前令牌的 `expiresAt`（毫秒时间戳，`null` 永不过期）、`maxUses`（`null` 不限）和 `useCount`（已用次数）。

- 操作被拒绝或失败也算一次；`list`、`whoami`、`stop-daemon`、`run start`、`run end`、`job poll`、`job wait`、`job stop` 不算。各命令怎么算：
  - `exec`、`job start`、`trust-host`：每次一次。
  - `upload`：单文件一次；`--recursive` 是每个文件一次，加上每个目录一次（目标目录本身也算一个）。
  - `download`：每个文件一次，`--recursive` 列目录不算。
  - 传输中断后续传（cfssh 自动重试，或重新执行同一条命令），每重来一次再算一次。
- 次数紧张时先用 `whoami` 看剩多少，合并命令，别做多余的试探；递归传目录前先估一下文件数和目录数。次数用完后列目录也会被拒。
- 报「token 已过期」（401）：令牌过期了。报「token 的使用次数已用完」（403）：次数用完了。这两种都不要重试，也不要换写法绕过，告诉用户去管理网页的「令牌」页延长有效期、调高上限，或签发新令牌后让用户自己运行 `init --force` 写入（只换地址和令牌，配置里的其他项保留）。cfssh 会在报错下面多打一行提示，`--json` 时在 `hint` 字段里。

## 主机公钥

首次连接会失败，错误里给出 SHA256 指纹。向用户说明连接名、主机和端口、收到的指纹，以及首次信任可能连到错误服务器、遭遇中间人攻击的风险。用户明确确认后再登记：

```bash
cfssh trust-host --fingerprint 'SHA256:<用户确认的指纹>' '<连接名>'
```

公钥与登记记录不一致时，网关会拒绝连接，trust-host 也不会覆盖。主机已经登记过公钥、又报出另一种类型的指纹时，普通 token 无权登记。这两种情况都交给用户调查，不要尝试绕过。

配置了命令白名单的连接，或者自己带白名单的令牌，不能上传、下载或读写文件。令牌也可能只被允许访问部分机器，`cfssh list` 只列出能访问的那些。

## 命令

所有选项必须写在连接名之前，命令用引号包住。

```bash
cfssh list [--group 分组] [--tag 标签]
cfssh exec [--json] [--timeout ms] [--directory dir] [--pty|--no-pty] [--sudo|--su] [--no-cache|--cache-ttl ms] "<连接名>" "<命令>"
cfssh exec --connection "<连接名>" --command-file ./script.sh      # 多行脚本，必须是 LF 换行
cfssh upload [--recursive] [--json] "<连接名>" <本地路径> <远端路径>
cfssh download [--recursive] [--json] "<连接名>" <远端路径> <本地路径>
cfssh stop-daemon [连接名]                                          # 关闭网关上的缓存连接；有后台命令在跑的机器不会断开，会单独说明
cfssh whoami                                                        # 当前令牌的名字、有效期和已用次数
cfssh run start "<连接名>" "<目的>"                                 # 开一个任务，输出 {"run": 任务 id, ...}
cfssh run end <任务 id>                                             # 结束任务，输出步数、失败、被拒绝和非零退出的步数
cfssh job start [exec 的选项] "<连接名>" "<命令>"                 # 在后台执行，输出 {"job": id, ...}
cfssh job wait "<连接名>" <job id>                                 # 跟着输出直到结束，退出码同 exec
cfssh job poll [--wait ms] [--stdout-offset N] [--stderr-offset N] "<连接名>" <job id>   # 取一段输出（JSON）
cfssh job stop "<连接名>" <job id>                                 # 停掉后台命令
```

返回值：

- `exec` 成功时退出码为 0。远端命令非零退出、超时、被拒绝或连接失败时，退出码为 1，stderr 里有原因。
- `--json` 输出 `{"exitCode","stdout","stderr"}`，`exitCode` 是远端的真实退出码。超时或异常终止时还带 `error` 字段，每路输出超过 2 MiB 时截断并带 `truncated: true`；大输出请重定向到文件再下载。
- `upload` / `download` 成功时输出 `File uploaded successfully` / `File downloaded successfully`。中断后重新执行同一条命令即可续传。
- 单文件上传不会创建远端目录，目录要先存在；`--recursive` 会自动建目录。

## 任务

预计在同一台机器上要做 3 步以上（执行命令、传文件）时，先开一个任务，审计里这些步骤折成一条，管理员一眼能看出是一件事。只做一两步时不用开。

1. `cfssh run start "<连接名>" "<目的>"`：目的写一句这次要做什么（比如「升级 nginx 到 1.27」），最多 120 字。输出里的 `run` 是任务 id。
2. 之后的 `exec`、`job start`、`upload`、`download` 都加 `--run <任务 id>`（写在连接名之前）。MCP 是 `ssh_run_start` 返回的 `runId`，`ssh_exec`、`ssh_job_start`、`ssh_read_file`、`ssh_write_file` 带上它。
3. 做完运行 `cfssh run end <任务 id>`（MCP 是 `ssh_run_end`）。

- 一个任务只用于一台机器，换机器就再开一个。
- 任务空闲 15 分钟（有步骤还在跑时不算空闲）、开了 4 小时或满 500 步后自动结束，再带这个 id 会被拒绝（409）：重新开一个任务，接着做，不要去掉 `--run` 硬跑。
- 开任务、结束任务不占使用次数；任务里的每一步照常计次、照常检查令牌范围和命令名单，「安全确认」的要求也不变。

## 后台命令

要跑很久的命令（编译、安装、备份，预计超过一分钟）用后台命令，不要把 `exec` 的 `--timeout` 拉得很长干等。

1. `cfssh job start "<连接名>" "<命令>"`：选项和 `exec` 一样（`--timeout` 默认 30 分钟，最长 4 小时，`--run` 挂进任务）。输出里的 `job` 是 id。
2. `cfssh job wait "<连接名>" <job id>`：跟着输出直到命令结束，退出码和 `exec` 一样。等不了那么久时用 `job poll` 取一段，把返回的 `stdoutOffset`、`stderrOffset` 填进下次的 `--stdout-offset`、`--stderr-offset`；`--wait 20000` 让网关等到有新输出再返回。
3. 要中途停掉用 `cfssh job stop "<连接名>" <job id>`，停之前按「安全确认」告诉用户。

- MCP 是 `ssh_job_start`、`ssh_job_poll`、`ssh_job_stop`。只有开命令的那个身份能取输出、停掉它：CLI 开的用 CLI 取，MCP 开的用 MCP 取。
- 一台机器同时最多 4 条；结束后结果留 10 分钟（最多留最近 8 条），之后取不到。每路只留最近 1 MiB，取得太慢会跳过一部分（`stdoutSkipped`）；要完整输出就让命令自己写文件。
- 网关重启会丢掉还在跑的命令（取输出报 404），远端进程不一定跟着结束：先用 `ps` 看看再决定是否重跑。

## 注意

- 提权用 `--sudo` / `--su`（MCP 是 `ssh_exec` 的 `privilege`），以机器设置里的目标用户（默认 root）执行，密码由网关输入。机器没开提权时返回 403，告诉用户要在管理网页的机器设置里允许，不要自己把 `sudo -S`、`echo 密码 |` 之类拼进命令。提权只支持非交互命令；提权执行的命令同样要先按「安全确认」征得用户同意。
- 跳板在网关上配置，用法和直连一样。经跳板的机器首次连接时，可能是某一台跳板的指纹没登记：报错会写明「跳板 X」，`--json` 带 `hop`。按「主机公钥」的流程对跳板 X 这台机器登记；`cfssh list` 里没有它（令牌范围不含它）时，交给用户在管理网页上登记。
- 网关版没有 SOCKS 代理。
- cfssh 访问网关时会用 `HTTPS_PROXY` 环境变量和系统代理设置；本机地址不走代理。
- 报「证书校验失败」时，多半是 python.org 安装包装的 Python 没装根证书：告诉用户运行一次它自带的「Install Certificates.command」，不要关掉证书校验。
- 命令末尾启动后台进程时要重定向输出：`> /tmp/x.log 2>&1 < /dev/null &`，否则会一直等到超时。要等结果的长命令用上面的「后台命令」。
- 命令和输出都可能被网关留存：命令一定记审计，管理员开了「命令输出留存」时 stdout / stderr 也会存下来供事后查看。不要为了看一眼就把密钥、口令整段打印出来（`cat .env`、`env`），用不显示内容的办法检查（比如 `test -n "$VAR"`、`grep -c KEY= .env`）。
- `pkill -f` / `pgrep -f` 会匹配到执行命令的 shell 自身，要用 `pkill -f 'name[.]log'` 这种写法排除。
- `cfssh admin ...` 需要管理 token，只在用户明确要求管理连接时使用。
