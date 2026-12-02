# 部署与升级

中文 | [English](en/deploy.md)

需要 Cloudflare 账号，Workers 免费版即可运行。

## 一键部署

点 README 里的 Deploy 按钮，Cloudflare 会自动 fork 仓库、建好 D1 和 Durable Object，并让你填两个 Secret：

```bash
openssl rand -base64 32                  # MASTER_KEY，主密钥
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN，登录管理页
```

> **`MASTER_KEY` 必须另存到密码管理器。** 丢了以后 D1 里加密的密码和私钥解不开。

构建会自动跑 `npm run deploy`（先执行 D1 迁移，再发布 Worker）。完成后访问 `https://cf-ssh-gateway.<你的子域>.workers.dev/`，用 `ADMIN_TOKEN` 登录。

## 手动部署

```bash
git clone https://github.com/wangdefaa/cf-ssh-gateway.git
cd cf-ssh-gateway
npm install
npx wrangler login
npx wrangler d1 create cf-ssh-gateway        # 把输出的 database_id 填进 wrangler.jsonc
npx wrangler r2 bucket create cf-ssh-gateway-audit   # 审计归档、命令输出留存和终端录像用的桶（可选，不想用则删掉 wrangler.jsonc 里的 r2_buckets）
openssl rand -base64 32 | npx wrangler secret put MASTER_KEY
openssl rand -base64 32 | tr -d '=+/' | npx wrangler secret put ADMIN_TOKEN
npm run deploy
```

部署前 wrangler 会自动跑 `scripts/vendor.mjs`，把 xterm.js 拷进 `public/vendor/`。

### R2 存储桶（可选）

R2 桶 `cf-ssh-gateway-audit`（绑定名 `ARCHIVE`）有两个用处，都在「设置」页开关：

- **审计归档**（配了桶默认启用）：定时清理超期审计记录前，先按批压缩成 `.jsonl.gz` 存到桶的 `audit/` 下，再从 D1 删除。停用后清理时直接删除。
- **命令输出留存**（默认关闭）：把 `exec` 的输出加密存到桶的 `exec/` 下，在审计页查看。输出里可能有密钥，启用前看一眼 [security.md](security.md#命令输出留存)。
- **终端录像**（默认关闭）：把网页终端显示的内容分块加密存到桶的 `rec/` 下，在审计页回放。录像里回显的命令是明文，启用前看一眼 [security.md](security.md#终端录像)。

配置：

- 首次部署前需要建桶：`npx wrangler r2 bucket create cf-ssh-gateway-audit`。
- Cloudflare 开通 R2 需要绑定银行卡做账号验证，但每月 10 GB 存储、100 万次写/列操作、1000 万次读操作以及出站流量都在免费额度内，不超额不扣费。
- 如果不想用 R2，删掉 `wrangler.jsonc` 里的 `r2_buckets` 一项即可：定时清理照旧直接删除旧记录，命令输出留存和终端录像开不了，「设置」页会说明原因。以前留存过输出或录像的，去掉绑定后网关不会再清理桶里的 `exec/` 和 `rec/`，要自己删。
- 留存的输出由 `MASTER_KEY` 派生的密钥加密，换了 `MASTER_KEY` 以前的输出就看不了了。

### 可选 Secret

| 变量 | 用途 |
|---|---|
| `API_TOKENS` | 静态令牌 JSON `{"名字": "token"}`，一般直接在管理页签发即可 |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | 开启 Cloudflare Access JWT 校验，见 [access.md](access.md) |
| `ACCESS_ADMIN_EMAILS` | 逗号分隔的邮箱，经 Access 登录后免输管理 token |
| `CF_API_TOKEN` | Cloudflare API Token，在管理网页上配置 VPC 网络绑定时用，见[下面](#在网页上配置网络绑定可选)。只在开了 Access 时生效 |
| `CF_ACCOUNT_ID` | Cloudflare 账号 id，和 `CF_API_TOKEN` 一起配。不是机密，也可以写进 `wrangler.jsonc` 的 `vars` |
| `CF_SCRIPT_NAME` | Worker 的名字，默认 `cf-ssh-gateway`。改过 `wrangler.jsonc` 的 `name`、或者用 `--env` 部署（名字会变成 `name-环境名`）才要配 |

## 升级

手动部署拉代码后直接重新部署，新增迁移会自动执行：

```bash
git pull && npm install && npm run deploy
```

一键部署的用户在 GitHub 同步上游仓库并推送，Cloudflare 会自动重新构建。

## 免费版额度

个人自用足够。免费版 Worker 单请求只有 10ms CPU，但 Durable Object 有 30 秒（免费和付费相同）。SSH 握手、加解密、文件传输、终端和密钥生成都在 DO 里跑，Worker 只做鉴权和查库，通常 1–4ms。

每日额度在 UTC 00:00（北京时间 08:00）重置，超限后对应操作报错，到点恢复：

| 项 | 免费额度/天 | 消耗方式 |
|---|---|---|
| Worker 请求 | 10 万次 | API 每次 1 次；打开管理页约 25 次（静态资源也经 Worker） |
| DO 请求 | 10 万次 | exec/传输每次 1 次；终端按键与心跳每 20 条算 1 次 |
| DO 时长 | 13,000 GB-s（约 28 小时） | 连接存活时间；终端常开持续计费，exec 后默认保活 180 秒 |
| D1 读取 | 500 万行 | 审计页每次最多计 1000 条，翻页用游标 |
| D1 写入 | 10 万行 | 每条审计含索引约 3–4 行；定时清理每次最多删 5000 条；启用命令输出留存后每条命令多写 1 行 |

启用命令输出留存后，每条有输出的命令还要写一次 R2（算在每月 100 万次写/列操作里），一个对象最多 256 KiB，默认留 30 天。启用终端录像后，一直有输出的终端最多每分钟写一个对象（输出多时按约 64 KiB 一块），一段录像最多 2048 个对象、8 MiB；看一段录像时每取一块是一次读。每个会话在 D1 只多写一两次标记。

如果常开多个网页终端（消耗 DO 时长），或者机器多、AI 高频跑命令逼近 10 万请求/写入，升到 Workers Paid（$5/月）即可。审计默认保留 90 天，每天北京时间 03:00 自动清理，可在「设置」页改。

## 连内网机器（Workers VPC）

默认网关从公网直连机器。没有公网地址的机器（家里、公司内网），可以经 Cloudflare Tunnel 连：在内网的一台机器上跑连接器 `cloudflared`，网关经 Workers VPC 把 TCP 连接送到隧道那头。Workers VPC 目前是测试版，免费；正式发布后怎么收费还没公布。

1. 建隧道，在内网机器上跑连接器。推荐在 Cloudflare 控制台建：

   - Networking → Tunnels → Create a tunnel，起个名字（比如 `home`），选内网机器的系统，把页面给的安装命令（`cloudflared service install <token>` 这样的）拿到内网机器上运行。连接器会装成系统服务，开机自启。
   - 页面显示连上了就行。记下隧道 id，绑单个隧道时要用。
   - 机器上只有这条隧道的 token。token 就是这条隧道的钥匙，别外传。

   已有隧道页面上的「安装新副本」是给这条隧道再加一个连接器（高可用），不是新建隧道。

   临时测试也可以用命令行建：

   ```bash
   cloudflared tunnel login            # 会在本机留下 cert.pem，它能管理账号里所有隧道
   cloudflared tunnel create home      # 记下输出的隧道 id
   cloudflared tunnel --config home.yml run
   ```

   `home.yml`：

   ```yaml
   tunnel: <隧道 id>
   credentials-file: /path/to/<隧道 id>.json
   ingress:
     - service: http_status:404
   # 本机有代理、QUIC 连不上 Cloudflare 时加这一行
   # protocol: http2
   ```

   这样连接器跑在前台，终端一关就断，正式用还要自己配成服务。

2. 在 `wrangler.jsonc` 里加绑定，绑定名必须以 `VPC` 开头（`VPC`、`VPC_HOME`、`VPC_OFFICE`…），然后 `npm run deploy`。有两种写法，推荐第一种：

   - **绑整个账号的网络**（推荐）：一个绑定就能连到账号里所有隧道公布的网段。以后加隧道、加机器都不用再改配置、重新部署，只要给隧道加一条网段路由：

     ```jsonc
     "vpc_networks": [
       { "binding": "VPC", "network_id": "cf1:network" }
     ]
     ```

     加网段路由：控制台 Networking → Routes → Create route → Tunnel CIDR，选这个隧道，填它负责的网段，比如 `192.168.1.0/24`。命令行建的隧道也可以用 `cloudflared tunnel route ip add 192.168.1.0/24 home`。

   - **绑单个隧道**：只连这一个隧道那头，范围最小。每个隧道一个绑定，加隧道要改配置、重新部署：

     ```jsonc
     "vpc_networks": [
       { "binding": "VPC_HOME", "tunnel_id": "<隧道 id>" }
     ]
     ```

3. 机器表单的「连接方式」选「经 VPC」，选这个网络（上面的 `VPC` 或 `VPC_HOME`），主机地址按连接器那边的网络填，比如 `192.168.1.10`。

几个地方的内网网段重叠（都是 `192.168.1.0/24`）时，`cf1:network` 分不清，要在 Cloudflare One 里给它们建不同的虚拟网络，各用一个 `"network_id": "cf1:vnet:<虚拟网络 id>"` 绑定。内网里有跳板机时，可以只把跳板设成「经 VPC」，后面的机器照常经它跳。连接器能到的地方网关都能连，部署前看一眼 [security.md](security.md#内网机器workers-vpc)。

不想改 `wrangler.jsonc` 的话，也可以在 Cloudflare 控制台加绑定：这个 Worker →「设置」→「绑定」→「添加」→「VPC 网络」，填绑定名和网络（或隧道）。效果和写进 `wrangler.jsonc` 一样，但下次 `wrangler deploy` 会把它覆盖掉，所以同样的内容还是要补进 `wrangler.jsonc`。

### 在网页上配置网络绑定（可选）

上面第 2 步每加一个绑定都要改 `wrangler.jsonc`、重新部署。也可以让网关自己改：在「设置」页的「VPC 网络」里增删绑定、改目标，保存后几秒生效。代价是网关要拿着一个能改 Worker 的 Cloudflare API Token，先看 [security.md](security.md#在网页上配置网络绑定) 再决定要不要开。不开的话什么都不用配，这一块在网页上是只读的。

**只在开了 Cloudflare Access 时能用，而且只能由登录了 Access 的人在管理网页上改。** 没配 `ACCESS_TEAM_DOMAIN` 和 `ACCESS_AUD`，配了 Token 也改不了；Access 服务令牌（给 CLI、MCP 用的）不算登录的人；脚本、命令行直接调接口也不行。

1. 按 [access.md](access.md) 开好 Cloudflare Access。
2. 在 Cloudflare 控制台「我的个人资料 → API 令牌」建一个自定义令牌：
   - 资源选「指定的 Workers」，只勾网关这一个 Worker（默认叫 `cf-ssh-gateway`）。
   - Worker 的权限只给 Individual Workers → Editor。别勾账号级的 Workers Editor、Workers Scripts Edit，那些能改账号里所有 Worker。
   - 控制台还是旧界面、没有「指定的 Workers」时，退而求其次给 Account → Workers Scripts → Edit，账号资源只选网关所在的账号；这样账号里别的 Worker 也在它的范围内。
   - 这个权限能改 Worker 的代码和绑定，等于能拿到网关里的全部凭据，Token 泄露的后果和 Cloudflare 账号被盗差不多，按最高级别保管。
   - 再加一项账号级权限 Account → Connectivity Directory → Bind。只有 Workers 的权限不够，加 VPC 绑定会报 10196（credentials are not authorized for the requested VPC resource）。
   - 直接绑单个隧道（`tunnel_id`）要的是 Connectivity Directory Admin，它还能新建、删除 Workers VPC 服务，权限大得多。所以推荐绑 `cf1:network`（或 `cf1:vnet:<id>`），Token 只给 Bind。
3. 配进 Worker。Token 只能这样设，网页上不能录入、也看不到：

   ```bash
   npx wrangler secret put CF_API_TOKEN
   npx wrangler secret put CF_ACCOUNT_ID     # 账号 id，控制台 Workers 概览页右侧有
   ```

   `CF_ACCOUNT_ID` 不是机密，也可以写进 `wrangler.jsonc`：`"vars": { "CF_ACCOUNT_ID": "<账号 id>" }`，写完重新部署。

   Worker 的名字不是 `cf-ssh-gateway` 时再配一个 `CF_SCRIPT_NAME`：改过 `wrangler.jsonc` 的 `name`，或者用 `wrangler deploy --env <环境名>` 部署，这时名字是 `<name>-<环境名>`，比如 `cf-ssh-gateway-staging`。配错了不会改到别的 Worker：网关每次修改前都会确认这个名字对应的就是自己，对不上就拒绝。这一步要用 `wrangler.jsonc` 里的 `version_metadata` 绑定（仓库自带），自己改过配置的别删掉它。
4. 登录 Access 后用管理身份打开「设置」页，「VPC 网络」就能编辑了。目标填 `cf1:network`（整个账号网络）、`cf1:vnet:<虚拟网络 id>` 或隧道 id。还有机器在用的网络删不掉；不能改名，只能新增、删除、改目标。每次修改都记审计（`vpc.update`），成功时带新版本和改之前的版本 id。

**下次 `wrangler deploy` 会覆盖网页上配的绑定。** 部署时 Cloudflare 按 `wrangler.jsonc` 重建全部绑定，里面没写的 VPC 绑定就没了，用它的机器会报「网络 X 没有配置」。升级（`npm run deploy`）、一键部署的自动构建都算。两种处理办法：

- **写进 `wrangler.jsonc`**（推荐）：「设置」页会给出和网页上一致的 `vpc_networks` 片段，贴进 `wrangler.jsonc` 再部署，以后两边就一致了。一键部署的用户改自己 fork 里的 `wrangler.jsonc`。
- **部署后重新应用**：网关记着上次在网页上应用的列表。部署后打开「设置」页，会提示「部署覆盖了网页上配的网络」，点「重新应用」就恢复。

保存相当于发布一个新版本，已经打开的终端和缓存的连接可能会断开，和重新部署一样。改错了可以在网页上改回来，或者回滚到改之前的那个版本：`npx wrangler rollback <版本 id>`，版本 id 是那条 `vpc.update` 审计结果里 `from=` 后面的；不带参数的 `npx wrangler rollback` 也是退回上一个版本。

有还没部署的版本（`wrangler versions upload` 传了没部署）或者正在按比例灰度时，Cloudflare 不让改绑定，网页上会提示先部署再改。

## 注意

- Workers 出口 IP 不固定。目标机 22 端口如果只放行特定 IP，网关连不上，可以改用上面的 Workers VPC。
- 所有凭据都由你的 Cloudflare 账号保管，账号务必开二步验证，Workers 编辑权限只留给自己。
