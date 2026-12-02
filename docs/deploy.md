# 部署与升级

中文 | [English](en/deploy.md)

需要 Cloudflare 账号，Workers 免费版即可运行。

## 一键部署

点 README 里的 Deploy 按钮，Cloudflare 会自动 fork 仓库、建好 D1 和 Durable Object，并让你填入两个 Secret：

```bash
openssl rand -base64 32                  # MASTER_KEY，主密钥
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN，登录管理页
```

> **`MASTER_KEY` 务必另存到密码管理器。** 丢了以后 D1 里加密的密码和私钥、R2 里留存的输出和录像都解不开。

构建会自动执行 `npm run deploy`（先跑 D1 迁移，再发布 Worker）。完成后打开 `https://cf-ssh-gateway.<你的子域>.workers.dev/`，用 `ADMIN_TOKEN` 登录。

## 手动部署

```bash
git clone https://github.com/wangdefaa/cf-ssh-gateway.git
cd cf-ssh-gateway
npm install
npx wrangler login
npx wrangler d1 create cf-ssh-gateway                 # 把输出的 database_id 填进 wrangler.jsonc
npx wrangler r2 bucket create cf-ssh-gateway-audit    # 可选；不用 R2 则删掉 wrangler.jsonc 里的 r2_buckets
openssl rand -base64 32 | npx wrangler secret put MASTER_KEY
openssl rand -base64 32 | tr -d '=+/' | npx wrangler secret put ADMIN_TOKEN
npm run deploy
```

部署前 wrangler 会自动运行 `scripts/vendor.mjs`（把 xterm.js 拷进 `public/vendor/`）和 `scripts/patch-ssh2.mjs`（给 ssh2 打 OpenSSH 证书补丁）。

### R2 存储桶（可选）

R2 桶 `cf-ssh-gateway-audit`（绑定名 `ARCHIVE`）提供三项功能，都在「设置」页开关：

| 功能 | 默认 | 路径前缀 | 说明 |
|---|---|---|---|
| 审计归档 | 开启 | `audit/` | 定时清理超期审计前先压成 `.jsonl.gz` 存进 R2，停用后直接删除 |
| 命令输出留存 | 关闭 | `exec/` | 加密保存 `exec` 输出供审计页查看；输出不打码，开前看 [security.md](security.md#命令输出留存) |
| 终端录像 | 关闭 | `rec/` | 分块加密录制网页终端显示内容供回放；含回显明文，开前看 [security.md](security.md#终端录像) |

Cloudflare 开通 R2 需绑卡验证，每月 10 GB 存储、100 万次写/列、1000 万次读和出站流量都在免费额度内。不想用 R2，删掉 `wrangler.jsonc` 里的 `r2_buckets` 即可：定时清理会直接删旧记录，输出留存和录像无法开启；之前留存过的话，去掉绑定后网关不再自动清理桶里的 `exec/` 和 `rec/`，需要手动删。输出和录像用 `MASTER_KEY` 派生的密钥加密，换主密钥后旧数据无法读取。

### 可选 Secret

| 变量 | 用途 |
|---|---|
| `API_TOKENS` | 静态令牌 JSON `{"名字": "token"}`，日常直接在管理页签发即可 |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | 开启 Cloudflare Access JWT 校验，见 [access.md](access.md) |
| `ACCESS_ADMIN_EMAILS` | 逗号分隔的邮箱，经 Access 登录后免输管理 token |
| `CF_API_TOKEN` | Cloudflare API Token，在设置页改 VPC 网络绑定用，只在开了 Access 时生效 |
| `CF_ACCOUNT_ID` | Cloudflare 账号 ID，与 `CF_API_TOKEN` 配套；不是机密，也可放进 `wrangler.jsonc` 的 `vars` |
| `CF_SCRIPT_NAME` | Worker 名，默认 `cf-ssh-gateway`；改了 `wrangler.jsonc` 的 `name` 或用 `--env` 部署时才需设置 |

## 升级

手动部署拉取代码后重新部署，新增迁移会自动执行：

```bash
git pull && npm install && npm run deploy
```

一键部署用户在 GitHub 同步上游仓库并推送，Cloudflare 会自动重新构建。

## 免费版额度

个人自用足够。免费版 Worker 单请求只有 10ms CPU，但 Durable Object 有 30 秒（免费和付费相同）。SSH 握手、加解密、文件传输、终端、密钥生成和 R2 打包都在 DO 里跑，Worker 只做鉴权和查库，通常 1–4ms。

每日额度在 UTC 00:00（北京时间 08:00）重置，超限报错，到点恢复：

| 项 | 免费额度/天 | 消耗方式 |
|---|---|---|
| Worker 请求 | 10 万次 | API 每次 1 次；打开管理页约 25 次（静态资源也经 Worker） |
| DO 请求 | 10 万次 | exec/传输每次 1 次；终端按键与心跳每 20 条算 1 次 |
| DO 时长 | 13,000 GB-s（约 28 小时） | 连接存活时间；终端常开持续计费，exec 后默认保活 180 秒 |
| D1 读取 | 500 万行 | 审计页每次最多计 1000 条，翻页用游标 |
| D1 写入 | 10 万行 | 每条审计含索引约 3–4 行；定时清理每次最多删 5000 条；开输出留存每条命令多写 1 行 |

开了命令输出留存后，每条有输出的命令多写 1 次 R2（单对象上限 256 KiB，默认留 30 天）。开了终端录像后，持续有输出的终端最多每分钟写 1 块（约 64 KiB），单段上限 2048 块、8 MiB，回放每取一块算一次读，D1 仅在会话行写一两次标记。

常开多个网页终端或 AI 高频执行逼近限额时，升到 Workers Paid（$5/月）即可。审计默认留 90 天，每天北京时间 03:00 自动清理，可在「设置」页改。

## 连内网机器（Workers VPC）

默认网关从公网直连。没有公网地址的内网机器，可以在内网跑一台 `cloudflared` 连接器，让网关经 Workers VPC 把 TCP 流量送进 Cloudflare Tunnel。Workers VPC 目前处于测试期免费，正式计费待官方公布。

1. **建隧道并启动连接器**。推荐在 Cloudflare 控制台操作：Networking → Tunnels → Create a tunnel，起名（如 `home`），按页面提示在内网机器运行 `cloudflared service install <token>` 装成系统服务，确认状态在线即可（记下隧道 ID 备用）。不要泄露隧道 token。页面里的「安装新副本」是给同一条隧道加高可用连接器，不是新建隧道。

   临时测试也可用命令行建（前台运行，正式使用需自行配服务）：

   ```bash
   cloudflared tunnel login            # 会在本机留下 cert.pem，能管账号里全部隧道
   cloudflared tunnel create home      # 记下输出的隧道 ID
   cloudflared tunnel --config home.yml run
   ```

   `home.yml`：

   ```yaml
   tunnel: <隧道 ID>
   credentials-file: /path/to/<隧道 ID>.json
   ingress:
     - service: http_status:404
   # 本机有代理、QUIC 连不上 Cloudflare 时取消下面这行注释
   # protocol: http2
   ```

2. **在 `wrangler.jsonc` 加绑定并重新部署**。绑定名须为 `VPC` 或 `VPC_` 开头（如 `VPC_HOME`），有两种方式：

   绑整个账号网络（推荐）。配一次就能连账号下所有隧道公布的网段，后续加隧道只需加网段路由，不用改 Worker 配置：

   ```jsonc
   "vpc_networks": [
     { "binding": "VPC", "network_id": "cf1:network" }
   ]
   ```

   网段路由在控制台 Networking → Routes → Create route → Tunnel CIDR 里加（选隧道并填网段，如 `192.168.1.0/24`）；命令行建的隧道也可跑 `cloudflared tunnel route ip add 192.168.1.0/24 home`。

   如果只要连单个隧道，范围最小，但每加一条隧道都要改配置重部署：

   ```jsonc
   "vpc_networks": [
     { "binding": "VPC_HOME", "tunnel_id": "<隧道 ID>" }
   ]
   ```

3. **加机器**。机器表单「连接方式」选「经 VPC」，选对应网络，主机地址填连接器那一侧能通的内网地址（如 `192.168.1.10`）。

多个内网网段重叠（比如都是 `192.168.1.0/24`）时，`cf1:network` 分不清，需要在 Cloudflare One 里建不同的虚拟网络，各自绑定 `"network_id": "cf1:vnet:<虚拟网络 ID>"`。内网有跳板机时，只给第一台跳板选「经 VPC」，后面的机器照常经它跳。连接器能到的地址网关都能连，部署前看 [security.md](security.md#内网机器workers-vpc)。

也能在 Cloudflare 控制台（Worker → 设置 → 绑定 → 添加 → VPC 网络）直接加绑定，但下次 `wrangler deploy` 会被 `wrangler.jsonc` 覆盖。

### 在网页上配置网络绑定（可选）

不想每次改网络都改 `wrangler.jsonc` 重新部署，可以配一个 Cloudflare API Token，让网关直接在「设置」页增删 VPC 绑定、改目标。这等于让网关持有修改自身 Worker 的权限，启用前先看 [security.md](security.md#在网页上配置网络绑定)。不配则「设置」页里的 VPC 区域保持只读。

这项功能**只在启用了 Cloudflare Access，且由经 Access 登录的人在管理网页同源操作时可用**。没配 Access、Access 服务令牌或直接调接口都会被拒。

1. 按 [access.md](access.md) 配好 Cloudflare Access。
2. 在 Cloudflare 控制台「我的个人资料 → API 令牌」新建自定义令牌：
   - Worker 权限：资源选「指定的 Workers」，只勾网关这一个 Worker，权限给 `Individual Workers → Editor`。如果控制台是旧界面没有单 Worker 选项，再退而求其次选 `Account → Workers Scripts → Edit` 并只勾当前账号（这样范围会包含账号下其他 Worker）。这个权限等同于能拿到网关全部凭据，按最高级别保管。
   - VPC 权限：加 `Account → Connectivity Directory → Bind`。少了它改绑定会报 10196。如果要在网页上直接绑 `tunnel_id`，需要更高的 `Connectivity Directory Admin`（能增删 VPC 服务），不建议给；用 `cf1:network` 或 `cf1:vnet:<ID>` 只用 `Bind` 即可。
3. 写入 Worker（网页不能录入也看不到 Token）：

   ```bash
   npx wrangler secret put CF_API_TOKEN
   npx wrangler secret put CF_ACCOUNT_ID     # 账号 ID，Workers 概览页右侧可见，也可写进 wrangler.jsonc 的 vars
   ```

   改过 `wrangler.jsonc` 的 `name` 或用 `--env <环境>` 部署（实际名会变成 `<name>-<环境>`）时，再配 `CF_SCRIPT_NAME`。修改前网关会通过仓库自带的 `version_metadata` 绑定校验脚本名对应的就是自己，别删掉这个绑定。
4. 经 Access 登录管理页，在「设置 → VPC 网络」即可编辑。目标填 `cf1:network`、`cf1:vnet:<ID>` 或隧道 ID。还有机器在用的网络删不掉，且不支持改名。

**下次 `wrangler deploy`（包括升级和一键部署自动构建）会按 `wrangler.jsonc` 覆盖网页上改过的绑定。** 两种处理办法：把「设置」页生成的 `vpc_networks` 片段拷进 `wrangler.jsonc` 保持同步（推荐）；或者部署后到「设置」页看到漂移提示时点「重新应用」。

保存等于发布一个新 Worker 版本，几秒后生效，已打开的终端和缓存连接可能会断开。改错了可在网页改回，或用 `npx wrangler rollback <版本 ID>` 回滚（版本 ID 在 `vpc.update` 审计结果的 `from=` 后，不带参数即退回上一版本）。Worker 有未部署版本或正在灰度发布时，Cloudflare 会拒绝改绑定，需先完成部署。

## 用证书（可选）

机器多了以后，可以省去逐台登记指纹和往 `authorized_keys` 塞公钥的麻烦，安全细节见 [security.md](security.md#主机-ca)。

**主机证书**：用主机 CA 给每台目标机的主机公钥签证书，配置 sshd 加载它，再到网页「指纹」页登记 CA 公钥和负责的主机名通配规则：

```bash
# -n 填机器在网关里的 host，多个用逗号隔开
ssh-keygen -s host_ca -h -I web-1 -n web-1.example.com,10.0.0.5 -V +52w ssh_host_ed25519_key.pub
# 把生成的 ssh_host_ed25519_key-cert.pub 放进目标机 /etc/ssh/，在 sshd_config 加一行并重载 sshd：
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
```

**用户证书**：在「密钥」页生成一把专用密钥当用户 CA（不要和直接登录密钥混用），把它的公钥放进目标机文件（如 `/etc/ssh/cfssh_user_ca.pub`），在 `sshd_config` 加 `TrustedUserCAKeys /etc/ssh/cfssh_user_ca.pub` 并重载 sshd。机器认证选这把密钥，登录方式选「签发短期证书」。之后每次建连接，网关都会签一张 5 分钟有效、仅含该机器用户名的证书。

## 注意

- Workers 出口 IP 不固定。目标机 22 端口如果只放行固定 IP，改走上面的 Workers VPC。
- 所有凭据都托管在你自己的 Cloudflare 账号下，账号务必开启二步验证，Workers 编辑权限只留给自己。
