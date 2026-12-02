<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" width="72" height="72" alt="SSH Gateway">
  </picture>
</p>

<h1 align="center">SSH Gateway</h1>

<p align="center">中文 | <a href="README.en.md">English</a></p>

<p align="center">跑在 Cloudflare Workers 上的自托管 SSH 网关。<br>网页统一管服务器，各处 AI 助手共用同一套连接，操作全程留痕。</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/wangdefaa/cf-ssh-gateway"><img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare"></a>
</p>

![机器列表](docs/images/machines.jpg)

一个网页管机器、密钥库、主机指纹、令牌和审计日志，自带总览面板、多标签浏览器终端，支持最多 3 级跳板机和 `sudo` / `su` 提权，没有公网地址的机器可以经 Cloudflare Tunnel（Workers VPC）连，开了 Access 后能直接在设置页配网络。给 AI 侧提供 `cfssh` 命令行（打包成 Agent Skill）、MCP 和 HTTP 接口，每个令牌都能单独限定机器范围、命令正则黑白名单、有效期和使用次数。审计日志能按关键字、身份、时间等筛选，导出 CSV 或 JSON Lines；需要的话还能把每条命令的输出加密留存下来，事后查看。管理网页有中文和英文两种界面。

所有凭据加密存在你自己的 Cloudflare D1 里，未登记指纹的主机一律拒连；命令执行前先写审计，写不进就拒绝，口令和 token 自动打码。

| 终端 | 令牌 | 审计 |
|---|---|---|
| ![终端](docs/images/terminal.jpg) | ![令牌](docs/images/tokens.jpg) | ![审计](docs/images/audit.jpg) |

## 快速开始

### 1. 部署

点上面的 Deploy 按钮，按提示填两个 Secret：

```bash
openssl rand -base64 32                  # MASTER_KEY，务必另存备份，丢了凭据解不开
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN，登录管理网页用
```

Workers 免费版够个人用。手动部署和免费额度看 [docs/deploy.md](docs/deploy.md)。

### 2. 加机器

打开 `https://cf-ssh-gateway.<你的子域>.workers.dev/`，用 `ADMIN_TOKEN` 登录。新建机器，核对主机指纹后登记。

### 3. 接 AI

在「令牌」页给每个客户端单签一个令牌，按下面任选一种方式接入（详细用法和 `client.json` 见 [docs/clients.md](docs/clients.md)）。

**Skill + `cfssh`（推荐）**

把下面这段发给 Claude Code、Codex 等智能体。令牌由你在本地终端手动粘贴，不经过对话；管理页「说明」里有填好网关地址的版本。

```text
帮我安装 SSH Gateway 技能（cfssh 命令行包含在技能里，需要 Python 3.8+）：
1. 把 https://github.com/wangdefaa/cf-ssh-gateway 仓库里的 skills/cf-ssh-gateway 目录装进你的技能目录（Claude Code 是 ~/.claude/skills/cf-ssh-gateway）。可以先 git clone --depth 1 到临时目录再复制，装好后删掉临时目录。
2. 运行 python3 <技能目录>/scripts/cfssh.py --version，确认能用。
3. 把下面这条命令换成实际路径后交给我，我在自己的终端运行并粘贴令牌。不要让我把令牌发给你：
   python3 <技能目录>/scripts/cfssh.py init --url https://cf-ssh-gateway.<你的子域>.workers.dev --token-stdin
4. 我说好了以后，运行 python3 <技能目录>/scripts/cfssh.py list，确认能列出机器。
```

**MCP**

```bash
claude mcp add --transport http cf-ssh https://cf-ssh-gateway.<你的子域>.workers.dev/mcp \
  --header "Authorization: Bearer <令牌>"
```

想给管理网页再加一层登录保护，看 [docs/access.md](docs/access.md)。

## 架构

```
浏览器 / cfssh / MCP ──HTTPS──► Worker（鉴权、策略、审计）
                                  │
                                  ▼
                        Durable Object（按机器隔离，缓存 SSH 连接）
                                  │ TCP
                                  ▼
                              目标服务器

D1：机器与凭据（AES-256-GCM）、密钥库、令牌哈希、主机指纹、审计
R2（可选）：审计归档、留存的命令输出和终端录像（加密）
```

## 文档

- [部署与升级](docs/deploy.md)
- [Cloudflare Access](docs/access.md)
- [客户端与接口](docs/clients.md)
- [安全模型](docs/security.md)
- [管理接口与终端协议](docs/web-ui-api.md)
- [开发与测试](docs/development.md)

## 许可证

[MIT](LICENSE)
