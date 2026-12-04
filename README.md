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

网页端统一管理机器、密钥库、主机指纹与主机 CA、API 令牌和审计日志，自带总览面板和多标签浏览器终端，支持中英双语。连接支持密码、私钥或密钥库签发的短期 OpenSSH 证书，支持最多 3 级跳板机与 `sudo` / `su` 提权；没有公网地址的内网机器可经 Cloudflare Tunnel（Workers VPC）接入，配合 Cloudflare Access 还能在设置页直接维护网络绑定。

AI 侧提供 `cfssh` 命令行（打包为 Agent Skill）、MCP 和 HTTP 接口，支持多步任务分组与长耗时后台命令。每个令牌可单独限定机器范围、命令正则黑白名单、有效期和使用次数。所有凭据加密存在你自己的 Cloudflare D1 中，SSH 连接优先走后量子密钥交换（ML-KEM-768 + X25519），未登记指纹且无主机 CA 证书担保的主机一律拒连；执行前先写审计，写不进就拒绝，口令和 token 自动打码；配了 R2 桶后还可选开审计归档、命令输出留存和终端录像回放。

| 终端 | 令牌 | 审计 |
|---|---|---|
| ![终端](docs/images/terminal.jpg) | ![令牌](docs/images/tokens.jpg) | ![审计](docs/images/audit.jpg) |

## 快速开始

### 1. 部署

点上面的 Deploy 按钮，按提示填入两个 Secret：

```bash
openssl rand -base64 32                  # MASTER_KEY，务必备份，丢了凭据解不开
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN，登录管理网页用
```

Workers 免费版够个人使用。手动部署和额度说明见 [docs/deploy.md](docs/deploy.md)。

### 2. 加机器

打开 `https://cf-ssh-gateway.<你的子域>.workers.dev/`，用 `ADMIN_TOKEN` 登录。添加机器，核对主机指纹后登记。

### 3. 接 AI

在「令牌」页按客户端分别签发令牌，选一种方式接入（详细用法和 `client.json` 见 [docs/clients.md](docs/clients.md)）。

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

claude.ai 自定义连接器支持 OAuth 授权登录，配置见 [docs/clients.md](docs/clients.md#claudeai-自定义连接器)。

想在网关前面套一层 Cloudflare Access 登录保护，看 [docs/access.md](docs/access.md)。

## 架构

```
浏览器 / cfssh / MCP ──HTTPS──► Worker（鉴权、策略、审计）
                                  │
                                  ▼
                        Durable Object（按机器隔离，缓存 SSH 连接）
                                  │ TCP / Workers VPC
                                  ▼
                              目标服务器

D1：机器与凭据（AES-256-GCM）、密钥库、令牌哈希、主机指纹与 CA、审计
R2（可选）：审计归档、加密的命令输出与终端录像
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
