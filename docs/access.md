# Cloudflare Access

中文 | [English](en/access.md)

在网关前面套一层 Cloudflare Access。未过验证的请求到不了网关，Worker 自身也校验 JWT 签名，直接访问预览域名同样进不来。

## 建 Access 应用

1. Zero Trust → 访问控制 → 应用程序 → 新建，选「自托管和私有」。
2. 目标选「公共主机名」→「切换到自定义输入」，填网关域名（如 `cf-ssh-gateway.<子域>.workers.dev`，不需要自定义域名）。
3. 加一条「允许」策略，按邮箱放行自己。
4. 在 访问控制 → 服务凭据 新建服务令牌（Client Secret 只显示一次，立刻存好），回到应用加一条「服务身份验证」策略绑定它，供 CLI 和 MCP 使用。
5. 在应用「其他设置 → 服务身份验证失败」开启「返回 401 响应」，令牌失效时客户端直接收到 401，不会收到登录页 HTML。

> **不要用 Worker 设置里的「访问权限」，目标也不要选「Workers」。** Worker 级 Access 不支持 WebSocket，网页终端会直接 403。

## 写入 Worker

团队域名在 Zero Trust → 设置 → 团队域，AUD 在应用「其他设置 → AUD 标签」：

```bash
npx wrangler secret put ACCESS_TEAM_DOMAIN   # 如 myteam.cloudflareaccess.com
npx wrangler secret put ACCESS_AUD           # 应用的 AUD 标签
npx wrangler secret put ACCESS_ADMIN_EMAILS  # 可选，逗号分隔，如 me@example.com
```

`ACCESS_TEAM_DOMAIN` 和 `ACCESS_AUD` 必须成对配置。只配一个时网关直接拒绝服务，防止误以为校验已生效。

## 单点登录

邮箱在 `ACCESS_ADMIN_EMAILS` 里的人过 Access 后直接进入管理页，免输管理 token，审计记邮箱，退出走 `/cdn-cgi/access/logout`；不在名单仍需输管理 token。

网关只认 JWT 的 `email` 声明，服务令牌没有邮箱，当不了管理员。单点登录接口只接受带 `X-CFSSH-Web` 头的同源请求（校验 `Origin` / `Sec-Fetch-Site`），防止跨站借用 Access cookie。登录方式选「Cloudflare 账户」时，已登控制台会自动放行；每个登录用户占 1 个 Zero Trust 席位（免费版 50 个）。

经 Access 进来的邮箱和服务令牌 ID 可以在管理页「设置 → 身份别名」里设为易读名称，悬停可看原身份；仅影响页面展示，审计、筛选和导出保留原值。

## CLI 与 MCP

过 Access 用服务令牌，进网关仍需网关令牌。

CLI 写进 `client.json`（`accessClientId` / `accessClientSecret`），或设环境变量：

```bash
export CFSSH_ACCESS_CLIENT_ID=<Client ID>
export CFSSH_ACCESS_CLIENT_SECRET=<Client Secret>
```

MCP 额外带两个请求头：

```bash
claude mcp add --transport http cf-ssh https://<网关域名>/mcp \
  --header "Authorization: Bearer <令牌>" \
  --header "CF-Access-Client-Id: <Client ID>" \
  --header "CF-Access-Client-Secret: <Client Secret>"
```
