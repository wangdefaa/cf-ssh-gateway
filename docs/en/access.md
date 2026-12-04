# Cloudflare Access

[中文](../access.md) | English

Put Cloudflare Access in front of the gateway. Unauthenticated requests never reach it, and the Worker verifies the Access JWT signature itself so preview URLs cannot bypass it either.

## Create an Access application

1. Zero Trust → Access → Applications → Add an application → Self-hosted.
2. Under Application domain, switch to custom input and enter the gateway hostname (e.g. `cf-ssh-gateway.<subdomain>.workers.dev`; no custom domain needed).
3. Add an Allow policy matching your email address.
4. Under Access → Service Auth, create a service token (save the Client Secret immediately, it is only shown once), then add a Service Auth policy on the application for CLI and MCP clients.
5. In the application's Additional settings → Service Auth failure, enable "Return 401 response" so expired tokens get HTTP 401 instead of a login HTML page.

> **Do not use the Access toggle under Worker settings, and do not pick "Workers" as the application target.** Worker-level Access breaks WebSockets, causing web terminals to fail with 403.

## Write it to the Worker

Find your team domain under Zero Trust → Settings → Custom Pages / Team domain, and the AUD tag under the application's Additional settings:

```bash
npx wrangler secret put ACCESS_TEAM_DOMAIN   # e.g. myteam.cloudflareaccess.com
npx wrangler secret put ACCESS_AUD           # application AUD tag
npx wrangler secret put ACCESS_ADMIN_EMAILS  # optional, comma-separated, e.g. me@example.com
```

`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` must be set together. If only one is configured, the gateway refuses all requests so broken enforcement never goes unnoticed.

## Single sign-on

Users whose email is in `ACCESS_ADMIN_EMAILS` enter the admin UI directly after Access login without entering `ADMIN_TOKEN`. Their email is recorded in the audit log, and signing out goes to `/cdn-cgi/access/logout`. Anyone else must still provide `ADMIN_TOKEN`.

SSO checks only the JWT `email` claim, so service tokens can never act as admins. SSO requests must be same-origin calls from the admin UI carrying `X-CFSSH-Web` (with `Origin` / `Sec-Fetch-Site` verified) to block cross-site cookie abuse. If you use "Cloudflare Account" as the identity provider, an active dashboard session signs you in automatically; each signed-in user takes one Zero Trust seat (50 on the free plan).

You can give Access emails and service token IDs friendlier display names under Settings → Identity aliases (hover for the original). This affects UI display only; audit logs, filters, and exports keep the original identity.

## CLI and MCP

Service tokens pass Cloudflare Access; you still need a gateway token for the gateway itself.

For the CLI, add `accessClientId` and `accessClientSecret` to `client.json`, or export environment variables:

```bash
export CFSSH_ACCESS_CLIENT_ID=<Client ID>
export CFSSH_ACCESS_CLIENT_SECRET=<Client Secret>
```

For MCP, include both headers:

```bash
claude mcp add --transport http cf-ssh https://<gateway-domain>/mcp \
  --header "Authorization: Bearer <token>" \
  --header "CF-Access-Client-Id: <Client ID>" \
  --header "CF-Access-Client-Secret: <Client Secret>"
```

## OAuth for claude.ai

claude.ai connectors sign in with OAuth (see [clients.md](clients.md#claudeai-custom-connectors)). When Anthropic's servers fetch the discovery documents and exchange tokens they cannot carry Access credentials, so these three URLs need their own rule.

Create one more Self-hosted application whose target is only the three paths below, with policy action Bypass and selector Everyone:

```text
<gateway-domain>/.well-known/oauth-protected-resource
<gateway-domain>/.well-known/oauth-authorization-server
<gateway-domain>/oauth/token
```

- The application with the more specific path wins, so the original application stays as it is. The first path also covers `/.well-known/oauth-protected-resource/mcp`.
- These three URLs only serve public metadata, or exchange an authorization code or refresh token for tokens, which the gateway verifies itself (see [security.md](security.md#oauth-authorization)); the Worker does not check an Access JWT on them either.
- Nothing else is let through: `/mcp`, the authorization page `/oauth/authorize`, the admin UI, and `/v1` stay behind Access. The connector passes Access with `cf-access-client-id` and `cf-access-client-secret` under Request headers, then enters the gateway with the token it got through OAuth; you open the authorization page in your browser after the Access login.
- The service token in the connector is shared by the whole organization and only gets requests past Access. Without an OAuth authorization you approved, a request that passes Access still gets a 401. Create a separate service token for the connector rather than sharing the CLI's, so it can be revoked on its own.
- After setup, check from outside: `curl -i https://<gateway-domain>/.well-known/oauth-protected-resource/mcp` should return JSON directly; a login page or 401 means that path is not bypassed, so add it to the Bypass application too.
