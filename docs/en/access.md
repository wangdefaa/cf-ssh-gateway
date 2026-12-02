# Cloudflare Access

[中文](../access.md) | English

Put Cloudflare Access in front of the gateway. Requests that fail verification never reach the gateway. The Worker also checks the JWT signature itself, so hitting the preview address directly, bypassing your domain, is refused too.

## Create an Access application

1. Go to Zero Trust → Access controls → Applications → Add an application, and choose "Self-hosted and private".
2. For the destination, choose "Public hostname" → "Switch to custom input", and enter the gateway hostname (for example `cf-ssh-gateway.<subdomain>.workers.dev`; no custom domain needed).
3. Add an "Allow" policy that lets in your own email.
4. Under Access controls → Service credentials, create a service token (the Client Secret is shown only once, so save it right away). Back in the application, add a "Service Auth" policy bound to it. The CLI and MCP use this token.
5. In the application's Additional settings → Service Auth failure, turn on "Return a 401 response". When a token is invalid, clients then get a 401 instead of the HTML login page.

> **Do not use "Access" in the Worker settings, and do not choose "Workers" as the destination.** Worker-level Access does not support WebSocket, so the web terminal would fail with 403.

## Write it to the Worker

Find the team domain in Zero Trust → Settings → Team domain, and the AUD in the application's Additional settings → AUD tag:

```bash
npx wrangler secret put ACCESS_TEAM_DOMAIN   # e.g. myteam.cloudflareaccess.com
npx wrangler secret put ACCESS_AUD           # the application's AUD tag
npx wrangler secret put ACCESS_ADMIN_EMAILS  # optional, comma-separated, e.g. me@example.com
```

`ACCESS_TEAM_DOMAIN` and `ACCESS_AUD` must be set together. If only one is set, the gateway refuses service, so you never assume verification is on when it is not.

## Single sign-on

- A person whose email is in `ACCESS_ADMIN_EMAILS` goes straight to the admin page after passing Access, with no admin token to type. The audit log records the email, and sign-out goes through `/cdn-cgi/access/logout`. Anyone not on the list still needs the admin token.
- Only the `email` claim of the JWT counts. A service token has no email, so it can never be an admin.
- Only same-origin page requests that carry the `X-CFSSH-Web` header are accepted (`Origin` and `Sec-Fetch-Site` are checked). This stops other sites from borrowing the Access cookie.
- If the sign-in method is "Cloudflare account", anyone already signed in to the dashboard is let through automatically. Each signed-in user takes 1 Zero Trust seat (50 on the free plan).

## CLI and MCP

Use a service token to pass Access. You still need a gateway token to use the gateway.

For the CLI, put them in `client.json` (`accessClientId` / `accessClientSecret`), or set environment variables:

```bash
export CFSSH_ACCESS_CLIENT_ID=<Client ID>
export CFSSH_ACCESS_CLIENT_SECRET=<Client Secret>
```

MCP needs two extra request headers:

```bash
claude mcp add --transport http cf-ssh https://<gateway-domain>/mcp \
  --header "Authorization: Bearer <token>" \
  --header "CF-Access-Client-Id: <Client ID>" \
  --header "CF-Access-Client-Secret: <Client Secret>"
```
