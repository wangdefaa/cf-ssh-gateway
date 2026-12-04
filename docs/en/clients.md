# Clients and API

[中文](../clients.md) | English

The CLI, MCP, and HTTP API all authenticate with API tokens issued on the Tokens page. Issue one per device or client so each name appears in the audit log and can be revoked independently. Tokens can be restricted by machine list, regex command allowlist/denylist (combined with machine rules; either allowlist disables file endpoints), expiry time, and use limit. Tokens cannot sign in to the admin UI or open web terminals.

## Expiry and use limits

Expired tokens receive HTTP 401 `{"error": "token 已过期"}` (distinct from invalid/revoked tokens).

Use limits count machine operations: `exec`, starting a background command (`jobs`), `trust-host`, `upload/prepare`, `download`, `fs/mkdirp`, and the MCP tools `ssh_exec`, `ssh_job_start`, `ssh_read_file`, `ssh_write_file`, and `ssh_trust_host`. Denied or failed calls still count. Listing machines, `whoami`, `fs/stat`, `fs/walk`, upload chunks, `session/close`, starting/ending tasks (`runs`), and polling/stopping background commands do not count.

In `cfssh`: `exec` and `job start` count as 1 each; single-file `upload` is 1; `--recursive` upload counts 1 per file plus 1 per directory (including the destination); `download` is 1 per file; resuming or re-preparing counts again.

Once exhausted, all counted endpoints plus `fs/stat` and `fs/walk` return HTTP 403 `{"error": "token 的使用次数已用完"}` (MCP: `错误 403: token 的使用次数已用完`). Listing machines, `whoami`, and `session/close` keep working, and an upload already prepared before hitting the limit can finish its chunks. Retrying will not help; an admin must extend the expiry, raise the limit, or issue a new token (`cfssh` prints a hint, or puts it in `hint` with `--json`).

## cfssh and the Skill

`skills/cf-ssh-gateway/` ships `SKILL.md` for AI agents and the standalone `scripts/cfssh.py` CLI (Python 3.8+, standard library only). It honors `HTTPS_PROXY` and system proxies, bypassing them for localhost.

Send the install prompt from [README.en.md](../../README.en.md#3-connect-your-ai) (or the Help page) to your agent, then paste the token locally via `init`. Below, `cfssh` stands for `python3 <skill dir>/scripts/cfssh.py`:

```bash
cfssh init --url https://cf-ssh-gateway.<your-subdomain>.workers.dev --token-stdin
cfssh list
cfssh exec web-1 "uptime"
```

| Command | Description |
|---|---|
| `list [--group g] [--tag t]` | List accessible machines |
| `exec [options] <machine> "<cmd>"` | Run a command: `--json --timeout <ms> --directory <dir> --pty --no-pty --sudo --su --command-file <file> --no-cache --cache-ttl <ms>` |
| `upload [--recursive] <machine> <local> <remote>` | Upload with resume; keeps the file mode when overwriting |
| `download [--recursive] <machine> <remote> <local>` | Download with resume |
| `run start <machine> "<purpose>"` / `run end <run id>` | Start or end a task (JSON) |
| `job start [options] <machine> "<cmd>"` | Start a long-running background command (same options as `exec`; `--timeout` defaults to 30m, max 4h) |
| `job wait <machine> <job id>` | Stream output until exit (same exit code as `exec`) |
| `job poll [--wait <ms>] [--stdout-offset N] [--stderr-offset N] <machine> <job id>` | Fetch the next slice of output (JSON) |
| `job stop <machine> <job id>` | Kill a background command |
| `trust-host --fingerprint SHA256:... <machine>` | Register a host key after verifying its fingerprint |
| `stop-daemon [machine]` | Close cached SSH sessions on the gateway |
| `whoami` | Current token name, expiry, and use count (JSON) |
| `admin list\|put\|rm\|probe\|known-hosts\|forget-host\|audit` | Admin commands (requires admin token) |

Options must come before the machine name, and commands must be quoted. Pass `--run <run id>` to `exec`, `job start`, `upload`, or `download` to attach the step to a task.

### client.json

Default path is `~/.cf-ssh-gateway/client.json` (mode 600), overridable via `CFSSH_CONFIG`. `init` writes `url` and `token`; add other fields manually. `init --force` replaces those two and keeps the fields you added; if the gateway URL also changes, `adminToken` and the Access service token are dropped (they belong to the old gateway) and must be re-entered if needed. Environment variables take precedence.

| Field | Environment variable | Description |
|---|---|---|
| `url` | `CFSSH_URL` | Gateway URL, must be HTTPS (except localhost), no redirects |
| `token` | `CFSSH_TOKEN` | Gateway API token |
| `adminToken` | `CFSSH_ADMIN_TOKEN` | Optional, for `cfssh admin` only; keep out of routine AI configs |
| `accessClientId` | `CFSSH_ACCESS_CLIENT_ID` | Optional Cloudflare Access service token ID |
| `accessClientSecret` | `CFSSH_ACCESS_CLIENT_SECRET` | Optional Cloudflare Access service token secret |

## MCP

Endpoint: `POST /mcp` (stateless Streamable HTTP returning JSON).

Provides 10 tools: `ssh_list_connections`, `ssh_exec` (supports `privilege: "sudo" | "su"`), `ssh_read_file`, `ssh_write_file` (1 MiB cap, refuses overwrite by default; keeps the file mode when overwriting), `ssh_trust_host`, task tools `ssh_run_start` and `ssh_run_end`, and background command tools `ssh_job_start`, `ssh_job_poll`, and `ssh_job_stop`. `ssh_exec`, `ssh_job_start`, `ssh_read_file`, and `ssh_write_file` accept an optional `runId`.

A command that runs to completion is a successful call: when `ssh_exec` or `ssh_job_poll` gets a non-zero exit code (`grep` with no match, a false `test`, and so on), the result is returned normally with the real `exitCode` for the caller to judge; a command killed by a signal has `exitCode: null` plus `signal`. `isError` is set only when the gateway could not complete the call: host unreachable, auth failure, host key not trusted or mismatched, denied by an allow/deny list, token expired or out of uses, timeout (partial output included), abnormal close, or a gateway error. To treat non-zero exits as errors, pass `failOnNonZeroExit: true` to `ssh_exec`; it only affects that response, not the audit log or task counts.

To edit an existing file without clobbering concurrent changes, copy the `sha256: …` line returned by `ssh_read_file` into `ssh_write_file`'s `expectSha256` (no `overwrite` needed). The gateway checks the remote hash before writing and again before replacing; any mismatch returns 409 with the current hash and leaves the file untouched. SFTP cannot make the swap strictly atomic between checks, and the check caps at 8 MiB.

```bash
claude mcp add --transport http cf-ssh https://cf-ssh-gateway.<your-subdomain>.workers.dev/mcp \
  --header "Authorization: Bearer <token>"
```

Behind Access, add the two service token headers from [access.md](access.md#cli-and-mcp).

### claude.ai custom connectors

claude.ai connects with OAuth: everyone who clicks Connect goes through the gateway's authorization page, approved by someone who can sign in to the admin UI.

1. Add a custom connector (personal: Settings → Connectors; organization: Organization settings → Connectors) with `https://<gateway-domain>/mcp`.
2. Choose OAuth as the sign-in method and keep OAuth client set to **Claude's OAuth client (CIMD)** (some dialogs call it Use Claude's published identity). Do not pick automatic registration (DCR) or your own OAuth client; the gateway does not support them.
3. Behind Access, add `cf-access-client-id` and `cf-access-client-secret` with your service token under Request headers (or Add extra header), and let the three OAuth URLs through as described in [access.md](access.md#oauth-for-claudeai).
4. Click Connect; the browser opens the gateway's authorization page. Sign in to the admin UI, check that "Redirects back to" shows `claude.ai`, name the authorization, choose the machine scope (required, nothing preselected), command allowlist and denylist, and expiry (30 days by default), then click Approve.
5. Review and revoke it later under "OAuth authorizations" on the Tokens page. Scope cannot be edited: revoke and reconnect to change it.

> **Only approve a connection you just started yourself.** Approving an authorization link someone sent you gives the access to them. In a Team or Enterprise organization every member goes through the authorization page separately, and cannot connect without an admin UI sign-in.

If you previously put a token into an organization connector's request headers: switching to OAuth does not invalidate that token. Delete the old connector (or its `authorization` header) and revoke the token on the Tokens page in the admin UI; if it was the admin token or one from `API_TOKENS`, rotate that secret.

What the gateway does (for comparing when another client fails to connect):

- `/mcp` without an `Authorization` header, or with an invalid OAuth access token (`cfo_`), returns 401 with `WWW-Authenticate: Bearer resource_metadata="https://<gateway-domain>/.well-known/oauth-protected-resource/mcp"` (plus `error="invalid_token"` when a `cfo_` token is invalid). Any other invalid token (`cfs_`, static tokens) still gets a plain `Bearer`, so a local Claude Code with an expired token is not sent into OAuth.
- `GET /.well-known/oauth-protected-resource` (with or without the `/mcp` suffix): `resource` is `https://<gateway-domain>/mcp` and `authorization_servers` is the gateway itself.
- `GET /.well-known/oauth-authorization-server`: authorization endpoint `/oauth/authorize`, token endpoint `/oauth/token`; `S256` only, public clients (`none`), `authorization_code` and `refresh_token`, `client_id_metadata_document_supported: true`. No registration endpoint. After approval the redirect back carries `code`, `state`, and `iss`.
- `POST /oauth/token`: `application/x-www-form-urlencoded`. Access tokens last 1 hour; every refresh returns a new pair and voids the old refresh token; an invalid refresh token returns `invalid_grant`.
- Only the one Anthropic-hosted client and redirect URI are accepted; the remaining rules are in [security.md](security.md#oauth-authorization).

A personal account can skip OAuth and send a token in a request header: under Authentication choose No sign-in, then under Request headers add `authorization` with the value `Bearer <token>`. The token dialog shows the full string; **paste it in one go**. Typing `Bearer ` first and then pasting the token drops the space, causing a 401 while claude.ai only says it cannot connect. **Do not connect this way in an organization**: request headers are shared by the whole organization, so every member could use the token.

Requests come from Anthropic's servers (`160.79.104.0/21`), not your machine. If it fails, check `wrangler tail`: a 401 logs one `auth failed` line (recording only header shape and prefix, never the token; see [security.md](security.md#identity-and-authentication)), while no requests at all usually means Access blocked them.

The connector icon cannot show the gateway's logo: claude.ai ignores MCP icons and fetches a favicon from the last two hostname labels, so gateways on `workers.dev` get a generic icon.

## HTTP API

Send `Authorization: Bearer <token>`. Admin endpoints (`/v1/admin/*`) and the terminal WebSocket are in [web-ui-api.md](web-ui-api.md).

| Endpoint | Description |
|---|---|
| `GET /v1/connections?group=&tag=` | List accessible machines |
| `POST /v1/exec` | `{connection, command, directory?, timeoutMs?, pty?, privilege?, noCache?, cacheTtl?}` → `{exitCode, stdout, stderr, timedOut, abnormal, truncated, signal?}`, 2 MiB cap per stream; `directory` cannot contain line breaks or other control characters |
| `POST /v1/jobs` | Same body as `exec` (`timeoutMs` default 30m, max 4h) → 201 `{job, timeoutMs}` |
| `POST /v1/jobs/poll` | `{connection, job, stdoutOffset?, stderrOffset?, waitMs?}` → `{job, state, exitCode, signal?, durationMs, stdout, stderr, stdoutOffset, stderrOffset, stdoutTotal, stderrTotal, stdoutSkipped, stderrSkipped, more}` |
| `POST /v1/jobs/stop` | `{connection, job}` → same shape plus `stopped` (`true` if stopped now, `false` if already finished) |
| `POST /v1/runs` | `{connection, purpose?}` → 201 `{run, idleTimeoutMs, maxDurationMs, maxSteps}` |
| `POST /v1/runs/end` | `{run}` → `{run, steps, failed, denied, nonZeroExit, reason, durationMs}` |
| `POST /v1/trust-host` | `{connection, fingerprint, keyType?}` register a host key |
| `POST /v1/upload/prepare` | `{connection, path, size, mtime, fileId}` → `{offset}` |
| `PUT /v1/upload?connection&path&size&mtime&fileId&offset&final` | Upload a chunk from `offset` (32 MiB per chunk) |
| `GET /v1/download?connection&path&offset` | Stream download; headers carry `x-file-size`, `x-file-mtime`, `x-offset` |
| `POST /v1/fs/stat` `/v1/fs/mkdirp` `/v1/fs/walk` | `{connection, path}` stat, mkdir -p, or walk directory |
| `POST /v1/session/close` | `{connection?, jobs?}` close cached session (all in scope if omitted); returns `{closed, busy}`, where `busy` lists machines left open because a background command is running. `jobs: true` (admin only, requires `connection`) stops those commands too |
| `GET /v1/whoami` | Token name, admin flag, version; D1 tokens add `expiresAt` (`null` if never), `maxUses` (`null` if unlimited), `useCount` |

Pass `run` in the body (or query string) of `exec`, `jobs`, `upload/prepare`, `download`, `fs/mkdirp`, `fs/walk`, and `PUT /v1/upload` to group the call under a task.

## Tasks

Group multi-step work on a single machine into one collapsible entry in the audit log. Skip tasks for one-off commands.

1. `POST /v1/runs` writes an `action=run` entry (`purpose` max 120 chars, whitespace collapsed) without touching the machine or counting as a use. The machine must exist in the token's scope, and exhausted tokens cannot open tasks.
2. Subsequent calls pass `run`. Before counting a use or writing `started`, the gateway checks that the task belongs to the exact same audit identity (a CLI task cannot be used over MCP), targets the same machine, is still open and within time limits, and has fewer than 500 steps. Mismatched identity or missing task returns 404; other violations return 409, logging a failed entry without consuming a use or falling back to standalone execution.
3. `POST /v1/runs/end` writes the summary (`steps`, `failed`, `denied`, `nonZeroExit`) and duration. Only the creator can end it; repeating the call returns the same summary. `failed` counts only gateway-level failures (connection, auth, host key, timeout, abnormal close, stopped job, gateway error) and denied steps go in `denied`; commands that finished with a non-zero exit code go in `nonZeroExit` and are not failures.

Every step still gets a normal audit row, use count, and policy check with `parent_id` pointing to the task. Tasks close automatically after 15 minutes idle (measured from when the last step finished, or from the start if there are none; a task is never idle while a step is still running) or 4 hours total (`reason`: `idle`, `expired`, or `end`), and summaries are filled in on audit listing, next task start on the same machine, or daily cleanup. Upload chunks skip the idle check and attach on completion/error only if ownership matches and the task is within its 4-hour limit. A step that finishes after its task has closed (a background command, for example) triggers a recount of the summary.

## Background commands

Use background commands for builds, installs, or backups that would outlive a single HTTP or MCP request timeout.

1. `POST /v1/jobs` runs the same checks, use count, and audit as `exec`, returning 201 once the command has started on the remote host (past any privilege password prompt).
2. `POST /v1/jobs/poll` returns up to 128 KiB per stream from the given offsets; pass back the returned `stdoutOffset` and `stderrOffset` next time. If `more` is `true`, poll again immediately. `waitMs` (up to 25s) long-polls for new output or completion.
3. Finished jobs report `state` as `exited` (with `exitCode`), `timeout`, `stopped`, or `abnormal` (connection lost).
4. `POST /v1/jobs/stop` sends `KILL` to the command's process group and closes the channel, waiting up to 10s to settle.

Only the exact audit identity that started a job can poll or stop it (even an admin token gets 404 for another identity's job); a token reissued under the same name after revocation cannot pick up tasks or jobs from the old one. Up to 4 concurrent jobs per machine (429 if full). Each stream keeps only the latest 1 MiB in memory (`stdoutSkipped` / `stderrSkipped` report dropped bytes if you poll too slowly); with command output retention enabled, the first 2 MiB per stream are saved like `exec`.

Finished results stay available for 10 minutes (up to the latest 8) before returning 404. While a job runs, `session/close` leaves that machine's cached session open (the machine is listed under `busy`, and `stop-daemon` says so). Running jobs are stopped (recorded as `abnormal`) when access is withdrawn: an admin edits the machine's address, credentials, route, command lists, or privilege settings, deletes it, removes its host fingerprint or host CA, or force-closes with `jobs`; revoking a token, changing its scope, or revoking an OAuth authorization stops the jobs it started.

In the audit log, a background command is a regular `exec` entry (stopped jobs record `stopped`, counted as a failure). While a job runs, the DO wakes every 30s to stay alive and incurs DO duration charges. A gateway restart or new deployment drops in-flight jobs (poll returns 404, and the remote process may keep running); the next time the instance wakes it marks their audit rows `abnormal`. When attached to a task, the task is not idle while the job runs; the idle clock starts when it ends. A job using privilege escalation waits at most 60 seconds to start executing and returns 504 otherwise (for example when the host asks for a second factor).

## Privilege escalation and jump hosts

Privilege escalation must be enabled per machine (`privilegeEnabled` in `list`). Pass `--sudo` / `--su` or `privilege` to run non-interactively as the configured target user (default `root`) with gateway-supplied passwords. Missing/wrong passwords or denied permissions return 403 without running the command; see [security.md](security.md#privilege-escalation).

Jump hosts are configured on the gateway only; clients invoke the target machine normally. On 412 or 409 along the chain, the error includes `hop` (jump machine name, or `null` for the target itself), `host`, and `port`; run `trust-host` directly against the failing jump host.
