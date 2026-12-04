# Admin API and terminal protocol

[中文](../web-ui-api.md) | English

The admin UI (`public/`) talks to the Worker over same-origin HTTP and WebSocket. Client endpoints are in [clients.md](clients.md).

## Conventions

Admin requests send `Authorization: Bearer <admin token>` and `X-CFSSH-Web: 1`, plus `content-type: application/json` when carrying a body. The UI keeps the admin token in `sessionStorage` (`cfssh.adminToken`).

When the UI is set to English, requests add `X-CFSSH-Lang: en`. The gateway translates error messages, audit `outcome` / `detail` (except terminal command child `detail`, which is user input), and overview `recentFailures[].outcome` on output while storing Chinese in D1. CLI and MCP omit the header and receive Chinese.

With Access SSO enabled (`ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `ACCESS_ADMIN_EMAILS`), the UI first calls `GET /v1/whoami` without a token; matching admin emails receive `sso: true`, omit `Authorization` on subsequent same-origin requests, and sign out via `/cdn-cgi/access/logout`.

Timestamps are Unix milliseconds; connection names in URL paths must be `encodeURIComponent`-encoded. Success returns 200/201 JSON; errors return `{"error": "...", ...}`:

| Status | Meaning |
|---|---|
| `400` | Invalid parameter or regex, or AAD-bound field changed without re-entering credentials |
| `401` | Invalid/revoked token, expired token, or Access email not in admin list |
| `403` | Insufficient privilege, command policy or scope denial, privilege escalation failure, or token use cap reached |
| `404` | Resource not found |
| `409` | Duplicate name, host key mismatch, resource in use, optimistic lock conflict, or VPC network still in use |
| `412` | Host key not registered, with `fingerprint`, `keyType` (plus `hop`, `host`, `port` through jumps) |
| `502` / `504` | SSH connect/auth error or timeout, or Cloudflare API error during VPC edits |
| `503` | Audit or token use-count write failed; operation refused |

## Identity

### `GET /v1/whoami`

Returns `{"name": "admin", "admin": true, "sso": false, "version": "0.5.0"}`. Without a token or matching Access admin email, returns 401.

D1-issued tokens add `expiresAt` (ms timestamp or `null`), `maxUses` (`null` if unlimited), and `useCount`. The admin token, static `API_TOKENS`, and SSO admins omit these three fields. Exhausted tokens can still call `whoami` and list machines; expired tokens always get 401.

When the admin UI (`X-CFSSH-Web: 1`) calls this as an admin, the response also includes `actorAliases` (identity aliases from Settings) for UI display; CLI calls omit it.

## Overview

### `GET /v1/admin/overview?range=24h|7d|30d`

Read-only, not audited. `range` defaults to `7d`; `24h` uses 24 UTC hour buckets, `7d`/`30d` use 7/30 UTC day buckets, with the last bucket containing `now`.

```json
{
  "range": "7d", "from": 1764028800000, "now": 1764595200000, "bucketMs": 86400000,
  "machines": { "total": 4 },
  "tokens": { "active": 3, "expiringSoon": 1, "nearLimit": 1, "exhausted": 0, "expired": 0, "revoked": 1 },
  "activity": [{ "t": 1764028800000, "ok": 42, "fail": 2, "running": 0 }],
  "totals": { "ok": 308, "fail": 12, "running": 0 },
  "topMachines": [{ "name": "web-1", "count": 120, "fail": 3 }],
  "topActors": [{ "name": "laptop", "count": 180, "fail": 4 }],
  "topActions": [{ "action": "exec", "count": 210 }],
  "recentFailures": [
    { "id": 98, "ts": 1764594000000, "actor": "laptop/mcp", "action": "exec", "connection": "web-1", "outcome": "error 403: 命令命中黑名单，拒绝执行", "parent_id": null }
  ],
  "retention": { "days": 90, "lastPrune": null }
}
```

- Counts top-level audit rows in window (excluding terminal child commands), replacing `run` containers with their individual steps bucketed by step timestamp (scanning tasks opened up to 4 hours before `from` via `audit_run`). Clicking through from Overview passes `from` to Audit so totals match.
- `tokens.active` includes static `API_TOKENS`; `expiringSoon` counts active tokens expiring within 7 days; `nearLimit` counts active capped tokens at ≥80% usage and not yet exhausted.
- Each leaderboard returns top 5 (`topActors` merges `/mcp` and `(email)` variants; `topMachines` ignores null connections). `recentFailures` returns the latest 10 failures (including task steps with `parent_id`), no `detail`, `outcome` truncated at 200 chars.

## Machines

### `GET /v1/admin/connections`

Returns all machine configs (never plaintext credentials):

```json
[
  {
    "name": "web-1", "group": "prod", "tags": ["web", "cn"],
    "host": "10.0.0.5", "port": 22, "username": "deploy",
    "authType": "password", "keyId": null, "keyName": null, "keyCert": false, "pty": null,
    "commandWhitelist": [], "commandBlacklist": ["^rm\\s"],
    "jumpHosts": ["bastion"], "usedAsJumpBy": [], "network": null,
    "privilegeEnabled": true, "sudoUser": null, "suUser": "oracle",
    "hasSudoPassword": false, "hasSuPassword": true,
    "sysinfo": {
      "os": { "id": "debian", "idLike": [], "name": "Debian GNU/Linux", "version": "13", "pretty": "Debian GNU/Linux 13 (trixie)" },
      "arch": "x86_64", "at": 1764480000000
    },
    "updatedAt": 1764480000000
  }
]
```

`authType` is `"password"` or `"key"` (non-null `keyId` means key vault); `keyCert: true` signs short-lived user certs with that vault key; `sysinfo` is `null` if unread, with `archNote` (`denied` or `failed`) when architecture could not be read; `pty: null` defaults to no PTY; `sudoUser`/`suUser` `null` means `root`; `network` is the Workers VPC binding name (`null` for direct public connect).

### `GET /v1/admin/networks`

Returns active VPC binding names `{"networks": ["VPC_HOME"]}` (from `wrangler.jsonc` or [web UI edits](#vpc-network-bindings)), or an empty array.

### `PUT /v1/admin/connections/:name`

Creates or replaces a machine (omitted non-credential fields reset to defaults; names cannot be renamed).

Body takes `host`, `port`, `username`, optional `group`, `tags`, `pty`, `commandWhitelist`, `commandBlacklist`, `jumpHosts`, `network`, `privilegeEnabled`, `sudoUser`, `suUser`, `sudoPassword`, `suPassword`, `keyCert`, `expectedUpdatedAt`, and one credential choice:

- `password`, `privateKey` (optional `passphrase`, PEM / OpenSSH), or `keyId`. Omitting all three on edit keeps existing credentials; for non-vault credentials, changing `host`, `port`, `username`, `network`, or `jumpHosts` requires re-providing credentials (400 otherwise).
- `keyCert`: valid only with `keyId` (400 with `password`/`privateKey`). Omitted with `keyId` defaults to `false`; omitted without `keyId` keeps the existing flag.
- `sudoPassword` / `suPassword`: string sets (no newlines, ≤1,024 chars), `null` clears, omitted keeps; changing AAD-bound fields when set requires re-providing or clearing (dropped if `privilegeEnabled: false`). Target usernames must match `^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`.
- `jumpHosts`: up to 3 existing, unique, non-self machines; mutually exclusive with `network`. Unknown `network` or POSIX regex classes return 400.
- `expectedUpdatedAt` (optimistic lock): pass prior `updatedAt` on edit, `null` on create, or omit to skip; conflicts return 409 `{"error", "code": "conflict", "updatedAt"}`.

Returns `{"ok": true, "created": true|false, "updatedAt": ...}`, plus `credentialsInvalidated: ["db-1"]` if this machine is a jump host whose `host`/`port`/`username`/`network` changed.

### `DELETE /v1/admin/connections/:name`

Returns `{"ok": true}`, or 409 `{"error", "usedBy": ["db-1"]}` if used as a jump host. Removes the machine from all token scopes in the same transaction.

### `POST /v1/admin/test`

Body `{"connection": "web-1", "sysinfo"?: true}`. Handshakes and authenticates only, returning `{"ok": true, "latencyMs": 312, "keyType": "ssh-rsa", "fingerprint": "SHA256:...", "kex": "mlkem768x25519-sha256"}`, where `kex` is the negotiated key exchange. Adds `hostCa` when authenticated via host CA certificate; adds `hop` (`null` for target itself), `host`, `port` on 412/409 through jumps (omitted for out-of-scope jumps on scoped tokens). `sysinfo: true` reads and persists OS/arch (see [security.md](security.md#reading-system-info)) and adds `sysinfo` to the response. Saving a new machine or changing its address/jumps also triggers a background sysinfo read.

### `POST /v1/admin/test-draft`

Tests an unsaved form configuration without writing to D1. Same body as `PUT` (ignoring `expectedUpdatedAt` and privilege fields), plus optional `name` and `existing` (to reuse stored credentials while editing). Same response as `test` plus `route: [{"name", "host", "port"}, ...]`.

### `POST /v1/admin/trust-draft`

Trusts a hop's fingerprint during draft testing. Same body as `test-draft` plus `trust: {"host", "port", "fingerprint", "keyType?"}`. Re-handshakes to verify and saves by `host:port`, returning `{"ok": true, "result": "added"|"exists", "host", "port", "keyType", "fingerprint"}`. Off-route or mismatch returns 400; existing different fingerprint 409; earlier untrusted jump 412 with `hop`.

### `POST /v1/session/close`

Body `{"connection"?: "web-1", "jobs"?: true}` (omitting `connection` closes all sessions in scope), returning `{"ok": true, "closed": ["web-1"], "busy": []}`. Machines with a running background command are left open and listed under `busy`. `jobs: true` stops the running background commands on that machine first, then closes, and adds `stoppedJobs` to the response; admin only (403 for tokens) and requires `connection` (400 otherwise).

## Command execution

### `POST /v1/exec`

Body `{"connection", "command", "directory"?, "timeoutMs"?, "pty"?, "privilege"?, "run"?}` (`timeoutMs` default 30,000, max 3,600,000; `privilege`: `"sudo"` or `"su"`).

Returns `{"ok": true, "exitCode", "signal"?, "timedOut", "abnormal", "truncated", "stdout", "stderr"}` (2 MiB cap per stream). With output retention enabled, output is encrypted to R2 asynchronously after returning (see [Saved command output](#saved-command-output)).

Privilege escalation failures return 403 with `privilegeError` (`wrong_password`, `password_required`, `not_allowed`, `need_tty`, `auth_failed`), timeouts 504, disconnects 502.

## Interactive terminal

### `POST /v1/admin/shell/ticket`

Admin-only. Body `{"connection": "web-1"}` → 30s one-time ticket `{"ticket": "...", "expiresAt": ...}`.

### WebSocket `GET /v1/shell?ticket=<ticket>&cols=<10..500>&rows=<5..200>&lang=<zh|en>`

Build `ws:`/`wss:` from current `location` and set `binaryType = 'arraybuffer'`. `lang=en` translates `error` messages. Reconnecting requires a fresh ticket; invalid/expired tickets fail the handshake.

Client → Server (text JSON):

| Frame | Meaning |
|---|---|
| `{"t":"i","d":"ls\r"}` | Keyboard input (xterm `onData`) |
| `{"t":"b","d":"..."}` | Binary input (xterm `onBinary`, bytes 0–255) |
| `{"t":"r","c":120,"r":40}` | Terminal resize |
| `{"t":"p"}` | Heartbeat, recommended every 25s (90s idle closes connection) |

Server → Client (binary frames are UTF-8 terminal output; text JSON below):

| Frame | Meaning |
|---|---|
| `{"t":"rec","on":true}` | Recording is active (sent before `ready`) |
| `{"t":"rec","on":false,"reason":"truncated"\|"failed"}` | Recording halted mid-session; terminal continues |
| `{"t":"ready"}` | Shell ready; earlier input is buffered |
| `{"t":"error","status":412,"error":"...","fingerprint"?,"keyType"?}` | Error before closing; HTTP codes plus `408` (12h max), `410` (machine edited/deleted), `503`/`500` (audit failure) |
| `{"t":"exit","code":0,"signal":null}` | Remote exited and closed |
| `{"t":"p"}` | Heartbeat reply |

## Host keys and host CAs

**Host keys**

- `GET /v1/admin/known-hosts`: returns `[{host, port, key_type, fingerprint, added_at, added_by}]`.
- `POST /v1/admin/probe`: `{"connection", "keyTypes"?}`, handshakes without credentials, returns `{"ok": true, "host", "port", "keyType", "fingerprint", "kex", "registered": "match"|"none"|"mismatch"}` (untrusted jump returns 412 + `hop`). Without `keyTypes` it negotiates in the order RSA, P-384, P-521, Ed25519, P-256.
- `POST /v1/trust-host`: `{"connection", "fingerprint", "keyType"?}` → `{"ok": true, "result": "added"|"exists", "keyType", "fingerprint"}`; never overwrites (409 on mismatch).
- `POST /v1/admin/known-hosts/delete`: `{"host", "port"?, "keyType"?}` (`port` defaults to 22; omit `keyType` to delete all for host) → `{"ok": true, "deleted": 1}`.

**Host CAs**

- `GET /v1/admin/host-cas`: returns `[{id, name, keyType, publicKey, fingerprint, hosts, comment, addedAt, addedBy}]`.
- `POST /v1/admin/host-cas`: `{"name", "publicKey", "hosts"?}` → 201 CA object. `publicKey` accepts a standard `.pub` line or a known_hosts `@cert-authority patterns type base64` line; `hosts` accepts up to 32 wildcard patterns (`*`, `?`), defaulting to patterns parsed from `@cert-authority` (400 if none). Both sources get the same validation: only letters, digits, `. _ : -`, and wildcards; OpenSSH `!negation` and `[host]:port` forms are not supported and return 400. Supports ed25519, ECDSA, RSA; duplicate name or public key returns 409; logs `host-ca.add` before saving.
- `DELETE /v1/admin/host-cas/:id`: returns `{"ok": true}` (404 if missing) and closes cached sessions/terminals for matching hosts, including running background commands. If some machines could not be closed it also returns `closeIncomplete: true` and `closeFailed` (machine names), and the audit outcome is `ok close-failed=N`; those sessions stay open until they idle out or the terminal closes.

## Key vault

- `GET /v1/admin/keys`: returns `[{id, name, keyType, fingerprint, publicKey, comment, encrypted, createdAt, createdBy, usedBy}]` (never private keys or passphrases).
- `POST /v1/admin/keys`: returns 201 key object (409 duplicate name, 400 parse failure):
  - Generate: `{"name", "generate": true, "algorithm"?, "comment"?}` (`ecdsa-p384` default, plus `ed25519`, `ecdsa-p256/384/521`, `rsa-2048/3072/4096`).
  - Import: `{"name", "privateKey", "passphrase"?, "comment"?}`.
- `DELETE /v1/admin/keys/:id`: returns `{"ok": true}` or 409 `{"error", "usedBy"}` if referenced.
- `POST /v1/admin/keys/:id/install`: `{"connection", "switchAuth"?}` appends the public key to `~/.ssh/authorized_keys` using current credentials, verifies login with the new key, and switches auth when `switchAuth` is true (default), returning `{"ok": true, "installed": "added"|"exists", "verified": true, "switched": true}` (502 without switching if verification fails).

## API tokens

- `GET /v1/admin/tokens`: lists `source: "d1"` (editable/revocable; `lastUsedAt` updated at most once per minute), `source: "secret"` (`API_TOKENS`, read-only, unscoped, null limits), and revoked tokens. Fields: `id, name, prefix, source, createdAt, createdBy, lastUsedAt, revokedAt, connections, commandWhitelist, commandBlacklist, expiresAt, maxUses, useCount` (`connections: null` means all, `[]` means none).
- `POST /v1/admin/tokens`: `{"name", "connections"?, "commandWhitelist"?, "commandBlacklist"?, "expiresAt"?, "maxUses"?}`. `name`: 1–64 chars, no whitespace/control chars/parentheses/slashes/`@`; cannot be `admin` or `system`, start with `oauth:`, or equal the display name of an identity alias (409). `expiresAt`: future ms timestamp ≤3,650 days; `maxUses`: 1–1,000,000 (`null`/omitted = unlimited). Returns 201 with one-time plaintext `token` (`cfs_` + 43 chars) and `useCount: 0`. Unrevoked duplicate names return 409 (including expired unrevoked tokens).
- `PATCH /v1/admin/tokens/:id`: updates any non-empty subset of `connections`, `commandWhitelist`, `commandBlacklist`, `expiresAt`, `maxUses` (cannot rename or pass `useCount`, clear lists with `[]`). Takes effect on next request; 404 missing, 409 revoked, logged as `token.update`. Changing the scope (any of the three lists) stops the token's running background commands and adds `stoppedJobs` and `jobsNotStopped` (machines that could not be reached) to the response.
- `DELETE /v1/admin/tokens/:id`: revokes immediately and stops the token's running background commands → `{"ok": true, "stoppedJobs": 0, "jobsNotStopped": 0}` (`jobsNotStopped` counts machines that could not be reached; when non-zero the audit detail says so).
- `POST /v1/admin/tokens/:id/purge`: deletes a revoked token from the list → `{"ok": true}`, logged as `token.delete`; audit records are kept. 409 if not revoked, 404 if missing.

Scope, expiry, and use caps apply only to `source: "d1"` tokens. Counted operations are all machine actions that log `started`: `exec`, `jobs`, `trust-host`, `upload/prepare`, `download`, `fs/mkdirp`, and MCP `ssh_exec`, `ssh_job_start`, `ssh_read_file`, `ssh_write_file`, `ssh_trust_host`. Listing machines, `whoami`, `fs/stat`, `fs/walk`, `PUT /v1/upload`, `session/close`, `runs`, `jobs/poll`, and `jobs/stop` do not count. Atomic consumption, 403 behavior when exhausted, chunk ownership checks, and anti-probing rules are in [security.md](security.md#token-expiry-and-use-limits).

## OAuth authorizations

Used when a client such as claude.ai connects with OAuth; the flow is in [clients.md](clients.md#claudeai-custom-connectors) and the rules in [security.md](security.md#oauth-authorization). All endpoints below need an admin identity.

The authorization page `GET /oauth/authorize?...` returns the admin UI shell, and the page passes the URL parameters as `request` (camelCase field names, values untouched) for the gateway to validate: `{"clientId", "redirectUri", "responseType", "codeChallenge", "codeChallengeMethod", "state"?, "resource"?, "scope"?}`. A parameter that appears more than once is sent as an array and rejected.

- `POST /v1/admin/oauth/authorize/check`: `{"request"}`. Validates the parameters and fetches the client metadata document; returns `{"client": {"id", "host", "name"}, "redirect": {"uri", "host"}, "resource", "suggestedName", "takenNames"}`. Invalid requests return 400, shown on the page without redirecting back to the client. Read-only, not audited.
- `POST /v1/admin/oauth/authorize`: `{"request", "grant": {"name", "connections", "expiresAt", "commandWhitelist"?, "commandBlacklist"?}}`. `name`: 1–64 chars, no whitespace/control chars/parentheses/slashes/`@` (the audit identity is `oauth:<name>`, so `admin` and `system` are not reserved as they are for tokens). `connections` and `expiresAt` must be stated, with `null` for no limit; omitting either returns 400. Values follow `POST /v1/admin/tokens`, without `maxUses`. Writes the `oauth.authorize` audit entry first, then creates the authorization and returns 201 `{"id", "name", "redirectTo", "codeExpiresAt"}`; the page navigates to `redirectTo` (the redirect URI with a one-time code, `state`, and `iss`). An unrevoked authorization with the same name (expired ones included), or an existing token, `API_TOKENS` name, or identity alias called `oauth:<name>`, returns 409. An older same-name authorization that never connected is replaced.
- `POST /v1/admin/oauth/authorize/deny`: `{"request"}`. Logs `oauth.deny` and returns `{"redirectTo"}` (the redirect URI with `error=access_denied`, `state`, and `iss`).
- `GET /v1/admin/oauth/grants`: lists authorizations, revoked ones included. Fields: `id, name, actor, clientId, clientHost, redirectUri, resource, createdAt, createdBy, activatedAt, expiresAt, lastUsedAt, revokedAt, revokedReason, connections, commandWhitelist, commandBlacklist`. `activatedAt: null` means approved but the client has not exchanged the code yet; `revokedReason` is `admin` (revoked manually) or `code-reuse`, `code-failed`, `refresh-reuse` (revoked automatically, see security.md).
- `DELETE /v1/admin/oauth/grants/:id`: revokes immediately and stops its running background commands; returns `{"ok": true, "stoppedJobs": 0, "jobsNotStopped": 0}` and logs `oauth.revoke`. 404 if missing or already revoked.
- `POST /v1/admin/oauth/grants/:id/purge`: deletes a revoked authorization from the list; returns `{"ok": true}` and logs `oauth.delete`. Audit records are untouched. 409 if not revoked, 404 if missing.

## Audit log

### `GET /v1/admin/audit?limit=100&connection=web-1`

Returns top-level audit rows in descending `id` order (snake_case). `limit`: 1–5,000; `before`: cursor (`id < before`); `offset`: skip after `before`; `count=1` adds `X-Total-Count` (counting up to 1,000 rows, plus `X-Total-More: 1` if more exist). When the count completes, also adds `X-Total-Outcomes: success=169,failure=11,denied=5,running=1` (`denied` covers `error 403` and tasks with denied-only steps, excluded from `failure`).

Filters (combinable via AND; invalid returns 400):

| Param | Description |
|---|---|
| `connection` | Exact machine name (uses `(connection, id)` index) |
| `from` / `to` | Inclusive ms timestamp range, `from <= to` (mapped via `ts` index to `id` bounds with a 10-minute margin) |
| `q` | Case-insensitive ASCII substring (≤200 chars) on `detail`, `actor`, `connection`, plus terminal commands and task steps (returns their parent row) |
| `actor` | Exact identity; base name like `laptop` also matches `laptop/mcp` and `laptop(a@b.com)`, while `laptop/mcp` matches MCP only |
| `action` | Exact match, or prefix match when ending in `.` (e.g. `token.`); includes tasks containing matching steps (≤64 chars, alphanumeric + `. _ -`) |
| `outcome` | `running` (`started`), `failure` (`error*`, `timeout`, `abnormal`, `stopped`, `missing`, `cmd-audit-failed`, tasks with failed/denied steps), `success` (everything else, including any command or terminal exit code: a command that ran to completion is not a failure) |

Only `connection` and `from`/`to` are indexed (to stay within D1's 100k daily write quota); pair keyword or actor searches with a time range or machine on large tables. For live keyword typing without `connection`/`from`/`to`, the UI omits `count=1` and fetches `limit + 1` rows until Enter or the final page.

```json
[
  { "id": 42, "ts": 1764480000000, "actor": "admin", "action": "exec", "connection": "web-1",
    "detail": "mysql -u app -p*** -e 'select 1'", "outcome": "exit=0", "duration_ms": 120, "parent_id": null,
    "exec_output": "saved" },
  { "id": 40, "ts": 1764479000000, "actor": "admin", "action": "shell", "connection": "web-1",
    "detail": "交互式终端 120x40", "outcome": "exit=0 in=812 out=20488 cmds=3", "duration_ms": 492000, "parent_id": null,
    "exec_output": null, "recording": "saved", "command_count": 3,
    "commands": [{ "id": 41, "ts": 1764479010000, "detail": "sudo systemctl restart nginx", "outcome": "cmd" }] },
  { "id": 30, "ts": 1764478000000, "actor": "laptop", "action": "run", "connection": "web-1",
    "detail": "升级 nginx", "outcome": "steps=2 failed=0 denied=0 nonzero=1", "duration_ms": 61000, "parent_id": null,
    "exec_output": null, "command_count": 2, "run": { "steps": 2, "failed": 0, "denied": 0, "nonzero": 1, "last_ts": 1764478050000 },
    "commands": [
      { "id": 31, "ts": 1764478001000, "action": "exec", "detail": "nginx -t", "outcome": "exit=1", "duration_ms": 80, "exec_output": "saved" },
      { "id": 33, "ts": 1764478050000, "action": "exec", "detail": "apt-get install -y nginx", "outcome": "exit=0", "duration_ms": 9000, "exec_output": "truncated" }
    ] }
]
```

Extra row fields:

- `exec_output` (only on `exec`; written async so it appears shortly after completion): `null`, `saved`, `truncated` (over 256 KiB, head/tail only), `empty`, `failed`, `expired` (computed live from retention and prune watermark).
- `recording` (only on recorded `shell` rows): `recording` (in progress or interrupted by restart), `saved`, `truncated` (over 8 MiB), `failed`, `expired`.
- `shell` includes up to 200 ascending `commands` and `command_count` (`outcome`: `cmd`, `cmd-screen`, `cmd-keys`, `hidden`).
- `run` (tasks) has `outcome` `started` while active, or `steps=N failed=N denied=N nonzero=N` (with ` idle`/` expired` suffix if auto-closed; overdue tasks settle on list). `failed` counts only gateway-level failures (connection, auth, host key, timeout, abnormal close, stopped job, gateway error); denied steps go in `denied`, and commands that finished with a non-zero exit code go in `nonzero` and are not failures. Older summaries have no `nonzero` and counted non-zero exits as `failed`. Each run also has live `run` counts and up to 200 `commands` (`command_count` includes upload completion entries, `run.steps` excludes them).

### `GET /v1/admin/audit?parent=40&limit=5000&after=0`

Returns ascending terminal child commands (`action: "shell.cmd"`) or all steps of a task. Pass the last row's `id` in `after` to paginate.

Common `action` values: `exec`, `shell`, `run`, `read-file`, `write-file`, `upload.prepare`, `upload`, `download`, `mkdirp`, `walk`, `test`, `probe`, `trust-host`, `session.close`, `conn.create|update|delete`, `key.create|delete|install`, `token.create|update|revoke|delete`, `oauth.authorize|deny|connect|revoke|delete`, `known-hosts.delete`, `host-ca.add|delete`, `settings.update`, `vpc.update`, `audit.export`, `audit.prune` (`actor: "system"`), `audit.archive.download`, `exec.output.view` (older versions only), `exec.output.prune` (`system`), `exec.output.purge`, `recording.view`, `recording.prune` (`system`).

### Saved command output

#### `GET /v1/admin/audit/exec-output?id=42`

Fetches saved output for a standalone `exec` row (admin-only, `Cache-Control: no-store`). Not audited; decrypts and decompresses in a DO:

```json
{
  "id": 42, "exitCode": 0, "signal": null, "timedOut": false, "abnormal": false,
  "captureTruncated": false, "truncated": true,
  "stdout": { "text": "head...", "tail": "...tail", "bytes": 812345, "omitted": 400000 },
  "stderr": { "text": "", "tail": "", "bytes": 0, "omitted": 0 }
}
```

`text` holds the start (or full output when `omitted` is 0), `tail` the end, `bytes` original UTF-8 length, `omitted` skipped bytes; `truncated` flags the 256 KiB storage cap, `captureTruncated` flags the 2 MiB exec cap. Invalid `id` returns 400; missing/non-exec/unsaved/expired/no-bucket/missing-object returns 404; decryption errors return 500.

#### `GET /v1/admin/audit/run-output?run=77&id=78`

Fetches saved output for an `exec` step inside a task (admin-only, `Cache-Control: no-store`). Same response and errors without logging per-step view records; rejects standalone `exec` rows. Used by task details and task replay.

#### `POST /v1/admin/exec-output/purge`

Deletes all saved command output and terminal recordings up to now (admin-only; 400 without `ARCHIVE`). Logs `exec.output.purge` first (503 fail-closed), deletes under `exec/` and `rec/` with the same timestamp, updates `execOutputLastPrune` and `recordingLastPrune`, and returns 502 if either side fails.

Returns `{"deleted": 120, "more": false, "recordingsDeleted": 3, "recordingsMore": false, "settings": {...}}` (up to 20,000 objects per side per call; call again if `more` or `recordingsMore` is true).

### Terminal recordings

Admin-only, fetched in two steps (format and encryption in [security.md](security.md#terminal-recordings)):

#### `GET /v1/admin/audit/recording?id=40`

Returns metadata and a viewing ticket (`Cache-Control: no-store`). Invalid `id` 400; missing/non-shell/unrecorded/expired/no-bucket/zero-chunk failed returns 404 without auditing. Otherwise logs `recording.view` (503 fail-closed) and lists chunks (404 + `missing` if gone):

```json
{
  "id": 40, "connection": "web-1", "ts": 1764479000000, "status": "saved",
  "chunks": 7, "bytes": 183245,
  "ticket": "<viewing ticket>", "ticketExpiresAt": 1764479600000
}
```

`chunks` is the count of contiguous chunks starting at 0; `bytes` is total encrypted size; `ticket` is valid for 10 minutes for this row and caller only.

#### `GET /v1/admin/audit/recording/chunk?id=40&seq=0&ticket=<viewing ticket>`

Fetches chunk `seq` (0-based), not audited. Invalid, expired, or mismatched ticket returns 403; rechecks row and retention on every call (404 if expired); decryption errors return 500. Returns decrypted raw gzip bytes (`Content-Type: application/gzip`, `Cache-Control: no-store`, no `Content-Encoding`) for browser `DecompressionStream('gzip')`.

Decompressed payload is asciicast v3-style NDJSON: chunk 0 starts with `{"version":3,"term":{"cols":80,"rows":24,"type":"xterm-256color"},"timestamp":<Unix sec>}`, followed by `[deltaSec, code, data]` lines (deltas continue across chunks):

| Code | Data |
|---|---|
| `o` | UTF-8 output text (bad bytes replaced with U+FFFD) |
| `r` | Resize, e.g. `"120x40"` |
| `x` | Exit code or signal name (empty string on abrupt disconnect), at most one at the end |
| `m` | Marker, `"truncated"` when stopped due to cap |

### Export

The UI paginates with `before` (1,000 rows/page, `X-CFSSH-Lang: zh` for raw Chinese, plus `parent` + `after` for long terminal sessions) and builds CSV (UTF-8 BOM, formula-safe) or JSON Lines locally (capped at 100,000 rows):

- `POST /v1/admin/audit/export`: body `{"format": "csv"|"jsonl", ...filters}`, logs `audit.export` (`started`, 503 fail-closed), returns 201 `{"id", "before"}` as the snapshot cursor.
- `POST /v1/admin/audit/export/finish`: body `{"id", "rows", "status": "done"|"truncated"|"cancelled"|"failed"}`, fills outcome and duration; matches only the same caller's `started` record (else 404).

### Archives (R2)

Admin-only:

- `GET /v1/admin/audit/archives?cursor=&limit=50`: lists `.jsonl.gz` archives under `audit/` newest-first (`limit` 1–1,000, `cursor` = previous last key) → `{"enabled": true, "items": [{"key", "size", "uploaded", "rows", "minId", "maxId", "minTs", "maxTs"}], "cursor": "..." | null}` (or `{"enabled": false, "items": []}` without `ARCHIVE`; existing files remain downloadable after disabling archiving). Custom R2 metadata holds `rows`, `minId`, `maxId`, `minTs`, `maxTs`, and uncompressed `sha256`.
- `GET /v1/admin/audit/archives/download?key=...`: validates key (`audit/` prefix, `.jsonl.gz` suffix, no `..`, ≤256 chars; 400 invalid, 404 missing/no-bucket), logs `audit.archive.download` (503 fail-closed), and streams `application/gzip`.

## Settings and scheduled job

### `GET /v1/admin/settings`

```json
{
  "auditRetentionDays": 90,
  "auditLastPrune": { "at": 1764529200000, "cutoff": 1756753200000, "deleted": 12, "more": false, "archived": 12, "objects": 1 },
  "auditPruneMax": 5000,
  "archiveBucket": true,
  "auditArchive": true, "auditArchiveEnabled": true,
  "execOutput": false, "execOutputEnabled": false,
  "execOutputRetentionDays": 30, "execOutputEffectiveDays": 30, "execOutputMaxBytes": 262144,
  "execOutputLastPrune": null,
  "recording": false, "recordingEnabled": false, "recordingMaxBytes": 8388608,
  "recordingLastPrune": null,
  "actorAliases": [{ "identity": "alice@example.com", "name": "Alice" }],
  "updatedAt": 1764480000000, "updatedBy": "admin"
}
```

`actorAliases` holds identity aliases (sorted by `identity`) mapping Access emails or `.access` service token IDs to display names. Display only; audit logs, filters, exports, and other endpoints keep the original identity.

`auditRetentionDays: null` keeps logs forever; `archiveBucket` reports whether `ARCHIVE` is bound; `*Enabled` equals `archiveBucket && toggle`; `execOutputEffectiveDays` is `min(execOutputRetentionDays, auditRetentionDays)`; `execOutputLastPrune` and `recordingLastPrune` hold `{at, cutoff, deleted, more, through, error?}` (recordings add `objects`, with `deleted` counting sessions) where `through` drives live `expired` status; `updatedAt`/`updatedBy` track the last audit retention update.

### `PATCH /v1/admin/settings`

Accepts any non-empty subset and returns updated settings, logging one `settings.update` per changed field:

| Field | Value |
|---|---|
| `auditRetentionDays` | integer 1–3,650, or `null` (forever) |
| `auditArchive` | boolean (`false` deletes directly on prune) |
| `execOutput` | boolean |
| `execOutputRetentionDays` | integer 1–3,650 (shared with terminal recordings) |
| `recording` | boolean (applies to newly opened terminals only) |
| `actorAliases` | full-replacement array, up to 100 entries: `identity` is an email or `.access` service token ID (≤128 chars, lowercase, unique); `name` is 1–32 chars with no parentheses, slashes, or invisible characters; it cannot be `admin` or `system`, cannot start with `oauth:`, cannot look like an email or service token ID, and a new or renamed one cannot equal a token name (409, case-insensitive); several identities may share one display name. Each add/remove/rename logs one `settings.update` (combined into one entry if >10 changes) |

Unknown fields, empty bodies, invalid types, or enabling any R2 toggle without `ARCHIVE` return 400 (disabling is always allowed). The request body is capped at 32 KiB.

### Scheduled job

`wrangler.jsonc` triggers daily at 19:00 UTC (03:00 Beijing time), using one cutoff timestamp in order: prune expired command outputs (up to 20,000, `exec.output.prune`) → prune expired terminal recordings (up to 20,000 objects, `recording.prune`) → prune expired audit rows and terminal child commands (up to 5,000 rows; archived via `AuditArchiver` DO first when enabled, `audit.prune`). Features never enabled are skipped; disabled features still prune previously saved data. The same run also clears expired OAuth tokens, authorization codes more than a day past expiry, and authorizations approved over a day ago that never connected (not audited); revoked authorizations stay until an admin deletes them.

## VPC network bindings

Security details in [security.md](security.md#configuring-network-bindings-in-the-admin-page); setup in [deploy.md](deploy.md#configure-network-bindings-in-the-admin-page-optional).

### `GET /v1/admin/vpc`

Admin-only (403 for API tokens):

```json
{
  "editable": true, "blocked": null,
  "bindings": [
    { "name": "VPC", "target": "cf1:network", "machines": ["db-ro"], "live": true },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6", "machines": [], "live": false }
  ],
  "saved": [
    { "name": "VPC", "target": "cf1:network" },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6" }
  ],
  "drift": false,
  "snippet": "\"vpc_networks\": [...]",
  "readError": null,
  "lastApplied": { "at": 1764560000000, "by": "admin(a@b.com)", "versionId": "...", "fromVersionId": "..." }
}
```

- `editable` is `blocked === null`. `blocked` reports the first failing gate: `no-access`, `no-access-user` (JWT lacks `email`, e.g. service token), `not-admin`, `no-api-token` (missing `CF_API_TOKEN` or `CF_ACCOUNT_ID`), or `read-failed` (details in `readError`).
- `bindings` is sorted by name: authoritative from Cloudflare API when editable, or env binding names with `target: null` when blocked. `target` is lowercase `cf1:network`, `cf1:vnet:<uuid>`, or tunnel UUID; `machines` lists direct machines (excluding jump downstream); `live` flags whether this running version already has the binding.
- `saved` is the last list applied from the UI; `drift` flags a mismatch between `saved` and live bindings (e.g. overwritten by `wrangler deploy`); `snippet` is the ready-to-paste `wrangler.jsonc` block; `lastApplied` records new/previous version IDs (`fromVersionId` for rollback).

### `PUT /v1/admin/vpc`

Same-origin admin UI requests only (`X-CFSSH-Web: 1`). Replaces all managed VPC bindings and requires the previously read `bindings` as `base` ("Reapply" sends `saved` as `bindings` and current `bindings` as `base`):

```json
{
  "bindings": [{ "name": "VPC", "target": "cf1:network" }],
  "base": [{ "name": "VPC", "target": "cf1:network" }]
}
```

`name` must be `VPC` or `VPC_[A-Z0-9_]+` (unique, up to 20, cannot rename); `target` accepts `cf1:network`, `cf1:vnet:<uuid>`, or tunnel UUID (normalized to lowercase); empty array removes all VPC bindings. Extra fields in items are ignored; `base` comparison ignores order and case.

Responses:

| Case | Response |
|---|---|
| Gate failed / not same-origin admin UI | `403` (includes `blocked` on gate failure), logs failed `vpc.update` |
| Invalid body or missing `base` | `400` |
| Missing `version_metadata` or `CF_SCRIPT_NAME` mismatch | `409`, nothing changed |
| Reading deployments or bindings failed | `502`, logs failed `vpc.update` |
| Live bindings differ from `base` | `409` `{"error", "stale": true}`; refresh before retrying |
| Name collides with another binding type | `409` |
| Removed network still used by machines | `409` `{"error", "inUse": [{"name", "machines"}]}` |
| Audit `started` write failed | `503`, PATCH not sent |
| Cloudflare 4xx refusal (incl. 10214/10215 undeployed/gradual rollout) | `502`, no retry, logs failure |
| PATCH lost/5xx, re-read shows unchanged | `502`, logs failure |
| PATCH lost/5xx, re-read also failed | `504` `{"error", "unknown": true}`; prompt refresh, do not retry |
| Bindings applied, failed to save settings | `500`, audit still `ok … settings-not-saved` |
| Success (including confirmed via re-read) | `200`, same shape as `GET` (`live` is usually `false` right after saving) |

Audit `vpc.update` records before → after bindings in `detail`; successful `outcome` starts with `ok` plus optional `version=<id>`, `from=<id>`, `rechecked`, `settings-not-saved`. Calls go to `api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/workers/scripts/{script}` in order: `GET /deployments` → `GET /settings` → `PATCH /settings` (`multipart/form-data`, non-VPC bindings passed as `{"type":"inherit","name":"…"}`, single attempt) → `GET /deployments` (re-checking `GET /settings` first if PATCH outcome was uncertain).
