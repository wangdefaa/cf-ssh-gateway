# Admin API and terminal protocol

[中文](../web-ui-api.md) | English

The admin web page (`public/`) talks to the Worker over same-origin HTTP APIs and WebSocket. For client APIs, see [clients.md](clients.md).

## Conventions

Admin requests carry `Authorization: Bearer <admin token>` and `X-CFSSH-Web: 1`, and `content-type: application/json` when there is a body. The front end keeps the admin token in `sessionStorage` (`cfssh.adminToken`).

When the UI is in English, requests also carry `X-CFSSH-Lang: en`. The gateway then translates `error` in failed responses, `outcome` and `detail` in the audit list (the `detail` of terminal command entries is user input and stays as typed), and `outcome` in overview `recentFailures` into English. The database still stores Chinese. Without this header the responses are in Chinese; the CLI and MCP never send it.

When Access single sign-on is on (`ACCESS_TEAM_DOMAIN`, `ACCESS_AUD` and `ACCESS_ADMIN_EMAILS` all set), the page first calls `GET /v1/whoami` without a token at startup. If the email matches an admin, it returns `sso: true`, later same-origin requests need no `Authorization`, and sign-out goes to `/cdn-cgi/access/logout`.

Timestamps are Unix time in milliseconds. Connection names in paths need `encodeURIComponent`. Success returns JSON (200 / 201). Failure returns `{"error": "...", ...}`:

| Status | Meaning |
|---|---|
| `400` | Invalid parameter or regex; a bound address changed without re-entering credentials |
| `401` | Invalid or revoked token (`token 无效`), expired token (`token 已过期`), or the Access email is not on the admin list |
| `403` | Not permitted; refused by command policy or token scope; privilege escalation failed; the token has used up its uses (`token 的使用次数已用完`) |
| `404` | Resource does not exist |
| `409` | Duplicate name, host key mismatch, resource still referenced, optimistic lock conflict, a VPC network to be removed is still used by machines |
| `412` | Host key not registered; includes `fingerprint` and `keyType` (through jump hosts, also `hop`, `host`, `port`) |
| `502` / `504` | SSH connection or authentication failed, or timed out; a Cloudflare API call failed (when changing VPC network bindings) |
| `503` | Writing the audit log or the token use count failed; the operation was refused |

## Identity

### `GET /v1/whoami`

Returns `{"name": "admin", "admin": true, "sso": false, "version": "0.4.0"}`. With no token and a non-admin Access identity, it returns 401.

Tokens issued on the web page get three more fields: `expiresAt` (millisecond timestamp, `null` means never), `maxUses` (`null` means unlimited) and `useCount` (uses so far). The admin token, static tokens in `API_TOKENS` and SSO admins do not return these fields. A token that has used up its uses can still call whoami and list machines, so the caller can see why. An expired token always gets 401.

## Overview

### `GET /v1/admin/overview?range=24h|7d|30d`

Read-only; does not write an audit entry. `range` defaults to `7d` if omitted or unrecognized. `24h` uses 24 hourly buckets and `7d` / `30d` use 7 / 30 UTC-aligned daily buckets, with the last bucket containing `now`.

```json
{
  "range": "7d",
  "from": 1764028800000,
  "now": 1764595200000,
  "bucketMs": 86400000,
  "machines": { "total": 4 },
  "tokens": { "active": 3, "expiringSoon": 1, "nearLimit": 1, "exhausted": 0, "expired": 0, "revoked": 1 },
  "activity": [{ "t": 1764028800000, "ok": 42, "fail": 2, "running": 0 }],
  "totals": { "ok": 308, "fail": 12, "running": 0 },
  "topMachines": [{ "name": "web-1", "count": 120, "fail": 3 }],
  "topActors": [{ "name": "laptop", "count": 180, "fail": 4 }],
  "topActions": [{ "action": "exec", "count": 210 }],
  "recentFailures": [
    { "id": 98, "ts": 1764594000000, "actor": "laptop/mcp", "action": "exec", "connection": "web-1", "outcome": "error 403: Command matched the denylist; execution denied" }
  ],
  "retention": { "days": 90, "lastPrune": null }
}
```

- Audit metrics include top-level entries (`parent_id IS NULL`, excluding terminal child commands) within the window (`ts >= from`), bounded by an `id` lower bound via `audit_ts` and scanned via `audit_top`. Activity and the three rankings share this single scan. Outcome grouping uses the same rules as the Audit page.
- Windows are aligned to whole UTC hours and days, unlike the Audit page's "last 7 days", which rolls back from now. When the web UI links from the overview to the Audit page, it uses a custom range starting at `from`, so both pages count the same entries.
- `tokens.active` includes static tokens from `API_TOKENS`. `expiringSoon` counts active tokens expiring within 7 days; `nearLimit` counts active limited tokens at 80%+ usage that are not exhausted yet.
- `topMachines` (excluding empty `connection`), `topActors` (merging `name/mcp`, `name(email)`, and `name(email)/mcp`), and `topActions` return up to 5 entries each. `recentFailures` returns up to 10 recent failures without `detail`, with `outcome` capped at 200 characters.

## Machines

### `GET /v1/admin/connections`

Returns an array of all machine configs (never any plaintext password or private key):

```json
[
  {
    "name": "web-1", "group": "prod", "tags": ["web", "cn"],
    "host": "10.0.0.5", "port": 22, "username": "deploy",
    "authType": "password", "keyId": null, "keyName": null, "pty": null,
    "commandWhitelist": [], "commandBlacklist": ["^rm\\s"],
    "jumpHosts": ["bastion"], "usedAsJumpBy": [], "network": null,
    "privilegeEnabled": true, "sudoUser": null, "suUser": "oracle",
    "hasSudoPassword": false, "hasSuPassword": true, "updatedAt": 1764480000000
  }
]
```

`authType` is `"password"` or `"key"` (a non-null `keyId` means it references the key vault). When `pty` is `null`, no PTY is allocated by default. When `sudoUser` / `suUser` is `null`, it means `root`. `network` is the Workers VPC network the machine connects through; `null` means directly over the internet.

### `GET /v1/admin/networks`

Returns the configured Workers VPC networks, `{"networks": ["VPC_HOME"]}`: the names of the `vpc_networks` bindings currently in effect (they start with `VPC`; written in `wrangler.jsonc` or [configured in the admin page](#vpc-network-bindings)). Empty when none are configured. See [deploy.md](deploy.md#private-machines-workers-vpc) for setup.

### `PUT /v1/admin/connections/:name`

Create a machine or replace it entirely (fields not sent are overwritten with defaults, except credentials). The connection name cannot be changed.

The body has `host`, `port`, `username`, and optionally `group`, `tags`, `pty`, `commandWhitelist`, `commandBlacklist`, `jumpHosts`, `network`, `privilegeEnabled`, `sudoUser`, `suUser`, `sudoPassword`, `suPassword`, `expectedUpdatedAt`, plus one of three credential forms:

- `password`, `privateKey` (may carry `passphrase`; PEM / OpenSSH format) or `keyId`. When editing, if you send none of them, the existing credentials stay. If the existing credentials are not from the key vault, changing `host` / `port` / `username` / `network` / `jumpHosts` requires new credentials, or the call returns 400.
- `sudoPassword` / `suPassword`: send a string to set it (no newlines, max 1024), send `null` to clear it, omit it to keep it. If you change the bound fields above and a privilege escalation password is stored, you must re-enter or clear it. If you also set `privilegeEnabled: false`, it is simply discarded. `sudoUser` / `suUser` must match `^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`.
- `jumpHosts` holds at most 3 machines, with no duplicates, not including the machine itself, and all must already exist. Regex lists are parsed as JS; one with a POSIX character class such as `[[:space:]]` returns 400.
- `network`: `null` or omitted means a direct connection over the internet. A binding name (such as `"VPC_HOME"`) connects through that Workers VPC network; an unknown binding returns 400. It cannot be set together with `jumpHosts`: with jump hosts, the first jump host decides which network the first hop uses.
- `expectedUpdatedAt` (optional optimistic lock): when editing, send the original `updatedAt`; when creating, send `null`; if omitted, nothing is checked. A conflict returns 409 `{"error": "...", "code": "conflict", "updatedAt": <current value or null>}`.

Returns `{"ok": true, "created": true|false, "updatedAt": 1764480000001}`. If the machine is another machine's jump host and `host` / `port` / `username` / `network` changed, it also returns `credentialsInvalidated: ["db-1"]`.

### `DELETE /v1/admin/connections/:name`

Returns `{"ok": true}`. If other machines still use it as a jump host, it returns 409 `{"error": "...", "usedBy": ["db-1"]}`. In the same transaction, the machine is removed from every token's `connections`.

### `POST /v1/admin/test`

Request `{"connection": "web-1"}`. It performs only the handshake and authentication, and returns `{"ok": true, "latencyMs": 312, "keyType": "ssh-ed25519", "fingerprint": "SHA256:..."}`. On 412 / 409 through jump hosts, it also carries `hop` (`null` for the target machine itself), `host` and `port`. A scoped token that hits a jump host outside its scope does not get these fields.

### `POST /v1/admin/test-draft`

Test before saving: tries a connection from the form config without writing to the database. The body is the same as `PUT` (`expectedUpdatedAt` and the privilege escalation fields are ignored), plus optional `name` (for messages) and `existing` (keep the original credentials while editing; if the machine does not use the key vault, a changed address still needs new credentials). Returns the same as `test`, and on success also `route: [{"name", "host", "port"}, ...]`.

### `POST /v1/admin/trust-draft`

Used with `test-draft` to register the fingerprint of one hop. The body is the same as `test-draft`, plus `trust: {"host", "port", "fingerprint", "keyType?"}` (`host` / `port` must be on the route). After a fresh handshake matches, it registers by `host:port` and returns `{"ok": true, "result": "added"|"exists", "host", "port", "keyType", "fingerprint"}`. It returns 400 if the hop is not on the route or the fingerprint does not match, 409 if a different fingerprint already exists, and 412 (with `hop`) if an earlier jump host is not registered.

### `POST /v1/session/close`

Request `{"connection": "web-1"}` (omit it to close all; a scoped token closes only those in scope). Returns `{"ok": true, "closed": ["web-1"]}`.

## Command execution

### `POST /v1/exec`

Request `{"connection": "web-1", "command": "uptime", "directory"?, "timeoutMs"?, "pty"?, "privilege"?}` (`timeoutMs` defaults to 30000, max 3600000; `privilege` is `"sudo"` / `"su"`).

Returns `{"ok": true, "exitCode": 0, "signal"?, "timedOut": false, "abnormal": false, "truncated": false, "stdout": "...", "stderr": "..."}` (each output stream is capped at 2 MiB).

After command output retention is turned on in Settings, the gateway encrypts the output and saves it to R2 after returning. The request and response do not change, and a failed save does not affect the call. See [Saved command output](#saved-command-output) below.

Privilege escalation needs `privilegeEnabled` on the machine. If it fails, the call returns 403 with `privilegeError` (`wrong_password`, `password_required`, `not_allowed`, `need_tty`, `auth_failed`); a timeout returns 504 and a dropped connection 502. For how it works, see [security.md](security.md#privilege-escalation).

## Interactive terminal

### `POST /v1/admin/shell/ticket`

Admin only. Request `{"connection": "web-1"}`. Returns a one-time ticket valid for 30 seconds: `{"ticket": "...", "expiresAt": 1764480030000}`.

### WebSocket `GET /v1/shell?ticket=<ticket>&cols=<10..500>&rows=<5..200>&lang=<zh|en>`

Build the address from the current `location` with `ws:` / `wss:`, and set `binaryType` to `'arraybuffer'`. A WebSocket cannot carry request headers, so the UI language goes in the `lang` parameter; with `lang=en`, `error` messages are in English. Request a new ticket for every reconnect. An invalid or expired ticket is rejected at the handshake.

Client → server (text JSON):

| Frame | Description |
|---|---|
| `{"t":"i","d":"ls\r"}` | Keyboard input (xterm `onData`) |
| `{"t":"b","d":"..."}` | Binary input (xterm `onBinary`, each character 0–255) |
| `{"t":"r","c":120,"r":40}` | Terminal size changed |
| `{"t":"p"}` | Heartbeat. Send one every 25 seconds (the connection drops after 90 seconds of silence) |

Server → client: binary frames are UTF-8 terminal output; text JSON frames are:

| Frame | Description |
|---|---|
| `{"t":"rec","on":true}` | This terminal is being recorded (sent before `ready` when terminal recording is on in Settings) |
| `{"t":"rec","on":false,"reason":"truncated"}` | Recording stopped midway: `truncated` means the limit was reached, `failed` means a write failed. The terminal keeps working |
| `{"t":"ready"}` | The shell is ready. Earlier input is buffered |
| `{"t":"error","status":412,"error":"...","fingerprint"?, "keyType"?}` | An error, followed by a disconnect. `status` follows HTTP, plus `408` for the 12-hour limit, `410` for a machine that was changed or deleted, and `503`/`500` for audit failure |
| `{"t":"exit","code":0,"signal":null}` | The remote side exited and disconnected |
| `{"t":"p"}` | Heartbeat reply |

## Host keys

- `GET /v1/admin/known-hosts`: returns an array with underscore field names, `[{host, port, key_type, fingerprint, added_at, added_by}]`.
- `POST /v1/admin/probe`: request `{"connection": "web-1", "keyTypes"?}`. It does only the handshake and sends no credentials. Returns `{"ok": true, "host", "port", "keyType", "fingerprint", "registered": "match"|"none"|"mismatch"}` (an earlier jump host without a fingerprint returns 412 + `hop`).
- `POST /v1/trust-host`: request `{"connection", "fingerprint", "keyType"?}`. Returns `{"ok": true, "result": "added"|"exists", "keyType", "fingerprint"}`. The fingerprint must equal the one from a fresh handshake, and an existing record is not overwritten (a mismatch returns 409).
- `POST /v1/admin/known-hosts/delete`: request `{"host", "port"?, "keyType"?}` (`port` defaults to 22; without `keyType`, all records for that host are deleted). Returns `{"ok": true, "deleted": 1}`.

## Key vault

- `GET /v1/admin/keys`: returns `[{id, name, keyType, fingerprint, publicKey, comment, encrypted, createdAt, createdBy, usedBy}]`. It never returns private keys or passphrases.
- `POST /v1/admin/keys`: returns 201 with the key object (409 for a duplicate name, 400 if parsing fails). Pick one of two forms:
  - Generate: `{"name", "generate": true, "algorithm"?, "comment"?}`. `algorithm` defaults to `ed25519`; `ecdsa-p256/384/521` and `rsa-2048/3072/4096` are supported.
  - Import: `{"name", "privateKey", "passphrase"?, "comment"?}`.
- `DELETE /v1/admin/keys/:id`: returns `{"ok": true}`. If the key is still referenced, it returns 409 `{"error": "...", "usedBy": ["web-1"]}`.
- `POST /v1/admin/keys/:id/install`: uses the machine's existing credentials to append the public key to `~/.ssh/authorized_keys`, then signs in with the new key to verify it. If `switchAuth` is true (the default), the auth method is switched. Request `{"connection", "switchAuth"?}`. Returns `{"ok": true, "installed": "added"|"exists", "verified": true, "switched": true}`. If the write succeeds but verifying the new key fails, it returns 502 `{"error", "installed"}` and does not switch.

## API tokens

- `GET /v1/admin/tokens`: lists `source: "d1"` tokens (scope can change, can be revoked; `lastUsedAt` updates at most once a minute), `source: "secret"` tokens (from `API_TOKENS`; read-only, no scope limits) and revoked records (names can be reused). Fields: `id, name, prefix, source, createdAt, createdBy, lastUsedAt, revokedAt, connections, commandWhitelist, commandBlacklist, expiresAt, maxUses, useCount`. In `connections`, `null` means all and `[]` means none. `expiresAt: null` means never expires and `maxUses: null` means unlimited. All three are `null` for `secret` tokens.
- `POST /v1/admin/tokens`: request `{"name", "connections"?, "commandWhitelist"?, "commandBlacklist"?, "expiresAt"?, "maxUses"?}` (only `name` is required: 1–64 characters, no whitespace, control characters or brackets; lists cannot be `null` and cannot contain newlines). `expiresAt` is a millisecond timestamp in the future, at most 3650 days away. `maxUses` is an integer from 1 to 1000000. Leaving them out or sending `null` means no limit; invalid values return 400. Returns 201 with the one-time plaintext `token` (`cfs_` + 43 characters) plus `expiresAt`, `maxUses` and `useCount: 0`. A duplicate name returns 409. If the token holding the name has expired but is not revoked, the error says to revoke it first (name uniqueness only looks at revocation).
- `PATCH /v1/admin/tokens/:id`: updates any non-empty subset of `connections` / `commandWhitelist` / `commandBlacklist` / `expiresAt` / `maxUses` (`name` cannot change; send `[]` to clear a list). It takes effect on the next request. `expiresAt` and `maxUses` follow the same rules as issuing; `null` removes the limit. An expired token can be extended, and the limit can be lowered below the current count (the token is then used up). The use count cannot be changed (sending `useCount` returns 400). A missing token returns 404, a revoked one 409. Changes are audited as `token.update`, with `detail` saying what changed.
- `DELETE /v1/admin/tokens/:id`: revokes immediately and returns `{"ok": true}`.

Expiry and use limits also apply only to `source: "d1"` tokens. What counts as a use: every operation that writes an audit `started` entry first counts once, namely `exec`, `trust-host`, `upload/prepare`, `download`, `fs/mkdirp`, and the MCP tools `ssh_exec`, `ssh_read_file`, `ssh_write_file` and `ssh_trust_host`. Listing machines, `whoami`, `fs/stat`, `fs/walk`, chunked `PUT /v1/upload` and `session/close` do not count. The use is taken atomically by a conditional `UPDATE` before the audit entry is written, and it is not refunded when the operation is refused by policy or fails. See [security.md](security.md#token-expiry-and-use-limits).

Once the uses run out, `fs/stat` and `fs/walk` also return 403 `token 的使用次数已用完`; `session/close` still works. For every identity except admins, chunked `PUT /v1/upload` accepts only uploads that token prepared itself. If a chunk does not match, it gets 403 when the uses are exhausted, or 409 (`expectedOffset: 0`) otherwise, so the client prepares again, which counts again for a limited token. An upload prepared with the last use can still finish after the uses run out. After a gateway restart, resuming also needs a new prepare.

Scope limits only `source: "d1"` tokens, and the server decides it entirely from the auth result. `GET /v1/connections` and MCP `ssh_list_connections` return only machines in scope. Every other API that acts on a machine name returns 403 for a machine that is out of scope or does not exist (to prevent probing). Machine and token command lists apply together (AND), and if either side has an allowlist, the file API is disabled. When a machine is deleted, it is removed from each token's `connections` automatically (an emptied list becomes `[]`). Refused requests are audited as usual (except `/v1/fs/stat`).

## Audit log

### `GET /v1/admin/audit?limit=100&connection=web-1`

Returns an array of top-level entries (underscore field names, newest `id` first). `limit` ranges from 1 to 5000. `before` pages by cursor with `id < before`. `offset` skips pages after `before`. `count=1` returns `X-Total-Count` in the response headers (it counts at most 1000 entries further on, and adds `X-Total-More: 1` if there are more). The count follows the filters. When the count is complete (no `X-Total-More`), it also returns `X-Total-Outcomes: success=169,failure=11,denied=5,running=1`: the counted entries split by result. `denied` is entries with `error 403` and is not counted in `failure`. The split is computed in the same scan as the count and reads no extra rows.

Filters (they can be combined; all must match):

| Parameter | Meaning |
|---|---|
| `connection` | Machine name, exact match |
| `q` | Keyword, up to 200 characters. Substring match in `detail`, `actor` and `connection`, ignoring ASCII case; `%`, `_` and `\` are plain characters. It also matches commands typed in terminals: a matching child entry returns the `shell` session it belongs to |
| `actor` | Identity name, exact match. MCP calls are recorded as `name/mcp` and calls through Access as `name(email)`, and these forms count together: `actor=laptop` also returns `laptop/mcp` and `laptop(a@b.com)`. For MCP calls only, use `actor=laptop/mcp` |
| `action` | Exact match. A trailing dot is a prefix: `token.` matches `token` and every `token.xxx`, and `upload.` matches `upload` and `upload.prepare`. Letters, digits and `. _ -` only, up to 64 characters |
| `from` / `to` | Millisecond timestamps; `ts` must fall in this range (both ends included), and `from` cannot be later than `to` |
| `outcome` | `success`, `failure` or `running`, as in the table below |

How results are grouped:

| `outcome` parameter | Entry `outcome` |
|---|---|
| `running` | `started`: not finished yet, or the gateway failed before it could record the result |
| `failure` | Starts with `error` (refused, connection or authentication failure, gateway error, interrupted export); `timeout`, `abnormal`; `missing` (the thing to delete did not exist); a command's `exit=N` with a non-zero code; a terminal entry with `cmd-audit-failed` |
| `success` | Everything else: `exit=0`, `ok`, `added`, `exists`, `created`, `offset=N`, `started size=N` (download started), `deleted=N`, any exit code of a terminal session (shown as a neutral exit N in the list; Ctrl-C exits with 130), terminals disconnected, and so on |

Filters that use an index:
- Time range: the `ts` index finds one entry before `from` and one after `to`, and these become an `id` range, so only entries in that period are scanned.
- Machine: uses the `(connection, id)` index.

Keyword, identity, action and result have no index; they are checked row by row inside the range set above. Without a time range or a machine, that means scanning the whole table: it stops once a page is full, but scans to the end when fewer entries than a page match or when counting. D1 charges read quota by rows scanned (5 million rows a day on the free plan), so on a large table combine them with a time range or a machine.

When the Audit page searches by keyword only (no time range, no machine), the query sent when typing pauses does not carry `count=1`. It fetches one extra entry instead (`limit` is the page size plus 1) to see whether more follow. It counts when you press Enter or reach the last known page.

Turning time into `id` bounds leaves a 10-minute margin. A top-level entry's `ts` is taken when it is written, so it follows the same order as `id`, with errors far below the margin. Entries inserted directly into the database with a much earlier `ts` are missed by the bounds.

No indexes were added for these filters: each index adds one more row write to every audit write, and the free plan allows only 100,000 row writes a day. Invalid parameters return 400.

```json
[
  { "id": 42, "ts": 1764480000000, "actor": "admin", "action": "exec", "connection": "web-1",
    "detail": "mysql -u app -p*** -e 'select 1'", "outcome": "exit=0", "duration_ms": 120, "parent_id": null,
    "exec_output": "saved" },
  { "id": 40, "ts": 1764479000000, "actor": "admin", "action": "shell", "connection": "web-1",
    "detail": "Interactive terminal 120x40", "outcome": "exit=0 in=812 out=20488 cmds=3", "duration_ms": 492000, "parent_id": null,
    "exec_output": null, "recording": "saved", "command_count": 3,
    "commands": [{ "id": 41, "ts": 1764479010000, "detail": "sudo systemctl restart nginx", "outcome": "cmd" }] }
]
```

`exec_output` is the command output retention marker. Only `exec` entries can have a value, and it is independent of `outcome` (the result filter looks only at `outcome`):

| `exec_output` | Meaning |
|---|---|
| `null` | Retention was off when the command ran, or the command never ran (refused, could not connect), or the entry is not `exec` |
| `saved` | Output is saved and can be viewed |
| `truncated` | Output exceeded the limit; only the beginning and the end are saved; can be viewed |
| `empty` | The command had no output; there is no object |
| `failed` | Saving failed (the command itself ran as usual) |
| `expired` | Output was saved but is past its retention period or has been deleted. The database still stores `saved` / `truncated`; the list derives this from the current retention period and the time point deletion last reached, so after the period is shortened, output counts as expired before cleanup runs |

Saving happens after the command returns, so an entry gets its marker a moment after the command finishes.

`recording` is the terminal recording marker. Only `shell` entries can have it; entries without a recording do not carry the field:

| `recording` | Meaning |
|---|---|
| `recording` | Being recorded (set when the first chunk is written). If the gateway restarts midway it stays at this value, and what was recorded can still be viewed |
| `saved` | Recorded |
| `truncated` | Hit the limit (8 MiB compressed); the rest was not recorded |
| `failed` | A write failed: either nothing was written, or a later write failed (the part written before it can be viewed) |
| `expired` | Was recorded but is past its retention period or has been deleted. Derived the same way as for `exec_output` |

A `shell` entry carries the latest 200 `commands` (oldest first) and `command_count`. A child entry's `outcome` is `cmd` (rebuilt from keystrokes), `cmd-screen` (rebuilt from the screen), `cmd-keys` (keystroke text only) or `hidden` (no-echo input; only the prompt is recorded). For `detail` redaction rules, see [security.md](security.md#audit-and-redaction).

### `GET /v1/admin/audit?parent=40&limit=5000&after=0`

Gets the commands of that terminal session (`action: "shell.cmd"`, oldest first). `after` works only with `parent` and returns child entries with `id` greater than it: when a session has more than `limit` commands, pass the last `id` of the previous page to continue.

A top-level `outcome` of `started` means the action has not finished or was interrupted, and `error ...` means it failed. Common `action` values: `exec`, `shell`, `upload`, `download`, `trust-host`, `probe`, `conn.create|update|delete`, `key.create|delete|install`, `token.create|update|revoke`, `known-hosts.delete`, `session.close`, `settings.update`, `audit.prune` (`actor: "system"`), `audit.export`, `audit.archive.download`, `exec.output.view`, `exec.output.prune` (`actor: "system"`), `exec.output.purge`, `recording.view`, `recording.prune` (`actor: "system"`).

### Saved command output

#### `GET /v1/admin/audit/exec-output?id=42`

Gets the saved output of one `exec` entry; `id` is the audit entry id. Admin only; tokens get 403. It first writes an `exec.output.view` entry (`connection` is that machine, `detail` is `#<id> <the command>`) and returns 503 if that write fails; then a Durable Object fetches the object from R2, decrypts it and decompresses it. The response carries `Cache-Control: no-store`:

```json
{
  "id": 42, "exitCode": 0, "signal": null, "timedOut": false, "abnormal": false,
  "captureTruncated": false, "truncated": true,
  "stdout": { "text": "beginning…", "tail": "…end", "bytes": 812345, "omitted": 400000 },
  "stderr": { "text": "", "tail": "", "bytes": 0, "omitted": 0 }
}
```

- `stdout` / `stderr`: `text` is the beginning (the whole output when nothing was omitted); `tail` is the end (an empty string when nothing was omitted); `bytes` is the UTF-8 byte length of the original output; `omitted` is the number of bytes left out in the middle.
- `truncated`: the output exceeded the per-command limit when saved (256 KiB compressed), so part of it was omitted. `captureTruncated`: a stream exceeded 2 MiB during execution and was cut off at that point.
- An invalid `id` returns 400. An entry that does not exist, is not `exec`, has no saved output (`exec_output` is not `saved` / `truncated`), is past its retention period, a missing `ARCHIVE` bucket, or an object that is gone all return 404; only the last case leaves an `exec.output.view` entry (with `outcome` `missing`).
- If it cannot be decrypted (`MASTER_KEY` changed, or the object in R2 was modified or moved), it returns 500 and the `outcome` of `exec.output.view` is recorded as `error 500: ...`.

Objects are stored at `exec/YYYY/MM/DD/<13-digit millisecond timestamp>-<12-digit id>.bin` in R2. For the format and encryption, see [security.md](security.md#command-output-retention). There is no endpoint that lists all output: view it entry by entry.

#### `POST /v1/admin/exec-output/purge`

Deletes all saved output and terminal recordings ("Delete all output and recordings" in Settings). Admin only; tokens get 403. Returns 400 if `ARCHIVE` is not configured. It first writes an `exec.output.purge` entry (`detail` is 删除全部留存的命令输出和终端录像, "Deleted all saved command output and terminal recordings"); if that write fails it returns 503. It then deletes everything under `exec/` and `rec/` up to the same point in time and records the results in `execOutputLastPrune` and `recordingLastPrune` the same way scheduled cleanup does, so every earlier entry shows `expired`. An error on either side returns 502 and the entry's `outcome` becomes `error: ...`.

Returns `{"deleted": 120, "more": false, "recordingsDeleted": 3, "recordingsMore": false, "settings": {...}}`. `deleted` counts outputs and `recordingsDeleted` counts recordings (one per terminal session). Each side deletes at most 20000 objects per call; when `more` or `recordingsMore` is `true`, call again to continue. `settings` is the same as `GET /v1/admin/settings`.

For a terminal still open during the deletion, chunks recorded afterwards are written after the deletion. That recording also counts as deleted, cannot be viewed, and is deleted in full when the terminal ends. `through` only moves forward, even when this runs at the same time as scheduled cleanup. If both sides fail, the error message includes both causes.

### Terminal recordings

When terminal recording is on in Settings, what the web terminal shows (output, window size changes, exit) is encrypted chunk by chunk and stored in R2 at `rec/YYYY/MM/DD/<13-digit millisecond timestamp>-<12-digit id>/<6-digit sequence>.bin`, where the timestamp and id come from the `shell` audit entry. For the format and encryption, see [security.md](security.md#terminal-recordings). Reading takes two steps, both admin only; tokens get 403.

#### `GET /v1/admin/audit/recording?id=40`

Returns an overview of a recording and issues a viewing ticket. `id` is the id of a `shell` entry; an invalid one returns 400. If the entry does not exist, is not `shell`, has no recording, is past its retention period, or `ARCHIVE` is not configured, it returns 404 without writing an audit entry; the same goes for a `failed` recording with no chunk written.

Otherwise it first writes a `recording.view` entry (`connection` is the machine, `detail` is `#<id>`); if that write fails it returns 503. It then lists the recording's chunks (listing only, no decryption). If no chunk is left it returns 404 (录像已经不在了, "the recording no longer exists") and the `recording.view` `outcome` becomes `missing`. The response has `Cache-Control: no-store`:

```json
{
  "id": 40, "connection": "web-1", "ts": 1764479000000, "status": "saved",
  "chunks": 7, "bytes": 183245,
  "ticket": "<viewing ticket>", "ticketExpiresAt": 1764479600000
}
```

- `status` is the marker on the audit entry (never `expired`). `chunks` is the number of consecutive chunks starting from chunk 0, and `bytes` is the total size of those objects (encrypted).
- `ticket` is valid for 10 minutes, only for this entry and only for the identity that requested it. When it expires, call this endpoint again for a new one; that records another `recording.view`.

#### `GET /v1/admin/audit/recording/chunk?id=40&seq=0&ticket=<viewing ticket>`

Returns chunk `seq` (from 0). A ticket that is wrong, expired, for another entry, or requested by another identity returns 403, before any other check (so it does not reveal whether the entry exists). After that, the entry and the retention period are checked on every call: once the period is shortened or everything is deleted, a ticket in hand no longer works (404).

Returns the decrypted chunk with `Content-Type: application/gzip` and `Cache-Control: no-store`, without `Content-Encoding`; the browser decompresses it with `DecompressionStream('gzip')`. A missing chunk returns 404; one that cannot be decrypted (`MASTER_KEY` changed, or the object in R2 was modified or moved) returns 500. Fetching chunks writes no further audit entries.

Decompressed, a chunk is NDJSON with one event per line, `[interval in seconds, code, data]` (asciicast v3 style). The interval is relative to the previous event and carries across chunks. The first line of chunk 0 is the header `{"version":3,"term":{"cols":80,"rows":24,"type":"xterm-256color"},"timestamp":<start time, Unix seconds>}`. Event codes:

| Code | Data |
|---|---|
| `o` | Output text (UTF-8, invalid bytes replaced with U+FFFD) |
| `r` | Window size, e.g. `"120x40"` |
| `x` | Exit code or signal name; an empty string when the connection dropped without one. At most one, at the end |
| `m` | Marker; `"truncated"` means recording stopped here because the limit was reached |

### Export

On the free plan a Worker gets only 10 ms of CPU per request, so the gateway does not build files. The web page fetches 1000 entries per page by the current filters with the `before` cursor, fetches the full command list of a terminal session with `parent` + `after` when the embedded list is incomplete, and builds a CSV (UTF-8 with BOM; cells starting with a formula character get a leading `'`) or JSON Lines file in the browser. Up to 100,000 rows; beyond that the file is cut off and the page says so. Export requests send `X-CFSSH-Lang: zh` to get the stored text without per-row translation.

The page calls two endpoints around the export so it leaves a record:

- `POST /v1/admin/audit/export`: request `{"format": "csv"|"jsonl", "q"?, "connection"?, "actor"?, "action"?, "from"?, "to"?, "outcome"?}` (same filter rules as the list). It first writes an `audit.export` entry with `outcome: "started"` and the format and filters in `detail` (for example `csv q="rm" connection="web-1" from=2026-11-30T00:00:00.000Z`). If that write fails it returns 503 and the page does not export. Returns 201 `{"id": 123, "before": 123}`; `before` is the snapshot cursor, so only entries older than this record are exported.
- `POST /v1/admin/audit/export/finish`: request `{"id", "rows", "status": "done"|"truncated"|"cancelled"|"failed"}`. Sets that entry's `outcome` to `rows=N`, `rows=N truncated`, `cancelled rows=N` or `error: 导出中断（已导出 N 行）` (shown in English in the English UI), with `duration_ms` counted from the start. It only accepts an `audit.export` entry opened by the same identity and still `started`; otherwise 404.

The file is built in the browser, so the gateway cannot force the page to report back: if the page is closed halfway, the entry stays `started` (shown as "In progress" in the result filter). A canceled export produces no file, and `rows` is the number of rows fetched so far.

### Archives (R2)

When the `ARCHIVE` bucket is configured and the `auditArchive` setting is on, scheduled cleanup writes expired entries in batches to `audit/YYYY/MM/DD/<12-digit minId>-<12-digit maxId>.jsonl.gz` (directory date is the UTC date of the first row; one JSON object per line; custom metadata stores `rows`, `minId`, `maxId`, `minTs`, `maxTs`, and the uncompressed hex `sha256`), and deletes from D1 only after the R2 write succeeds. Admin only:

- `GET /v1/admin/audit/archives?cursor=&limit=50`: lists `.jsonl.gz` archives under `audit/` in reverse key order (newest first). `limit` is 1–1000 (default 50); pass the previous response's `cursor` (the last returned key) to fetch strictly older keys. Returns `{"enabled": true, "items": [{"key", "size", "uploaded", "rows", "minId", "maxId", "minTs", "maxTs"}], "cursor": "..." | null}`. When `ARCHIVE` is not configured, returns `{"enabled": false, "items": []}`. `enabled` only says the bucket is configured: after archiving is turned off, earlier files can still be listed and downloaded.
- `GET /v1/admin/audit/archives/download?key=...`: validates that `key` starts with `audit/`, ends with `.jsonl.gz`, contains no `..`, and is at most 256 characters (400 if invalid); returns 404 if the bucket is not configured or the object does not exist. Writes an `audit.archive.download` entry first (`detail` is `key`; returns 503 if audit writing fails), then streams the object back verbatim (`Content-Type: application/gzip`, `Content-Disposition: attachment; filename=...`) without decompressing in the Worker.

## Settings

### `GET /v1/admin/settings`

```json
{
  "auditRetentionDays": 90,
  "auditLastPrune": { "at": 1764529200000, "cutoff": 1756753200000, "deleted": 12, "more": false, "archived": 12, "objects": 1 },
  "auditPruneMax": 5000,
  "archiveBucket": true,
  "auditArchive": true,
  "auditArchiveEnabled": true,
  "execOutput": false,
  "execOutputEnabled": false,
  "execOutputRetentionDays": 30,
  "execOutputEffectiveDays": 30,
  "execOutputMaxBytes": 262144,
  "execOutputLastPrune": null,
  "recording": false,
  "recordingEnabled": false,
  "recordingMaxBytes": 8388608,
  "recordingLastPrune": null,
  "updatedAt": 1764480000000,
  "updatedBy": "admin"
}
```

| Field | Description |
|---|---|
| `auditRetentionDays` | Audit retention in days; `null` means keep forever |
| `auditLastPrune` | Result of the last audit cleanup, `null` if there has been none. `more` being true means the per-run limit was reached. When archiving, it includes `archived` (rows written to R2) and `objects` (objects written); a direct delete has neither. On failure it includes `error` |
| `auditPruneMax` | Maximum entries processed per cleanup |
| `archiveBucket` | Whether the R2 bucket (`ARCHIVE` binding) is configured. Audit archiving, command output retention and terminal recording all need it |
| `auditArchive` | The audit archiving switch; `true` when never set |
| `auditArchiveEnabled` | Whether cleanup actually archives: `archiveBucket && auditArchive` |
| `execOutput` | The command output retention switch; `false` when never set |
| `execOutputEnabled` | Whether output is actually saved: `archiveBucket && execOutput` |
| `execOutputRetentionDays` | Retention in days for output and terminal recordings, 30 by default |
| `execOutputEffectiveDays` | The number of days cleanup of output and recordings actually uses: the shorter of this and `auditRetentionDays` |
| `execOutputMaxBytes` | Maximum bytes saved per command (compressed) |
| `execOutputLastPrune` | Result of the last output cleanup `{"at", "cutoff", "deleted", "more", "through", "error"?}`, `null` if there has been none. All output before `through` has been deleted; the audit list uses it to show `expired`. Deleting all output by hand is recorded here too |
| `recording` | Terminal recording switch, `false` if never set |
| `recordingEnabled` | Whether terminals are actually recorded: `archiveBucket && recording` |
| `recordingMaxBytes` | Maximum bytes saved per terminal session (compressed) |
| `recordingLastPrune` | Result of the last recording cleanup, same shape as `execOutputLastPrune` plus `objects` (R2 objects deleted); `deleted` counts recordings (one per terminal session) |
| `updatedAt` / `updatedBy` | When and by whom the audit retention period was last changed |

### `PATCH /v1/admin/settings`

The request body is any non-empty subset of the fields below. Returns the updated settings. Each field whose value changes records one `settings.update` audit entry; unchanged values record nothing.

| Field | Value |
|---|---|
| `auditRetentionDays` | An integer from 1 to 3650, or `null` (keep forever) |
| `auditArchive` | Boolean. `false`: cleanup deletes directly without writing to R2 |
| `execOutput` | Boolean |
| `execOutputRetentionDays` | An integer from 1 to 3650; also applies to terminal recordings |
| `recording` | Boolean. Applies to terminals opened afterwards |

Unknown fields, an empty body or a wrong type return 400. Without `ARCHIVE`, setting `auditArchive`, `execOutput` or `recording` to `true` returns 400; setting them to `false` is always allowed.

### Scheduled job

`wrangler.jsonc` configures a Cron Trigger that runs daily at 19:00 UTC (03:00 Beijing time) and does three things in order, all from the same point in time:

1. Deletes command output older than `execOutputEffectiveDays` (under `exec/` in R2, at most 20000 objects per run) and records `exec.output.prune` when something was deleted or an error occurred. It still runs after retention is turned off; it is skipped if retention has never been turned on.
2. Deletes terminal recordings past the same period (under `rec/` in R2, at most 20000 objects per run) and records `recording.prune` when something was deleted or an error occurred. It still runs after recording is turned off; it is skipped if recording has never been turned on.
3. Cleans up audit entries by `auditRetentionDays`, including terminal child entries, processing at most 5000 per run (to protect the D1 free write quota). When `auditArchiveEnabled` is true, it hands the job to the `AuditArchiver` DO to archive to R2 before deleting; otherwise it deletes directly. It records `audit.prune` whenever entries are processed or an error occurs.

Output and recordings are deleted before audit entries are cleaned up, so they never outlive their audit entries.

## VPC network bindings

View and change Workers VPC network bindings on the Settings page. To change bindings, the gateway calls the Cloudflare API with `CF_API_TOKEN` and edits this Worker's own `settings`. It only touches bindings of type `vpc_network` named `VPC` or `VPC_…`; all other bindings are inherited as they are. See [security.md](security.md#configuring-network-bindings-in-the-admin-page) for the security considerations and [deploy.md](deploy.md#configure-network-bindings-in-the-admin-page-optional) for setup.

### `GET /v1/admin/vpc`

Admin identity only; API tokens get 403.

```json
{
  "editable": true,
  "blocked": null,
  "bindings": [
    { "name": "VPC", "target": "cf1:network", "machines": ["db-ro"], "live": true },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6", "machines": [], "live": false }
  ],
  "saved": [
    { "name": "VPC", "target": "cf1:network" },
    { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6" }
  ],
  "drift": false,
  "snippet": "\"vpc_networks\": [\n  { \"binding\": \"VPC\", \"network_id\": \"cf1:network\" },\n  { \"binding\": \"VPC_HOME\", \"tunnel_id\": \"2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6\" }\n]",
  "readError": null,
  "lastApplied": {
    "at": 1764560000000, "by": "admin(a@b.com)",
    "versionId": "11111111-1111-4111-8111-111111111111", "fromVersionId": "00000000-0000-4000-8000-000000000000"
  }
}
```

| Field | Description |
|---|---|
| `editable` | Whether changes are allowed; equals `blocked === null` |
| `blocked` | Why changes are not allowed: the first matching reason in order, `null` when allowed. See the table below |
| `bindings` | The VPC bindings currently in effect, sorted by name. When changes are allowed, this is what the Cloudflare API returns; otherwise the API is not called and only the binding names in env are listed, with `target` set to `null` |
| `bindings[].target` | `cf1:network` (the whole account network), `cf1:vnet:<uuid>` (a virtual network) or a tunnel id (UUID), all lowercase. If Cloudflare returns a form the gateway does not recognize, it is passed through as is or `null` |
| `bindings[].machines` | Names of the machines that connect directly through this network, sorted by name. Machines behind jump hosts are not counted |
| `bindings[].live` | Whether the running version has this binding. `false` right after saving, while the new version is not in effect yet |
| `saved` | The list last applied from the admin page, `[{"name", "target"}]`; `null` if never applied |
| `drift` | `saved` is not `null` and does not match what is in effect (name or target), for example after `wrangler deploy` overwrote it. When targets cannot be read, only names are compared |
| `snippet` | Text for `vpc_networks` that can be pasted into `wrangler.jsonc`. Built from `saved`; without `saved` it is built from `bindings`, and is an empty string if any of those targets cannot be read |
| `readError` | When `blocked` is `read-failed`, the relayed Cloudflare error (no token; already translated when the UI is in English); otherwise `null` |
| `lastApplied` | Time, identity, new version id (`versionId`) and the version id from before the change (`fromVersionId`; roll back to it to undo) of the last successful apply; `null` if none. Either version id is `null` when it could not be looked up |

| `blocked` | Meaning |
|---|---|
| `no-access` | Cloudflare Access is not configured |
| `no-access-user` | Access is configured, but this request did not come from a person signed in through Access: the JWT has no `email`, for example because it used an Access service token |
| `not-admin` | Not an admin identity (API tokens cannot reach this endpoint; kept as a safeguard) |
| `no-api-token` | `CF_API_TOKEN` or `CF_ACCOUNT_ID` is not configured |
| `read-failed` | The first four are satisfied, but reading the current bindings from Cloudflare failed; the reason is in `readError` |

### `PUT /v1/admin/vpc`

Can only be sent from the admin page (a same-origin request with `X-CFSSH-Web: 1`). The body is the complete target list, which replaces the whole set, plus the `bindings` the page last saw from `GET` as `base`. "Reapply" sends `saved` as `bindings` and the current `bindings` as `base`.

```json
{
  "bindings": [ { "name": "VPC", "target": "cf1:network" }, { "name": "VPC_HOME", "target": "2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6" } ],
  "base": [ { "name": "VPC", "target": "cf1:network" } ]
}
```

- `bindings[].name`: `VPC`, or `VPC_` followed by uppercase letters, digits or underscores; no duplicates; at most 20. Renaming is not supported (credential ciphertexts bind the network name): you can only add, remove, or change the target.
- `bindings[].target`: `cf1:network`, `cf1:vnet:<uuid>` or a tunnel UUID. Upper and lower case are both accepted and stored in lowercase. An empty array removes every VPC binding.
- `base`: required. The `bindings` returned by the last `GET`; only `name` and `target` of each item are used (`target` may be `null`). The gateway compares it with the bindings it just read from Cloudflare, ignoring order and case; a mismatch means someone else changed them.
- Extra fields in the items of both arrays are ignored, so the `bindings` returned by `GET` can be sent as `base` unchanged.

Order of checks and responses:

| Case | Response |
|---|---|
| Conditions not met | `403`, `{"error", "blocked"}`, where `blocked` is one of the first four values above. A failed `vpc.update` entry is recorded |
| Not a same-origin request from the admin page | `403`, without `blocked`. A failed `vpc.update` entry is recorded |
| Invalid body, or `base` missing | `400` |
| No `version_metadata` binding, or `CF_SCRIPT_NAME` does not point to this Worker (the running version's id is not among that script's deployments) | `409`; nothing was changed |
| Listing deployments or reading the current bindings from Cloudflare failed | `502`; `error` relays Cloudflare's status, error code and message. A failed `vpc.update` entry is recorded |
| The current bindings do not match `base` | `409`, `{"error", "stale": true}`. Refresh and change again; do not retry automatically |
| A new name collides with another binding (such as a variable with the same name) | `409` |
| A network to be removed is still used by machines | `409`, `{"error", "inUse": [{"name", "machines"}]}`. `error` lists at most 5 machines, then the total count |
| The audit `started` write failed | `503`; the change request was not sent |
| Cloudflare clearly refused the change (4xx) | `502`; the audit entry records the failure. No automatic retry |
| No result for the change request (timeout, dropped connection, 5xx), and a re-read shows the bindings did not become what was requested | `502`; the audit entry records the failure. Refresh and try again |
| No result for the change request, and the re-read failed too | `504`, `{"error", "unknown": true}`; `error` ends by saying the outcome is unknown and to refresh. Only ask the user to refresh; do not retry |
| Changed, but the result could not be saved to settings | `500`, asking you to refresh and save the current list again; the audit result is still `ok …`, with `settings-not-saved` |
| Success (including no result, then confirmed by the re-read) | `200`, same shape as `GET`. The new version takes a few seconds to go live, so new bindings usually still have `live: false` |

While there is an undeployed version or a gradual rollout in progress, Cloudflare refuses the change (error codes 10214 / 10215). `error` then says to deploy first and try again, followed by the original error.

The audit action is `vpc.update`, written as `started` before the change: `detail` looks like `修改 VPC 网络绑定：VPC=cf1:network → VPC=cf1:network、VPC_HOME=2f0c…` (an empty list is written as 「无」; translated when the UI is in English). A successful `outcome` starts with `ok`, followed by these parts as they apply:

| Part | Meaning |
|---|---|
| `version=<id>` | The new version id; left out when it could not be looked up |
| `from=<id>` | The version id from before the change, for rolling back |
| `rechecked` | No result came back for the change request, and a re-read confirmed it took effect |
| `settings-not-saved` | The bindings were changed, but the result could not be saved to settings (the API returns 500) |

The token never appears in any error, audit entry or log.

Cloudflare endpoints used, all under `https://api.cloudflare.com/client/v4/accounts/{CF_ACCOUNT_ID}/workers/scripts/{script name}`:

1. `GET /deployments`: confirm the running version is among them and note the version from before the change.
2. `GET /settings`: read all current bindings.
3. `PATCH /settings`: `multipart/form-data` with one `settings` part (`application/json`) containing `{"bindings": [...]}`; non-VPC bindings are written as `{"type": "inherit", "name": "…"}`. Sent once.
4. `GET /deployments`: look up the new version id. If step 3 got no result, `GET /settings` runs once more first to confirm.
