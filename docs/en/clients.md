# Clients and API

[中文](../clients.md) | English

The command line, MCP and the HTTP API all authenticate with a token, which you issue on the admin page's Tokens page. Issue one per device or client, so its name goes into the audit log and you can revoke it on its own. A token can be limited to certain machines and to a command allowlist or denylist (these apply together with the machine's own lists; if either side has an allowlist, the file API is turned off). It can also have an expiry and a maximum number of uses. A token cannot sign in to the admin page and cannot open a terminal.

## Expiry and use limits

- Once expired, every request returns 401 `{"error": "token 已过期"}` (separate from `token 无效`).
- Uses count per machine operation: `exec`, `trust-host`, `upload/prepare`, `download`, `fs/mkdirp`, and the MCP tools `ssh_exec`, `ssh_read_file`, `ssh_write_file` and `ssh_trust_host` each count once, even when refused or failed. Listing machines, `whoami`, `fs/stat`, `fs/walk`, upload chunks and `session/close` do not count.
- In `cfssh` terms: `exec` counts once; a single-file `upload` counts once (the prepare), and `--recursive` counts once per file plus once per directory (including the target directory itself); `download` counts once per file. Each retry after an interruption, or after the gateway asks for a new prepare, counts again.
- When the uses run out, those operations return 403 `{"error": "token 的使用次数已用完"}`, and MCP returns `错误 403: token 的使用次数已用完`; `fs/stat` and `fs/walk` also return 403. Listing machines, `whoami` and `session/close` still work.
- Upload chunks do not count, but they are accepted only for uploads this token prepared itself, so an upload prepared with the last use can still finish.
- Retrying does not help with either error: someone has to extend the expiry, raise the limit or issue a new token on the admin page. `cfssh` prints an extra hint line under the error (`--json` adds a `hint` field).

## cfssh and the Skill

`skills/cf-ssh-gateway/` contains `SKILL.md`, which the AI reads, and the single-file client `scripts/cfssh.py` (Python 3.8+, standard library only, no dependencies). It reaches the gateway through `HTTPS_PROXY` and the system proxy, and connects directly to local addresses.

To install, send the install prompt from the [README](../../README.en.md#3-connect-your-ai) (or the admin Help page) to your agent. You paste the token yourself by running `init` in your terminal. Below, `cfssh` means `python3 <skill dir>/scripts/cfssh.py`:

```bash
cfssh init --url https://cf-ssh-gateway.<subdomain>.workers.dev --token-stdin
cfssh list
cfssh exec web-1 "uptime"
```

| Command | Description |
|---|---|
| `list [--group g] [--tag t]` | List the machines you can access |
| `exec [options] <machine> "<command>"` | Run on the remote machine. Options: `--json --timeout <ms> --directory <dir> --pty --no-pty --sudo --su --command-file <file> --no-cache --cache-ttl <ms>` |
| `upload [--recursive] <machine> <local> <remote>` | Upload, with resume |
| `download [--recursive] <machine> <remote> <local>` | Download, with resume |
| `trust-host --fingerprint SHA256:... <machine>` | Register the host key (check the fingerprint on the target machine first) |
| `stop-daemon [machine]` | Close the SSH connections the gateway has cached |
| `whoami` | The current token's name, expiry and uses so far (JSON) |
| `admin list\|put\|rm\|probe\|known-hosts\|forget-host\|audit` | Admin commands, need the admin token |

Put options before the machine name, and wrap the command in quotes.

### client.json

The default path is `~/.cf-ssh-gateway/client.json` (mode 600). Change it with `CFSSH_CONFIG`. `init` writes only `url` and `token`; add the others by hand if you need them. Environment variables with the same meaning take precedence.

| Field | Environment variable | Description |
|---|---|---|
| `url` | `CFSSH_URL` | Gateway URL. Must be https (except local), redirects are not followed |
| `token` | `CFSSH_TOKEN` | Gateway token |
| `adminToken` | `CFSSH_ADMIN_TOKEN` | Optional, used only by `cfssh admin`. Do not leave it in AI config long term |
| `accessClientId` | `CFSSH_ACCESS_CLIENT_ID` | Optional, Cloudflare Access service token ID |
| `accessClientSecret` | `CFSSH_ACCESS_CLIENT_SECRET` | Optional, Cloudflare Access service token secret |

## MCP

The endpoint is `POST /mcp`: stateless Streamable HTTP that returns JSON directly.

It offers 5 tools: `ssh_list_connections`, `ssh_exec` (supports `privilege: "sudo" | "su"`), `ssh_read_file`, `ssh_write_file` (1 MiB limit, no overwrite by default) and `ssh_trust_host`.

```bash
claude mcp add --transport http cf-ssh https://cf-ssh-gateway.<subdomain>.workers.dev/mcp \
  --header "Authorization: Bearer <token>"
```

Custom connectors on the claude.ai web app require OAuth, which is not supported yet. If Access is set up, add the two service token headers; see [access.md](access.md#cli-and-mcp).

## HTTP API

Send `Authorization: Bearer <token>` with each request. For the admin API (`/v1/admin/*`) and the terminal WebSocket, see [web-ui-api.md](web-ui-api.md).

| Endpoint | Description |
|---|---|
| `GET /v1/connections?group=&tag=` | List the machines you can access |
| `POST /v1/exec` | `{connection, command, directory?, timeoutMs?, pty?, privilege?, noCache?, cacheTtl?}` → `{exitCode, stdout, stderr, timedOut, abnormal, truncated, signal?}`. Each output stream is capped at 2 MiB |
| `POST /v1/trust-host` | `{connection, fingerprint, keyType?}` registers the host key |
| `POST /v1/upload/prepare` | `{connection, path, size, mtime, fileId}` → `{offset}` |
| `PUT /v1/upload?connection&path&size&mtime&fileId&offset&final` | Commit a data chunk starting at offset (32 MiB per chunk) |
| `GET /v1/download?connection&path&offset` | Streaming download. The response headers carry `x-file-size`, `x-file-mtime` and `x-offset` |
| `POST /v1/fs/stat` `/v1/fs/mkdirp` `/v1/fs/walk` | `{connection, path}` gets metadata, creates directories, walks a tree |
| `POST /v1/session/close` | `{connection?}` closes cached connections; without it, closes all |
| `GET /v1/whoami` | The current token's name, whether it is an admin, and the version. Tokens issued on the web page also return `expiresAt` (millisecond timestamp, `null` means never), `maxUses` (`null` means unlimited) and `useCount` |

## Privilege escalation and jump hosts

Privilege escalation must first be turned on in the machine's settings (you can see it in the `privilegeEnabled` field of `list`). Once on, use `--sudo` / `--su` or the `privilege` parameter to run non-interactively as the configured target user (root by default). The gateway types the password. A wrong password, a missing password or missing permission returns 403 and the command does not run. For limits and risks, see [security.md](security.md#privilege-escalation).

Jump hosts are configured only on the gateway side; clients use them the same way as direct connections. When a hop returns 412 / 409, the error carries `hop` (the name of the failing jump host, or `null` for the target machine itself) and that hop's `host` / `port`. If a jump host has no registered fingerprint, run `trust-host` against that jump host directly.
