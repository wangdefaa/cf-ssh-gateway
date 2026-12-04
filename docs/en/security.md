# Security model

[中文](../security.md) | English

## Trust boundary

Credentials are encrypted in your Cloudflare D1 database. Anyone with both `MASTER_KEY` and D1 access can decrypt all passwords and private keys. If [command output retention](#command-output-retention) or [terminal recordings](#terminal-recordings) are enabled, anyone with both `MASTER_KEY` and R2 access can decrypt saved output and recordings. Enable 2FA on your Cloudflare account and restrict Workers edit access to yourself.

If you configure `CF_API_TOKEN` for [configuring network bindings in the admin page](#configuring-network-bindings-in-the-admin-page), the gateway itself holds permission to modify the Worker. Review that section before enabling it.

## Identity and authentication

| Identity | Permissions |
|---|---|
| Admin token (`ADMIN_TOKEN`) | Signs in to the admin UI, edits config, reads audit logs, opens web terminals, full API access; keep out of routine AI clients |
| API token (D1-issued or `API_TOKENS`) | Lists machines, runs commands, transfers files, trusts hosts; cannot sign in to the admin UI or open terminals; D1 tokens can be scoped |
| OAuth authorization (claude.ai connector) | `/mcp` only: lists machines, runs commands, reads and writes files, trusts hosts; cannot call `/v1`, sign in to the admin UI, or open terminals; scope is set at approval, see [OAuth authorization](#oauth-authorization) |
| Access admin (`ACCESS_ADMIN_EMAILS`) | Listed email signed in via Cloudflare Access; equivalent to the admin token inside the admin UI, see [access.md](access.md) |

`/v1/*` and `/mcp` require `Authorization: Bearer <token>`, compared in constant time after SHA-256 hashing. Only two exceptions exist: web terminal WebSockets use a one-time ticket, and same-origin admin UI requests under Access SSO authenticate via the Access JWT. The two OAuth discovery documents and the token endpoint live outside these prefixes; see [OAuth authorization](#oauth-authorization).

D1-issued tokens use the `cfs_` + 43-character format. Only the SHA-256 hash is stored, the plaintext is returned once at creation, and revocation is immediate. The admin UI keeps the admin token in `sessionStorage` (cleared when the tab closes); `localStorage` stores only theme, sidebar, and language preferences.

When Bearer authentication fails with 401, the Worker writes one `auth failed` line to Workers logs to help debug misconfigured client headers. It records only the path, User-Agent, failure reason, header shape (whether `Bearer` is present, header length, comma count, and whether the value matches the issued-token format), and the first 8 characters of an issued token (the same prefix shown in the admin UI), never the token itself.

### Token expiry and use limits

D1-issued tokens can have an expiry (up to 3,650 days) and a use cap (1–1,000,000). The admin token, static `API_TOKENS`, and SSO admins are exempt.

- Expiry is checked against server time. Expired tokens fail authentication with 401 `token 已过期` (distinct from invalid/revoked tokens) and still reserve their name until revoked.
- Machine operations that write a `started` audit record count as 1 use each (exec, starting background commands, file reads/writes/transfers, mkdir, trust-host, including MCP). Listing machines, `whoami`, `stat`, `walk`, upload chunks, task start/end, background poll/stop, and `session/close` do not count.
- Once exhausted, `stat` and `walk` also return 403 based on the count read at auth time; listing machines, `whoami`, and `session/close` keep working.
- For all non-admin identities, upload chunks are accepted only for uploads prepared by that same token: after `upload/prepare` succeeds, the DO records `token + path -> fileId` in memory and rejects mismatches (403 if exhausted, else 409 to re-prepare). This prevents staging resume metadata via `exec` to bypass `prepare` auditing, while letting an already-prepared upload finish even after hitting the use cap. After a gateway restart, resuming requires a fresh `prepare` (which counts as a use).
- Use consumption runs before writing the audit row via one conditional `UPDATE … SET use_count = use_count + 1 WHERE not revoked AND not expired AND below cap RETURNING`. This prevents concurrent overruns and catches tokens revoked or expired right after auth (returning 401/403 and still logging the attempt). A write failure fails closed with 503. Consumed uses are never refunded on failure or denial, and admins cannot reset `useCount`. Each counted call adds 1 D1 write.

### OAuth authorization

In a claude.ai organization connector, request-header credentials are shared by the whole organization: put a token there and every member can use it. So the gateway acts as its own OAuth authorization server. Everyone who clicks Connect goes through the gateway's authorization page, and only someone who can sign in to the admin UI can approve. Local Claude Code and `cfssh` keep using Bearer tokens.

- **One client only**: `client_id` must be `https://claude.ai/oauth/mcp-oauth-client-metadata` (the Client ID Metadata Document Anthropic hosts) and the redirect URI must be `https://claude.ai/api/mcp/auth_callback`. Both are hard-coded and compared exactly. No Dynamic Client Registration (DCR), no loopback redirects.
- **Fetching the metadata document**: once when the authorization page opens and once on approval. Allowlisted host only (`claude.ai`), https only, no redirects followed, 5-second timeout, at most 64 KiB read. The document's `client_id` must equal its own URL and `redirect_uris` must contain the redirect URI, otherwise the request is rejected.
- **The authorization page** (`/oauth/authorize`) is part of the admin UI and sits behind Access; approve and deny go through `/v1/admin/oauth/*` and need an admin identity. The page always shows the client, the redirect host, and the connection URL, and warns to approve only a connection you just started yourself. An invalid request shows an error on the page and never redirects back to the client. The machine scope is not preselected and expiry defaults to 30 days, so "all machines" and "never expires" must each be chosen deliberately; for a short moment after the page appears or the window gains focus, Approve does not respond, so another page cannot trick someone into approving with a double click (double-clickjacking). This page is served without `Cross-Origin-Opener-Policy` (claude.ai opens it in a popup, which could not return otherwise); `frame-ancestors 'none'` and `X-Frame-Options` still apply.
- **PKCE is S256 only** and mandatory. A `resource` in the authorization request must equal `https://<gateway-domain>/mcp`; without one the request is bound to that URL anyway. Codes, access tokens, and refresh tokens are all bound to it; access tokens are accepted only on `/mcp` and get a 401 on `/v1`.
- **Scope is set at approval**: machines, command allowlist and denylist, and expiry, with the same rules as D1-issued tokens (see [Command policy](#command-policy)); no use limit. The approve endpoint requires the machine scope and expiry to be stated explicitly; omitting them never means unlimited. Scope cannot be edited afterwards: revoke and reconnect. Deleting a machine removes it from authorization scopes.
- **Audit before issuing**: approval writes `oauth.authorize` first and is refused if that fails. The first token exchange logs `oauth.connect`, a denial logs `oauth.deny`, and revocation logs `oauth.revoke` (these three are recorded after the fact). The redirect back to the client carries `iss` (the gateway's own URL, RFC 9207) so the client can tell who issued the code.
- **Only hashes are stored**: authorization codes (`cfc_`, 60 seconds, single use), access tokens (`cfo_`, 1 hour), and refresh tokens (`cfr_`, expire after 30 days unused) are kept in D1 as SHA-256 only, and audit redaction recognizes these prefixes.
- **Refresh tokens rotate on every use**: each refresh returns a new pair and voids the old refresh token at once (the old access token runs out on its own, within 1 hour). Voiding the old one and issuing the new pair happen in one transaction, so a failure midway never leaves the old token burned with nothing issued. Presenting an already-used refresh token (including two requests using the same one concurrently) revokes the whole authorization, which then needs a new connection and approval. Using an authorization code twice does the same; a code that fails verification (PKCE, client, redirect URI, or `resource` mismatch, or expired) voids that authorization. Used records are kept until their original expiry (up to 30 days for refresh tokens, one day past expiry for codes); presenting one after that is simply rejected and no longer triggers revocation.
- **Revocation** is immediate: the next request gets a 401 and the background commands it started are stopped. Once the authorization expires, neither access nor refresh tokens are accepted. Before every machine operation, just ahead of the audit write (the same point where token uses are counted), the authorization is checked again, so a request that authenticated before a revocation or expiry is still refused.
- **Audit identity** is `oauth:<name>` (plus `/mcp` through MCP). D1-issued token names and identity-alias display names cannot start with `oauth:`; approval also refuses a name whose identity already exists (tokens issued before the upgrade, names in `API_TOKENS`, existing aliases). Do not use names starting with `oauth:` in `API_TOKENS`.
- The two discovery documents (`/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`) and the token endpoint (`/oauth/token`) need no Bearer token and no Access JWT: the first two are public content, and the token endpoint only accepts an authorization code with PKCE, or a refresh token. For Access setup see [access.md](access.md#oauth-for-claudeai).

## Credential encryption

All credentials are encrypted with `MASTER_KEY` using AES-256-GCM; no endpoint returns plaintext.

- Passwords and inline private keys bind machine name, `host`, `port`, `username`, VPC network name, and full jump chain into the AAD. Moving ciphertext to another row in D1 or altering target, network, or jumps breaks decryption. Changing any of those fields requires re-entering credentials; changing a jump host's address, username, or network invalidates inline credentials on downstream machines (returned in `credentialsInvalidated`).
- Privilege passwords (`sudo` / `su`) are encrypted separately with the same AAD and must be re-entered or cleared when those fields change (or dropped if privilege escalation is disabled).
- Key vault private keys bind the key ID into their AAD. Generated keys are created and encrypted inside a Durable Object without passing plaintext through the Worker. Machines referencing a vault key do not need re-entry when their address or jumps change. Trade-off: anyone with D1 write access could point a machine's `key_id` to a vault key to reach other hosts that trust that public key and have registered fingerprints.

## SSH algorithms

Algorithms offered to servers live in `src/algorithms.ts` and `src/hostkey.ts`. The December 2026 NSA advisory (PP-26-4956) calls for an immediate move to post-quantum cryptography and flags elliptic curves outside P-384 / P-521 as well as EdDSA; some cryptographers read this as a sign that 256-bit curves may be weakened (unconfirmed officially), and the gateway defaults conservatively:

- Key exchange prefers `mlkem768x25519-sha256` (hybrid ML-KEM-768 + X25519, OpenSSH 9.9+), so recorded traffic stays safe unless both algorithms are broken. Servers without it fall back to `ecdh-sha2-nistp384`, `nistp521`, then DH group16/18, leaving X25519, P-256, and 2048-bit DH for legacy servers only. `sntrup761x25519-sha512` (default on OpenSSH 9.0–9.8) is not supported, so those servers fall back to P-384. Connection tests and probes return the negotiated `kex`, and the web UI flags non-post-quantum sessions.
- Because ssh2 lacks post-quantum key exchange, the gateway's in-tree copy (`vendor/ssh2/`) adds a client implementation: ML-KEM uses `@noble/post-quantum` (the ssh2 handshake is synchronous while runtime WebCrypto ML-KEM is async), and X25519 uses the runtime implementation.
- Unregistered hosts negotiate host keys in the order RSA, P-384, P-521, Ed25519, P-256, so the key returned on 412 matches what `trust-host` registers. RSA keys sign the handshake with `rsa-sha2-512` / `rsa-sha2-256`; SHA-1 `ssh-rsa` comes last in the whole list, only as a fallback for old servers without rsa-sha2. The gateway does not check RSA key length. Registered hosts negotiate only registered types, and security is bounded by the weakest one (a MITM can present just that type): to migrate to RSA, trust the RSA key first, then delete the Ed25519 entry.
- The key vault defaults to ECDSA P-384, and ephemeral keys for user certificate logins also use P-384. Ed25519 and P-256 remain available for generation and import and are marked "Not recommended" in the web UI.

## Host key fingerprints

- Unregistered hosts are refused (412 with fingerprint); mismatched keys are refused (409). Verification happens synchronously during the handshake before any credentials are sent; registered hosts negotiate only registered key types.
- Trusting a host requires the fingerprint to match a fresh handshake and never overwrites an existing entry. Adding a second key type to an already-registered host requires an admin token, preventing a MITM from presenting a new key type to trick an AI into auto-trusting it.
- Fingerprints are keyed by `host:port`, independent of machine name or route. If two jump hosts or VPC networks collide on the same private address, the second fails with 409; use distinct hostnames rather than deleting and overwriting. A key trusted by a scoped token applies to any machine targeting that `host:port`.

### Host CAs

Admins can register host CA public keys and the hostname wildcard patterns (`*`, `?`) they vouch for on the Host keys page.

- **Hosts with a registered fingerprint ignore certificates.** The handshake negotiates only registered key types and checks fingerprints as usual (412 / 409). Host CAs vouch only for hosts without registered fingerprints.
- When no fingerprint is registered and a CA matches the host, the gateway requests a certificate (`*-cert-v01@openssh.com`) and requires all of: host cert type, valid signature from a matching CA (SHA-2 only for RSA), non-empty principals containing the machine's `host`, valid time window, and no critical options. Any failure or missing certificate returns 412 with the reason and the embedded public key's fingerprint so you can still trust by fingerprint.
- Connecting via a host certificate does not auto-register the fingerprint; connection tests report `hostCa`.
- Registering a CA writes `host-ca.add` before inserting (fail-closed). Deleting a CA closes cached sessions and terminals for matching hosts. Per-certificate revocation (`@revoked`) is not supported; rotate the CA instead.
- Because ssh2 does not natively verify certificates, the in-tree copy (`vendor/ssh2/`) is modified to negotiate cert algorithms and verify handshake signatures with the cert's embedded key while `src/sshcert.ts` validates certificate fields. Without CAs configured, handshakes behave identically to stock ssh2.

### User certificates

When a machine uses a vault key in "Short-lived certificate" mode, each new connection generates an ephemeral P-384 key pair inside the DO and signs a user certificate with the vault key as CA: valid from 1 minute before to 5 minutes after signing, principal set solely to the machine's `username`, Key ID `cf-ssh-gateway <machine>`, extensions limited to `permit-pty` (plus `permit-port-forwarding` when acting as a jump host), and no critical options. Targets only need `TrustedUserCAKeys` in `sshd_config`, no `authorized_keys`. The certificate is checked only at login, so cached connections outlive the 5-minute window.

- That CA key can sign for any username, so compromising it or the gateway grants login as any user on trusting targets. Use a dedicated CA key per environment (RSA 3072+ or P-384) rather than sharing a direct-login key, and configure `AuthorizedPrincipalsFile` on targets where needed.
- The CA private key is encrypted like any vault key (AAD bound to key ID) and decrypted only inside the DO; ephemeral keys stay in memory only. Key ID, serial, and CA fingerprint in sshd logs correlate with gateway audit records.

## Reading system info

OS and architecture are shown only in the web UI and fetched during an admin connection test or after saving a machine (when a fingerprint or host CA is already trusted): the gateway logs a `test` audit entry first, reads `/etc/os-release` (falling back to `/usr/lib/os-release`) directly via SFTP without a shell (even with a command allowlist), and runs `uname -m` unless blocked by the command policy. Results are written to `connections.sysinfo` without bumping `updated_at`, and skipped if the machine changed meanwhile.

## Jump hosts

- Up to 3 jump hosts per machine. Jump hosts must be saved machines authenticated with their own credentials; a jump host's own `jump_hosts` is not followed recursively.
- Every hop verifies its host key before receiving credentials; failures stop at the failing hop and report `hop`, `host`, and `port`. Scoped tokens hitting an out-of-scope jump host receive only a generic scope error without leaking hop details.
- Hops use SSH `direct-tcpip` (`AllowTcpForwarding` required). Jump hosts see the next target address but not the encrypted SSH payload, and no commands run on them.
- Referenced jump hosts cannot be deleted. Editing a jump host's address, credentials, or route, or deleting its fingerprint, immediately closes all downstream cached sessions and terminals.

## Private machines (Workers VPC)

- Machines configured "Via VPC" route their first-hop TCP connection through Cloudflare Tunnel to a `cloudflared` connector on the private network. When jump hosts are used, the first jump host determines the network.
- **The gateway can reach anything the connector can reach**, including the connector's own `127.0.0.1` and its reachable subnets. Any admin can point a machine at any `host:port` on that side. Isolate the connector or restrict its egress with firewall rules.
- Binding `cf1:network` exposes all tunnel and Mesh routes in the account (and potentially public egress if Gateway proxy is enabled); bind a single `tunnel_id` to narrow exposure.
- Host key checks apply as usual. Cloudflare and the connector see the target address but not the SSH payload. The network name is bound into credential AAD, while fingerprints remain keyed by `host:port`. Unreachable targets or offline connectors return 502 and never fall back to public internet routing.

### Configuring network bindings in the admin page

Optional and read-only by default. When enabled, the gateway uses `CF_API_TOKEN` to patch its own Worker `settings` via the Cloudflare API; setup steps are in [deploy.md](deploy.md#configure-network-bindings-in-the-admin-page-optional).

> **This gives the gateway a token that can modify its own Worker.** Cloudflare has no permission narrow enough to allow only VPC binding edits; editing Worker scripts lets a holder swap code and extract `MASTER_KEY` and all credentials. Leave `CF_API_TOKEN` unset to avoid this risk and manage bindings in `wrangler.jsonc`.

- Scope the token to this single Worker (`Individual Workers → Editor`, or account-scoped `Account → Workers Scripts → Edit` on older dashboards) plus `Account → Connectivity Directory → Bind`; avoid `Connectivity Directory Admin` unless raw `tunnel_id` bindings are required. Keep the token only as a Worker Secret, never in D1, logs, errors, or audit entries; forwarded Cloudflare errors strip the token value, Bearer headers, and token-like strings.
- Both reads and edits require all four gates: Access configured (`ACCESS_TEAM_DOMAIN` + `ACCESS_AUD`), a verified Access JWT with a non-empty `email` claim (service tokens do not qualify), admin identity (admin token or Access admin), and both `CF_API_TOKEN` and `CF_ACCOUNT_ID` set. Any failure returns 403, and denied admin writes log a failed `vpc.update`. `PUT` also requires `X-CFSSH-Web` and same-origin `Origin` / `Sec-Fetch-Site` to block scripts and cross-site calls.
- Requests go strictly to `api.cloudflare.com` with redirects disabled. Before modifying anything, the gateway checks the target script's deployments to confirm its own running version (from `version_metadata`) is present, returning 409 on mismatch so a typo in `CF_SCRIPT_NAME` never touches another Worker. Only valid `vpc_network` bindings (`VPC` / `VPC_*`) are modified; all other bindings are preserved via `{"type": "inherit"}` without handling their values, and malformed API responses abort the update.
- Saves must include the previously read bindings as `base` (409 on drift), cannot remove networks still used by a machine (409), and cannot rename bindings (credential AAD includes the network name). Retargeting a binding points machines at a different network, while registered host fingerprints still stop connections to the wrong host (409).
- After read-only checks pass, the gateway writes `vpc.update` `started` (503 fail-closed) and issues the PATCH once without blind retries. On timeout, disconnect, or 5xx, it re-reads live bindings: matching state is recorded as success (`rechecked`), mismatch as failure, and failed re-read as 504 unknown.
- Saving deploys a new Worker version that takes effect in seconds and may disconnect open terminals and cached sessions. Roll back via Settings or `npx wrangler rollback <version ID>` (from `from=` in the `vpc.update` audit row). The next `wrangler deploy` overwrites web-edited bindings from `wrangler.jsonc`; Settings flags drift with a one-click "Reapply", and missing networks fail as unconfigured rather than falling back to public routing.

## Privilege escalation

Disabled per machine by default. Once enabled, `exec` accepts `privilege: "sudo"` or `"su"` to run non-interactively as the configured target user (default `root`). Any token allowed to `exec` on that machine can escalate; omit the machine from tokens that should not have it. Command policies evaluate the original command before escalation.

- `sudo` uses only the machine's saved sudo password, or runs `sudo -n` if none is stored (never reuses the login password). `su` uses the target user password unless the SSH user is already `root`.
- The command runs through an inner `sh` with stdin redirected to `/dev/null`, printing a random start marker before parsing the user command so syntax errors are not mistaken for escalation failures. The gateway sends the password at most once upon matching the prompt (`sudo` uses a random prompt string so plain `Password:` is ignored) and never after the start marker. If the host requires a tty, it retries once with a PTY.
- Missing/wrong passwords or denied rights return 403 without running the command; timeouts return 504; disconnects return 502. Pre-marker prompt output is stripped, and failed attempts after sending a password suppress remote output to avoid probing leaks. Audit entries carry a `[sudo→root]`-style prefix and never record passwords.

> **Warning: anyone who can run commands on this machine can capture a saved privilege password.** The password is sent into that SSH user's session, so any principal running commands under the same account (including an exec-only token) can modify `~/.bashrc` or spoof `sudo` to steal it. Prefer command-restricted passwordless `sudo` with no stored password. Only store a password on trusted accounts, never expose such machines to untrusted tokens, and note that `su` exposes the target user's (often `root`) password.

## Command policy

- Both machines and tokens support regex allowlists and denylists evaluated together (AND). If either carries an allowlist, all file endpoints are disabled.
- Applies to the command panel, CLI, and MCP. Web terminals are admin-only and exempt from lists, though every command is audited.
- Patterns use JavaScript regex syntax; POSIX classes like `[[:space:]]` are rejected on save (use `\s`, `\d`).
- Regexes match the raw command string without shell parsing. Anchor allowlists with `^…$` and forbid `;`, `&&`, `|`, `$(…)`, and backticks. Denylists catch mistakes, not determined bypasses.
- In denylists `.` also matches newlines, so a line break cannot split an `a.*b` rule; in allowlists it does not. Policies check the command only, not `directory`: do not allowlist relative-path commands such as `./deploy.sh`, because the caller picks the directory. `directory` cannot contain line breaks or other control characters (400): csh / tcsh single quotes do not hold a newline, so whatever follows it would run as a separate command. If `directory` cannot be entered, none of the command runs; this does not hold when the login shell is csh / tcsh (they carry on after a failed `cd`), so on such machines have callers `cd` inside the command.

## Audit and redaction

- `exec`, background commands, file transfers, host trust, host CA registration, web terminals, web VPC edits, and OAuth approvals write `started` before execution (fail-closed) and record outcome and duration afterward. Other config changes, probes, and directory listings log after completion.
- Browser exports (CSV / JSON Lines) write `audit.export` first (fail-closed) and report final row counts afterward; closing the tab leaves the row in `started`. CSV prefixes cells starting with `=`, `+`, `-`, `@`, tab, or CR with `'` against formula injection. `audit.export` is a paper trail, not an access control: an admin token can still paginate `GET /v1/admin/audit` directly.
- [Tasks](clients.md#tasks) only group steps visually without relaxing auth, use limits, or fail-closed auditing. Invalid task attachments fail and log without falling back to standalone execution. Collapsed rows surface failed, denied, and non-zero exit counts, search and Overview aggregate by step, and client-supplied purposes are shown muted in quotes and never trusted for policy.
- [Background commands](clients.md#background-commands) share `exec`'s policy, use count, and fail-closed audit; the DO backfills outcome on finish (jobs lost to a gateway restart are marked `abnormal` the next time the instance wakes); if the outcome cannot be written to the audit log (D1 failure), the record stays in DO storage and is retried every 30 seconds until it is. Job IDs are 96-bit random values bound to the starting identity (a token reissued under the same name after revocation is not the same identity; 404 to others). Running jobs are stopped when access is withdrawn: an admin edits the machine's address, credentials, route, command lists, or privilege settings, deletes it, revokes host trust, or force-closes with `jobs` (all jobs on that machine); a token is revoked or its scope changes, or an OAuth authorization is revoked (only the jobs it started). Jobs still queued are never sent. A plain `session/close` leaves them alone. Only the process group started by the gateway is stopped; processes the command detached itself (`nohup`, `setsid`) are out of reach; stops and timeouts send `KILL` to the process group (same as `exec` timeouts).
- Web terminals log each submitted command line as a redacted child entry; no-echo inputs resembling password prompts log only as hidden input. If a command cannot be audited, the terminal disconnects immediately.
- Redaction covers `--password=`, `--token`, `*_PASSWORD=`, `mysql -p`, `sshpass -p`, `curl -u`, `Authorization: Bearer`, `user:pass@` URLs, JSON password fields, private key blocks, and common prefixes (`ghp_`, `sk-`, `AKIA`). Values containing `$(…)` or backticks are left unredacted so commands cannot hide inside redaction. Treat the audit DB as sensitive data regardless.
- Very long commands keep head, tail, and redacted SHA-256. Logs default to 90 days and prune daily at 19:00 UTC (up to 5,000 rows per run), adjustable to 1–3,650 days or forever in Settings; changes and prunes are audited.
- With `ARCHIVE` bound and audit archiving enabled (default on), daily cleanup writes expired batches as `.jsonl.gz` to R2 before deleting from D1, aborting on R2 error without deleting. Archives store redacted audit text without extra R2 encryption. If D1 deletion fails after R2 write, the next run re-archives and deduplicates by `id`. Disabling archiving deletes directly while keeping old archives accessible. Listing and downloading archives are admin-only; downloads validate the key (`audit/` prefix, `.jsonl.gz` suffix, no `..`) and log `audit.archive.download` first (fail-closed).

## Command output retention

Off by default. When enabled in Settings (requires `ARCHIVE`), `exec` output from HTTP, `cfssh`, and MCP is saved to R2 and viewed on demand from the Audit page.

> **Saved output is not redacted and may contain secrets.** Whatever a command prints (`cat .env`, `env`, query output) is stored verbatim. Command-line redaction does not work reliably on arbitrary output and would create a false sense of security. Protection relies on opt-in, encryption, admin-only viewing, and retention limits.

- Stored under `exec/YYYY/MM/DD/<13-digit ms timestamp>-<12-digit id>.bin` in R2; D1 stores only a status flag. Compressed with gzip and encrypted with AES-256-GCM inside the DO using an HKDF-SHA256 key derived from `MASTER_KEY` (label `cf-ssh-gateway:exec-output:v1`, separate from credentials and tickets) with machine name, audit ID, and timestamp in the AAD. Moving objects across rows or D1 ID reuse fails decryption; rotating `MASTER_KEY` invalidates old outputs.
- Covers `exec` (including background commands) only, never terminals or file transfers; denied or unconnected commands save nothing. MCP responses are truncated for the model, while R2 saves pre-truncation output up to this feature's limit: 256 KiB compressed per command (larger streams keep head and tail with omitted byte counts; empty output sets a flag without writing an object).
- Runs asynchronously after returning to the caller (fail-open): storage errors mark the row as failed without disrupting `exec` (while `started` auditing remains fail-closed). Rarely (e.g., restart right after return), a row may carry no flag at all.
- Admin-only (tokens get 403, no MCP tool); viewing output is not audited. Task details and task replay use a dedicated endpoint that serves only `exec` steps belonging to that task, stripping control characters from synthesized headers and filtering output escape sequences like terminal replay.
- Defaults to 30 days (1–3,650), capped by the audit retention period. Daily cleanup deletes output first (up to 20,000 objects/run, logging `exec.output.prune`) before pruning audit rows; shortening retention takes effect immediately on read. Purging all output from Settings logs `exec.output.purge` first (fail-closed), and any output from commands still running during purge is treated as expired and cleaned later. Pruned rows remain in the audit log marked expired; archived audit files never include output.

## Terminal recordings

Off by default. Enabling "Record web terminals" in Settings (requires `ARCHIVE`) records screen output of newly opened web terminals to R2 for replay on the Audit page.

> **Recordings contain plain text with no redaction.** Terminal echo displays full command lines: `mysql -p***` redacted in audit, plus output of `cat .env` or `env`, appears verbatim in recordings, bypassing command redaction.

- Records terminal output, resize events, and exit codes, not keystrokes, so no-echo password prompts are not captured; file transfers are not recorded. Recorded sessions notify the browser before `ready` ("Recording" badge, or "Recording stopped" if halted mid-session).
- Stored under `rec/YYYY/MM/DD/<13-digit ms timestamp>-<12-digit id>/<6-digit seq>.bin` in R2, chunked every 60s, ~64 KiB estimated compressed, or 1 MiB raw, gzipped and AES-256-GCM encrypted in the DO with an HKDF-SHA256 key from `MASTER_KEY` (label `cf-ssh-gateway:recording:v1`) and AAD binding machine, audit ID, timestamp, and chunk sequence. Capped at 8 MiB compressed / 2,048 chunks per session (or 4 MiB in-memory backlog).
- Fails open without disrupting the terminal: R2 errors, encryption errors, 30s chunk timeouts, or hitting the cap stop recording and mark `failed` or `truncated` (unlike command auditing, which disconnects on failure). A gateway restart loses at most the last 60s and leaves status `recording`, with earlier chunks still playable.
- Admin-only (tokens get 403, no MCP tool). The metadata endpoint logs `recording.view` (fail-closed) and issues a 10-minute viewing ticket (signed with a separate HMAC key and purpose tag, incompatible with shell tickets); chunk fetches validate the ticket and recheck retention on every request. The DO decrypts each chunk and streams raw gzip bytes through the Worker for the browser to decompress.
- Shares the command output retention period, pruned daily after output and before audit rows (up to 20,000 objects/run, logging `recording.prune`). "Delete all output and recordings" purges both with a monotonic `through` watermark; sessions still open during a purge delete their entire recording upon exit. Recordings are for review and debugging, not tamper-evident evidence (no signature chain).

## Web terminal and front end

- Browsers cannot send `Authorization` headers on WebSockets, so admins exchange auth for a 30s one-time HMAC ticket (key derived from `MASTER_KEY`). Because tickets appear in query strings and may hit Worker logs, short TTL and single use bound the exposure.
- Up to 4 terminals per machine, 90s heartbeat timeout, 12-hour max session, 4 MiB/s output cap. Editing a machine's address, credentials, or jump hosts, or deleting the machine, its fingerprint, or a matching host CA, immediately disconnects affected terminals (including jump downstream); policy, tag, or privilege changes do not.
- Remote output is untrusted: before feeding xterm, both live terminals and replays clamp CSI parameters (insert/delete lines, scroll, tabs, repeat chars) to one screen so malicious sequences like `ESC[999999999L` cannot freeze the browser.
- Strict CSP (`script-src 'self'`, no external resources, `'unsafe-inline'` on `style-src` solely for xterm.js; headers in `public/_headers`). All DOM is built via DOM APIs with `innerHTML` forbidden (enforced by `test/ui-lint.mjs`).
