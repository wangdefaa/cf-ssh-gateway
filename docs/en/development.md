# Development and testing

[中文](../development.md) | English

## Run locally

You need Node.js 22+, Python 3.8+ (to run `cfssh`) and Docker (for the test sshd).

```bash
npm install
./test/sshd/up.sh            # start the test sshd (127.0.0.1:2222) and generate test keys
npm run db:migrate:local
./test/dev-setup.sh          # generate .dev.vars and test/fixtures/{client,admin}.json
npm run dev                  # http://127.0.0.1:8787/
```

Open `http://127.0.0.1:8787/` and sign in with the token in `test/fixtures/admin.json`.

## Tests

After any change, all of these must pass:

```bash
npm run typecheck            # TypeScript
npm run test:ui-lint         # CSP, no innerHTML, no external resources, every UI string has English
npm run test:unit            # redaction, terminal replay, audit export, audit archive, command output retention, terminal recordings, overview stats, Access, token scope, privilege escalation, cfssh, English errors (no gateway needed)
npm run test:e2e             # end-to-end and security regression (needs sshd and the dev server running)
npm run test:e2e:ui          # admin page API: tokens, key vault, key install, terminal WS, command audit, settings, command output retention, terminal recordings
```

The CLI unit tests call `python3` by default. To test another version, set `CFSSH_PYTHON=/usr/bin/python3 node test/unit-cli.mjs`. `cfssh.py` must stay compatible with Python 3.8.

## Layout

| Path | Contents |
|---|---|
| `src/` | Worker and DO: routing and scheduled jobs (`index.ts`), auth (`auth.ts`, `access.ts`), admin API (`admin.ts`, `settings.ts`, `overview.ts`), audit archive pure logic and `AuditArchiver` DO (`archive.ts`, `archiver.ts`), command output retention (pure logic in `execout.ts`, read/write/cleanup in `execstore.ts`), terminal recordings (pure logic in `recording.ts`, read/write/cleanup in `recstore.ts`), `SshSession` (`session.ts`, `shell.ts`, `sftp.ts`), MCP (`mcp.ts`), policy and scope (`policy.ts`, `scope.ts`), privilege escalation (`privilege.ts`), redaction and terminal replay (`redact.ts`, `termaudit.ts`), encryption (`crypto.ts`), Workers VPC network bindings (`network.ts`), configuring VPC bindings in the admin page (Cloudflare API client `cfapi.ts`, pure logic `vpc.ts`, endpoints `vpcroute.ts`) |
| `public/` | Admin web page. Native ES modules, no build step, one file per page in `app/views/` (the overview page is `overview.js`). Shared modules live in `app/`: `dom.js` (DOM builder and components), `motion.js` (low-level motion helpers), `ledger.js` (audit timeline, used on the machine page; its result wording and terminal command rows are shared with the audit page), `audit-book.js` (the audit page's rows and their expandable details), `exec-output.js` (viewing saved command output), `replay.js` (terminal recording player), `term-theme.js` (terminal colors and font, shared by the terminal page and the player), `csi-guard.js` (clamps oversized sequence parameters before they reach xterm, shared by the terminal page and the player), `audit-export.js` (audit filters and export, pure functions) |
| `migrations/` | D1 migrations, numbered in increasing order, append-only (the latest is `0009_exec_output.sql`) |
| `skills/cf-ssh-gateway/` | Agent Skill: `SKILL.md` and the command line `scripts/cfssh.py` |
| `test/` | Unit tests (`unit-*.mjs`; audit export is `unit-audit-export.mjs`, audit archive is `unit-archive.mjs`, command output retention is `unit-execout.mjs`, terminal recordings is `unit-recording.mjs`, overview stats is `unit-overview.mjs`, configuring VPC bindings in the admin page is `unit-vpc.mjs`), end-to-end tests, ui-lint and the test sshd |

## Implementation notes

### Workers compatibility and the CPU limit

- `ssh2` is pinned to `1.17.0`. `poly1305.js` (which compiles Wasm at runtime) and the native module `cpu-features` are aliased to `src/shims/` in `wrangler.jsonc`. Workers has no `chacha20`, so ssh2 falls back to `aes-gcm` / `aes-ctr`. The top-level `__dirname` in `agent.js` is injected through `define`.
- On the free plan a Worker request gets only 10 ms of CPU, and a Durable Object gets 30 seconds. Key generation, parsing passphrase-protected private keys (`prepareKey`) and test before saving (`test-draft` / `trust-draft`) run in a throwaway `SshSession` started with `newUniqueId()` and write nothing to storage. If the DO hits an occasional platform error, the call retries once on a new instance. JSONL serialization, SHA-256 hashing, and gzip compression during scheduled audit archiving likewise run in a dedicated `AuditArchiver` DO (`src/archiver.ts`), with pure logic kept in `src/archive.ts` for direct unit testing.
- Command output retention works the same way: gzip and AES-GCM encryption and decryption all run in a DO. Writing happens in the `SshSession` that ran the command, in the background with `ctx.waitUntil` after the command has returned (`recordExecOutput`), so exec is not slowed down. Reading uses a throwaway instance from `newUniqueId()` (`readExecOutput`), which returns the finished JSON as bytes for the Worker to pass through without parsing. Cleanup runs in `AuditArchiver`. The pure logic for keys, packing, truncation, encryption and cleanup is in `src/execout.ts`.
- Terminal recordings are also compressed and encrypted in the DO: the `Recorder` in `runShell` (`src/recording.ts`) collects events and cuts a chunk every 60 seconds, once the estimated compressed size reaches 64 KiB (the ratio is estimated from the previous chunk), or once 1 MiB is buffered uncompressed. It writes one chunk at a time, merges the backlog into one chunk when writes fall behind, and waits at most 30 seconds per chunk. All recording calls are wrapped in their own try/catch and never go through `guard()` (which would disconnect the terminal). Reading uses throwaway instances: the metadata endpoint only lists objects, and the chunk endpoint decrypts and returns the gzip as is for the browser to decompress.

### Sessions, jump hosts and privilege escalation

- Each machine name maps to one DO that caches the SSH connection (closed after 180 seconds idle). `exec` retries on a new connection only when it is sure the command was not sent (the channel was refused or the connection was already down).
- Jump hosts handshake hop by hop in `session.ts`. The first hop uses TCP; later hops use the previous hop's `forwardOut`. When the first hop has a network, `ssh/socket.ts` uses the VPC binding's `connect()` instead. That call always succeeds first; when the tunnel side cannot reach the target, the stream is simply closed. So a stream that closes before the other side has sent a single byte is turned into "cannot reach … via network X".
- Testing VPC locally: add a `vpc_networks` binding with `"remote": true` to a temporary copy of `wrangler.jsonc`, and point `wrangler dev -c` at it. Remote bindings need `wrangler login`, and the workers.dev address for the Worker's name must not be behind Access (a non-interactive session cannot get Access credentials). Use a different name.
- Configuring VPC bindings in the admin page (`GET` / `PUT /v1/admin/vpc`): `cfapi.ts` calls the Cloudflare API. The API address and `fetch` can only be injected in code (for unit tests); there is no environment variable for them, and production always requests `api.cloudflare.com`. Validation, the conditions, inherit assembly, drift and the update flow (`applyVpcUpdate`, with every external action injected) live in `vpc.ts`. `test/unit-vpc.mjs` tests them with a fake `fetch`, including the order "no PATCH if the audit write fails", a `base` mismatch, a script name mismatch, and the re-read after a change request with no result. Access is not configured locally, so `test/e2e.mjs` only covers read-only and 403. Actually changing bindings has to be tried on your own account after deploying: add a tunnel binding, connect to a private machine, then remove it; also check the version ids in the audit log (`version=`, `from=`) and "Reapply" after a `wrangler deploy`. The `version_metadata` binding in `wrangler.jsonc` (`CF_VERSION_METADATA`) provides the running version's id, which the gateway uses before a change to confirm that `CF_SCRIPT_NAME` points to itself.
- Privilege escalation lives in the pure functions of `privilege.ts` (unit test: `test/unit-privilege.mjs`).
- Each web terminal tab has its own connection. When the send buffer exceeds 8 MiB, reading remote output pauses.

### Languages

- Web UI: write the Chinese source text directly in code, `t('添加机器')` or `t('已删除 {n} 条', { n })`. The English goes in `public/app/locales/en.js`; plurals are `{ one, other }`. The language is stored in `localStorage` as `cfssh.lang`, follows the browser until the user picks one. Switching re-renders the current page in place without a reload, so open terminals stay connected; call `t()` at render time, never at module top level. The long content of the Help page is written once per language.
- Gateway: errors are still written in Chinese, and the English goes in `src/locales/en.ts`, with each `${...}` written as `{0}`, `{1}` in order. Web requests carry `X-CFSSH-Lang: en`; the exit point in `index.ts` translates `error` in 4xx/5xx responses, the audit list translates `outcome` / `detail`, and the terminal WebSocket uses the `lang` query parameter. Matching tries the whole sentence first, then templates, and translates what each placeholder captured again, so a sentence that wraps another error is translated as a whole. The CLI and MCP send no language and get Chinese.
- Checks: ui-lint makes sure every Chinese string in the web UI is wrapped in `t()` and has English; `test/unit-i18n.mjs` makes sure every Chinese string in the gateway has English with matching placeholders. Add `// i18n-skip` to a line whose Chinese only goes to logs.

### Motion

- Durations and curves are variables on `:root` in `public/app.css`. Scripts never hard-code milliseconds; read a value with `cssMs('--t2')` from `motion.js` when you need one.
  - Durations: `--t1` 120 ms (press, color), `--t2` 200 ms (expand, fade in), `--t3` 260 ms (dialogs, whole blocks entering), `--t-out` 140 ms (exits, faster than entrances), `--t-move` for sliding indicators, `--t-hl` 1400 ms (highlight fading away), `--stagger` 24 ms (row-by-row offset).
  - Curves: `--ease-out` (entrances; `--ease` is an alias), `--ease-in` (exits), `--ease-move` (position changes), `--spring` (indicators, a spring written with `linear()`; where the browser lacks `linear()` it equals `--ease-move` and the duration is shorter).
  - Waiting: `--busy-delay` 200 ms (busy state, "Loading" and dimming appear only after this long), `--busy-min` 400 ms (once shown, the busy state stays at least this long), `--tip-delay` / `--tip-warm` (hover tips).
- Rules:
  - Use `busyAfter` on the button during a request instead of changing its text. Wait for `done()` before closing the dialog or showing an error.
  - Use `alertSlot` for error boxes. Do not collapse the old error while the request is running; `show` / `hide` when the result arrives, so the page does not shrink and grow again.
  - Put longer explanations (how to configure something, counting rules, background) in the ⓘ next to the label with `infoTip(content)`, and keep only the label on the page. `content` can be a function returning nodes; it runs when the tip is shown, so it can follow the current state. Security warnings that must stay visible are not moved into tips. Do not hide options that are unavailable: disable them and explain why with `data-tip`.
  - Collapsibles (`collapsible`, `alertSlot`) take no space when closed. The spacing they add back lives in a pseudo-element of `.collapse-inner`; do not give `.collapse-inner` padding, because padding still takes space when closed.
  - Load lists with `loadInto`. A refresh keeps the old content; give rows a `data-row-key` and new or changed rows flash once. Pass `{ mark: false }` when the whole batch changes (paging, new filters).
  - For exits, add the class first (`.is-leaving` / `.is-closing`), then remove the element after `afterAnimations(el)`. Do not hard-code the duration in `setTimeout`.
  - For entrances, use `@starting-style` with a transition (menus, dropdowns, dialogs) so they can be interrupted. Remove the class of a one-shot keyframe animation when it ends, or it replays on the next render.
  - Page-level switches (language, theme, sign in and sign out) go through `withViewTransition(update, kind)`. `kind` is written to `<html data-vt>` and styled in the "view transitions" part of `app.css`. Browsers without the API switch directly. The callback must update the page synchronously (sign in and sign out use `navigateNow` and do not wait for `hashchange`).
- Reduced motion (`prefers-reduced-motion`): movement and scaling are removed, fades and color changes stay. That block in `app.css` limits transitions to opacity and colors, replaces keyframes that move with opacity-only versions, stops the blinking blocks, and leaves view transitions as a whole-page fade (language and theme switch directly). When you add a keyframe animation that moves, add a same-named version to that block.
- Terminal page: tabs are added and removed per session instead of rebuilding the row. While the status bar expands or collapses the terminal is not refitted; it is fitted once when the transition ends, so the remote side gets a single window size.

### File transfer, concurrency and audit

- SFTP reads and writes keep up to 32 requests of 32 KB in flight. Uploads are split into 32 MiB chunks and written to `.<name>.cfssh-part` / `.cfssh-meta` in the same directory. Uploads to the same path run one at a time, and only files from the same origin can resume. For recursive downloads, the client checks relative paths to prevent traversal.
- A machine's `updated_at` only increases. When `PUT` carries `expectedUpdatedAt`, a conditional `UPDATE` detects conflicts.
- The audit list pages with a `before` cursor and counts at most 1000 entries per call (`X-Total-More`), to avoid billing for full-table D1 reads. Locally, `npm run dev` runs with `--test-scheduled`, so you can run the audit cleanup by hand at `/__scheduled?cron=0+19+*+*+*`.
- Command output retention: after writing `started`, the Worker passes that row's `id` and `ts` to the DO (the callback argument of `audited()`). The R2 key is computed from those two values, so the object can be found from the audit row alone when viewing. The marker lives in the `audit.exec_output` column and leaves `outcome` untouched, so the result filter needs no change. Cleanup does not update rows one by one; it records a single time point in settings (`execOutput.lastPrune.through`), and the list shows earlier `saved` / `truncated` entries as `expired`. The local R2 can be read and written directly with `npx wrangler r2 object get|put|delete cf-ssh-gateway-audit/<key> --local`, which shares state with `npm run dev` (the e2e tests use it to plant expired objects and inspect ciphertext).
- The test sshd starts with `--hostname cfssh-target`. That name resolves only inside the container, so it is reachable only through the `127.0.0.1:2222` jump host. In the container, `nopw` has passwordless sudo, `tester` needs a password, and `su` switches to `admin2`. SOCKS proxy is not implemented yet.

## Common pitfalls

- The static asset ETag in `wrangler dev` sometimes does not update, and the browser keeps a stale 304 even after a hard refresh. Restart the dev server.
- `test/e2e-ui.mjs` ends with a cleanup section. Write new tests before `// ---------- 清理 ----------`.
- After adding a new migration, run `npm run db:migrate:local` first.
- `wrangler dev` / `deploy` first runs `scripts/vendor.mjs` to copy xterm.js into `public/vendor/` (not committed to the repo).
