# Development and testing

[中文](../development.md) | English

## Run locally

Requires Node.js 22+, Python 3.8+ (for `cfssh`), and Docker (test sshd).

```bash
npm install
./test/sshd/up.sh            # starts test sshd on 127.0.0.1:2222 and generates test keys
npm run db:migrate:local
./test/dev-setup.sh          # creates .dev.vars and test/fixtures/{client,admin}.json; with an existing .dev.vars it only adds a missing OAUTH_CIMD_FIXTURE
npm run dev                  # http://127.0.0.1:8787/
```

Open `http://127.0.0.1:8787/` and sign in with the token in `test/fixtures/admin.json`.

## Tests

All five checks must pass after code changes:

```bash
npm run typecheck            # TypeScript
npm run test:ui-lint         # CSP, no innerHTML, no external assets, UI i18n coverage
npm run test:unit            # pure-logic unit tests, CLI, backend i18n (no gateway needed; cert test needs ssh-keygen)
npm run test:e2e             # end-to-end and security regressions (needs sshd and dev server)
npm run test:e2e:ui          # admin API and terminal WebSocket (needs sshd and dev server)
```

CLI tests call `python3` by default; test another interpreter with `CFSSH_PYTHON=/usr/bin/python3 node test/unit-cli.mjs`. Keep `cfssh.py` compatible with Python 3.8.

## Layout

| Path | Contents |
|---|---|
| `src/` | Worker and DOs: router/cron (`index.ts`), auth/Access (`auth.ts`, `access.ts`), admin/settings/identity aliases/overview (`admin.ts`, `settings.ts`, `aliases.ts`, `overview.ts`), `SshSession` (`session.ts`, `shell.ts`, `sftp.ts`, `jobbuf.ts`), MCP (`mcp.ts`), OAuth authorization (`oauth.ts`, `oauthroute.ts`), policy/privilege/crypto/algorithms/certs/sysinfo (`policy.ts`, `scope.ts`, `privilege.ts`, `crypto.ts`, `algorithms.ts`, `sshcert.ts`, `sysinfo.ts`), audit/redaction/archiving/output/recording/tasks (`redact.ts`, `termaudit.ts`, `archive.ts`, `archiver.ts`, `execout.ts`, `execstore.ts`, `recording.ts`, `recstore.ts`, `run.ts`), VPC bindings & Cloudflare API (`network.ts`, `cfapi.ts`, `vpc.ts`, `vpcroute.ts`) |
| `public/` | Plain ES-module admin UI, no build step. Views live in `app/views/` (one file per page). Shared modules in `app/`: `dom.js` (DOM helpers & widgets), `motion.js` (animation helpers), `ledger.js` / `audit-book.js` / `audit-export.js` / `actor.js` / `aliases.js` (audit UI & export, identity display names), `exec-output.js` (saved output viewer), `replay.js` / `run-replay.js` / `run-script.js` (recording & task replay), `term-theme.js` / `csi-guard.js` (terminal theme & CSI clamping), `os-icons.js` (distro icons) |
| `migrations/` | Numbered D1 migrations, append-only (latest: `0014_oauth.sql`) |
| `skills/cf-ssh-gateway/` | Agent Skill: `SKILL.md` and `scripts/cfssh.py` |
| `vendor/ssh2/` | ssh2 maintained in-tree (based on 1.17.0, adding OpenSSH certificates, post-quantum key exchange, SFTP disconnect callback fixes, hostkeys compatibility, and selected upstream fixes); provenance and changes in its `README.md` |
| `test/` | Unit tests (`unit-*.mjs`), e2e (`e2e.mjs`, `e2e-ui.mjs`), `ui-lint.mjs`, and test `sshd/` |

## Implementation notes

### Workers compatibility and the CPU limit

- `ssh2` comes from the in-tree `vendor/ssh2/` (based on 1.17.0), referenced as a `file:` dependency in `package.json`. `poly1305.js` (runtime Wasm compile) and native `cpu-features` are aliased to `src/shims/` in `wrangler.jsonc`; without `chacha20` in Workers, ssh2 falls back to `aes-gcm`/`aes-ctr`; `__dirname` in `agent.js` is injected via `define`.
- Free Workers get 10ms CPU per request while Durable Objects get 30s. Key generation, passphrase-protected key parsing (`prepareKey`), draft tests (`test-draft` / `trust-draft`), and reading saved outputs or recording chunks all run in throwaway `SshSession` DOs (`newUniqueId()`, no storage, one retry on transient DO error). Daily JSONL serialization, SHA-256, gzip, and R2 cleanup run in `AuditArchiver` (`archiver.ts`), with pure logic kept in `archive.ts` / `execout.ts` / `recording.ts` for unit testing.
- Command output retention compresses and encrypts asynchronously inside the executing DO via `ctx.waitUntil` (`recordExecOutput`) so `exec` is not delayed; reads serialize JSON bytes inside a throwaway DO and pass them straight through the Worker.
- Terminal recordings buffer events in `Recorder` inside `runShell`, flushing every 60s, ~64 KiB estimated compressed, or 1 MiB raw, single-flight with backlog coalescing and a 30s write timeout. All recording calls sit in isolated `try/catch` blocks outside `guard()` so storage errors never drop the terminal. Chunk reads decrypt in a DO and stream raw gzip bytes to the browser.

### Sessions, jump hosts, VPC, and certificates

- One DO per machine name caches the SSH connection (180s idle timeout); `exec` retries on a fresh connection only when the command never went out (channel refused or closed socket).
- Jump chains handshake hop-by-hop in `session.ts` (TCP for hop 1, `forwardOut` for the rest). When hop 1 uses VPC, `ssh/socket.ts` calls the binding's `connect()`: it always resolves first and reports unreachable targets as a zero-byte close, which is mapped to 502.
- Testing VPC locally: copy `wrangler.jsonc`, add `vpc_networks` with `"remote": true`, and run `wrangler dev -c` (requires `wrangler login`, and the Worker's `workers.dev` hostname must not sit behind Access; use a temporary Worker name).
- Web VPC edits (`cfapi.ts` / `vpc.ts` / `vpcroute.ts`): API base URL and `fetch` are injectable only in code for `unit-vpc.mjs`, hardcoded to `api.cloudflare.com` in production. Before patching, the gateway checks `version_metadata` (`CF_VERSION_METADATA`) to confirm `CF_SCRIPT_NAME` points to itself. Because local dev has no Access, `e2e.mjs` only tests read-only/403 paths; test live add/connect/delete, audit `version=`/`from=`, and post-deploy "Reapply" on a real deployment.
- `vendor/ssh2/` changes: edits ssh2 1.17.0 directly in-tree—adds OpenSSH certificates (negotiate cert algorithms, verify handshakes with the embedded key, emit the inner key's algorithm for user cert signatures) and an `mlkem768x25519-sha256` post-quantum client (ML-KEM via `@noble/post-quantum`), fixes dropped SFTP callbacks on disconnect and `hostkeys-00` compatibility, and backports selected upstream fixes. Every change carries a `cfssh-` comment; SFTP, hostkeys, and upstream-fix regressions live in `test/unit-ssh2.mjs`, while cert and post-quantum handshakes are verified in `e2e.mjs`. See `vendor/ssh2/README.md` for the full diff list, comparison steps, and upstream fix review.
- Algorithm preferences and cert handling: offered algorithms and order live in `algorithms.ts` and `hostkey.ts` (rationale in [security.md](security.md#ssh-algorithms)). User certs wrap the ephemeral private key via `certifiedKey` (overriding `type` and `getPublicSSH()` only) and pass it through `authHandler`; parsing, verification, and signing live in `sshcert.ts`, cross-checked against local `ssh-keygen` in unit tests.
- Privilege escalation lives in pure functions in `privilege.ts`. Each web terminal tab holds its own connection and pauses remote reads above 8 MiB of buffered send data.

### OAuth

- Protocol and storage live in `oauth.ts`, which has no runtime imports: `unit-oauth.mjs` loads it directly and runs the real migration on `node:sqlite` as D1. The HTTP entry points are in `oauthroute.ts`; the authorization page is `public/app/views/authorize.js` (`main.js` enters a standalone page on the path `/oauth/authorize`, without the sidebar).
- Authorization codes and refresh tokens are both claimed with one conditional `UPDATE … WHERE used_at IS NULL RETURNING`; the loser is treated as reuse and the authorization is revoked. That UPDATE and the inserts issuing the new tokens share one `batch` (a transaction), with the inserts conditioned on the UPDATE having changed a row (`consumeAndIssue`). SHA-256 only, and the token endpoint never enters a DO.
- claude.ai's client metadata document is unreachable in local dev: `OAUTH_CIMD_FIXTURE` in `.dev.vars` holds a copy of the document instead of fetching it. It only applies to requests on a loopback address, and the `client_id` and redirect URI allowlists are not relaxed. Do not set it in production.
- The Worker serves the authorization page by fetching the `/` asset and dropping `Cross-Origin-Opener-Policy`; without a CSP carrying `frame-ancestors 'none'` it returns 500 instead of the page.

### Languages

- Write Chinese directly in UI code via `t('添加机器')` / `t('已删除 {n} 条', { n })`, with English in `public/app/locales/en.js` (plurals as `{ one, other }`). Preference is stored in `localStorage` under `cfssh.lang`. Language switches re-render in place without reloading or dropping open terminals, so call `t()` at render time rather than caching at module top level. Help page prose is maintained in both languages separately.
- Gateway errors and audit text stay Chinese in source, with English templates in `src/locales/en.ts` (`{0}`, `{1}` placeholders). Web requests send `X-CFSSH-Lang: en` (terminals pass `lang=en`); `index.ts` matches exact strings then templates recursively for nested errors. CLI and MCP omit the header and get Chinese.
- `test:ui-lint` and `unit-i18n.mjs` check for missing translations and mismatched placeholders. Mark log-only Chinese lines with `// i18n-skip`.

### Motion

- Use `:root` CSS variables in `public/app.css` for all durations and curves; never hardcode milliseconds in JS (read via `cssMs('--t2')` in `motion.js` when needed):
  - Durations: `--t1` 120ms (press/color), `--t2` 200ms (expand/fade), `--t3` 260ms (modals/blocks), `--t-out` 140ms (exit), `--t-move` (sliders), `--t-hl` 1400ms (highlight fade), `--stagger` 24ms.
  - Curves: `--ease-out` (alias `--ease`), `--ease-in`, `--ease-move`, `--spring` (`linear()` spring falling back to `--ease-move`).
  - Delays: `--busy-delay` 200ms, `--busy-min` 400ms, `--tip-delay` / `--tip-warm`.
- Conventions: use `busyAfter` for request buttons and `await done()` before closing modals or showing errors; use `alertSlot` (keep old errors visible while loading); put long hints in `infoTip(content)` ⓘ while keeping safety warnings visible and disabled options visible with `data-tip`; secondary details in tables can go behind dotted-underlined text (`.tip-text` with `data-tip` and `tabindex="0"`, shown on hover or tap); put collapsed spacing on `.collapse-inner` pseudo-elements; load tables with `loadInto` + `data-row-key` (`{ mark: false }` on pagination/filter changes, `{ enter: true }` to replay the entrance, e.g. switching the overview time range); add `.is-leaving`/`.is-closing` and remove after `afterAnimations(el)`; prefer `@starting-style` for entrances and clear one-shot animation classes on finish; use `withViewTransition(update, kind)` with synchronous view swaps (`navigateNow`).
- `prefers-reduced-motion`: strip movement and scale while keeping opacity and color fades. Any new keyframe with motion needs a matching opacity-only override in `app.css`.
- The terminal page adds/removes tabs per session and calls `fit` once after status bar transitions finish so the remote only gets one resize.

### File transfer, concurrency, and audit

- SFTP keeps up to 32 × 32 KiB in-flight requests. Uploads stream in 32 MiB chunks into sibling `.<name>.cfssh-part` / `.cfssh-meta` files, serialized per path and resuming only for the same source file; recursive downloads validate relative paths against traversal.
- Machine `updated_at` increases monotonically; `PUT` with `expectedUpdatedAt` uses a conditional `UPDATE` for optimistic locking.
- Audit queries paginate via `before` and count at most 1,000 rows (`X-Total-More`) to protect D1 read quotas. `npm run dev` passes `--test-scheduled`; visit `/__scheduled?cron=0+19+*+*+*` to trigger daily cleanup manually.
- Output/recording pruning updates the `execOutput.lastPrune.through` watermark in settings instead of rewriting audit rows; listings compute `expired` on the fly. Local R2 shares state with `npm run dev` via `npx wrangler r2 object get|put|delete cf-ssh-gateway-audit/<key> --local`.
- Test sshd runs with `--hostname cfssh-target` (resolvable only inside Docker, reached via the `127.0.0.1:2222` jump host); inside the container `nopw` has passwordless sudo, `tester` needs a password, and `su` switches to `admin2`. SOCKS proxy is not implemented.

## Common pitfalls

- `wrangler dev` occasionally serves stale 304 static assets or 404s newly added static files; restart the dev server.
- Put new tests in `test/e2e-ui.mjs` above `// ---------- 清理 ----------`.
- Run `npm run db:migrate:local` after adding a migration.
- `wrangler dev` and `deploy` automatically run `scripts/vendor.mjs` (writes untracked `public/vendor/`). It is unrelated to the tracked `vendor/ssh2/`, which is source code: run e2e after changing it.
- Distro icons in `public/app/os-icons.js` use monochrome SVG paths from Simple Icons (CC0-1.0); copy paths from the same version and map `os-release` `ID`s in `ALIASES`.
