# Deploy and upgrade

[中文](../deploy.md) | English

Requires a Cloudflare account. The free Workers plan is enough to run the gateway.

## One-click deploy

Click the Deploy button in the README. Cloudflare forks the repository, provisions D1 and the Durable Object, and asks for two secrets:

```bash
openssl rand -base64 32                  # MASTER_KEY
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN (admin UI sign-in)
```

> **Store `MASTER_KEY` in a password manager.** Without it, credentials in D1 and encrypted command output or recordings in R2 cannot be decrypted.

The build runs `npm run deploy` (applies D1 migrations, then publishes the Worker). Open `https://cf-ssh-gateway.<your-subdomain>.workers.dev/` and sign in with `ADMIN_TOKEN`.

## Manual deploy

```bash
git clone https://github.com/wangdefaa/cf-ssh-gateway.git
cd cf-ssh-gateway
npm install
npx wrangler login
npx wrangler d1 create cf-ssh-gateway                 # copy database_id into wrangler.jsonc
npx wrangler r2 bucket create cf-ssh-gateway-audit    # optional; remove r2_buckets in wrangler.jsonc if unused
openssl rand -base64 32 | npx wrangler secret put MASTER_KEY
openssl rand -base64 32 | tr -d '=+/' | npx wrangler secret put ADMIN_TOKEN
npm run deploy
```

Before deploying, Wrangler runs `scripts/vendor.mjs` (copies xterm.js into `public/vendor/`) and `scripts/patch-ssh2.mjs` (patches ssh2 for OpenSSH certificate support).

### R2 bucket (optional)

The `cf-ssh-gateway-audit` bucket (bound as `ARCHIVE`) powers three optional features toggled on the Settings page:

| Feature | Default | Prefix | What it does |
|---|---|---|---|
| Audit archiving | On | `audit/` | Compresses expired audit rows into `.jsonl.gz` in R2 before deleting from D1; disabling deletes directly |
| Command output retention | Off | `exec/` | Encrypts and saves `exec` output for review on the Audit page; unredacted, see [security.md](security.md#command-output-retention) |
| Terminal recordings | Off | `rec/` | Encrypts web terminal screen output in chunks for replay; contains echoed commands in plain text, see [security.md](security.md#terminal-recordings) |

Enabling R2 requires a payment card on file for account verification, while 10 GB storage, 1M Class A ops, 10M Class B ops, and egress are free each month. To skip R2, remove `r2_buckets` from `wrangler.jsonc`: scheduled cleanup deletes expired rows directly, and output retention and recordings stay disabled. If you previously saved outputs or recordings, removing the binding stops automatic cleanup of `exec/` and `rec/` so delete them manually. Saved output and recordings use keys derived from `MASTER_KEY` and become unreadable if the master key changes.

### Optional secrets

| Variable | Purpose |
|---|---|
| `API_TOKENS` | Static token JSON `{"name": "token"}`; normally issue tokens from the admin UI instead |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | Enables Cloudflare Access JWT verification, see [access.md](access.md) |
| `ACCESS_ADMIN_EMAILS` | Comma-separated emails allowed into the admin UI without `ADMIN_TOKEN` |
| `CF_API_TOKEN` | Cloudflare API token for editing VPC bindings from Settings; only active with Access enabled |
| `CF_ACCOUNT_ID` | Cloudflare account ID paired with `CF_API_TOKEN`; not secret, can go in `wrangler.jsonc` `vars` |
| `CF_SCRIPT_NAME` | Worker name, defaults to `cf-ssh-gateway`; only needed if you changed `name` or deploy with `--env` |

## Upgrade

For manual deployments, pull and redeploy (new migrations run automatically):

```bash
git pull && npm install && npm run deploy
```

For one-click deployments, sync your GitHub fork with upstream and push; Cloudflare rebuilds automatically.

## Free plan limits

Enough for personal use. Free Workers have a 10ms CPU limit per request, while Durable Objects get 30s on both free and paid plans. SSH handshakes, crypto, file transfers, terminals, key generation, and R2 packaging all run inside DOs; the Worker handles auth and DB queries in ~1–4ms.

Daily quotas reset at 00:00 UTC (08:00 Beijing time):

| Quota | Free limit / day | How it is used |
|---|---|---|
| Worker requests | 100k | 1 per API call; ~25 to load the admin UI (static assets go through the Worker) |
| DO requests | 100k | 1 per exec/transfer; 1 per 20 terminal keystrokes/heartbeats |
| DO duration | 13,000 GB-s (~28 hours) | Time connections stay alive; open terminals count continuously, exec caches for 180s |
| D1 reads | 5M rows | Audit page counts at most 1,000 rows per query and paginates by cursor |
| D1 writes | 100k rows | ~3–4 rows per audit entry with indexes; cleanup deletes up to 5,000 rows/run; output retention adds 1 row/exec |

Command output retention adds 1 R2 write per command with output (max 256 KiB compressed, 30 days default). Terminal recordings write at most 1 chunk per minute while active (~64 KiB compressed, up to 2,048 chunks / 8 MiB per session), 1 R2 read per chunk on replay, and 1–2 status updates in D1.

If you keep many web terminals open or run heavy AI workloads, upgrade to Workers Paid ($5/month). Audit logs default to 90 days and prune daily at 19:00 UTC (03:00 Beijing time), configurable on the Settings page.

## Private machines (Workers VPC)

By default the gateway connects over the public internet. For machines on a private network, run a `cloudflared` connector inside that network and route TCP through Workers VPC over Cloudflare Tunnel. Workers VPC is currently free during beta.

1. Create a tunnel and run the connector. The easiest way is in the Cloudflare dashboard: Networking → Tunnels → Create a tunnel, name it (e.g. `home`), and run the generated `cloudflared service install <token>` command on a machine in that network so it starts on boot. Note the tunnel ID if you plan to bind a single tunnel, and keep the tunnel token private. ("Install another connector" on an existing tunnel adds HA replicas, not a new tunnel.)

   For quick testing via CLI (foreground process; set up a service for production):

   ```bash
   cloudflared tunnel login            # writes cert.pem locally (controls all tunnels in the account)
   cloudflared tunnel create home      # note the tunnel ID
   cloudflared tunnel --config home.yml run
   ```

   `home.yml`:

   ```yaml
   tunnel: <tunnel ID>
   credentials-file: /path/to/<tunnel ID>.json
   ingress:
     - service: http_status:404
   # Uncomment if a local proxy blocks QUIC to Cloudflare
   # protocol: http2
   ```

2. Add a binding in `wrangler.jsonc` and redeploy. Binding names must be `VPC` or start with `VPC_` (e.g. `VPC_HOME`).

   Bind the whole account network (recommended). One binding covers all tunnel CIDRs in the account; adding new tunnels later only needs a route, no Worker redeploy:

   ```jsonc
   "vpc_networks": [
     { "binding": "VPC", "network_id": "cf1:network" }
   ]
   ```

   Add routes under Networking → Routes → Create route → Tunnel CIDR (e.g. `192.168.1.0/24`), or via CLI with `cloudflared tunnel route ip add 192.168.1.0/24 home`.

   To limit access to a single tunnel instead (smallest blast radius, but requires redeploying for each tunnel):

   ```jsonc
   "vpc_networks": [
     { "binding": "VPC_HOME", "tunnel_id": "<tunnel ID>" }
   ]
   ```

3. Add the machine in the admin UI: set Connection to "Via VPC", pick the binding, and enter the private host reachable from the connector (e.g. `192.168.1.10`).

If two private networks share overlapping CIDRs (both `192.168.1.0/24`), separate them into Cloudflare One virtual networks and bind each with `"network_id": "cf1:vnet:<vnet ID>"`. When using a jump host inside a private network, set "Via VPC" on the first jump host only. The gateway can reach anything the connector can reach; read [security.md](security.md#private-machines-workers-vpc) before deploying.

You can also add bindings in the Cloudflare dashboard (Worker → Settings → Bindings → Add → VPC network), though the next `wrangler deploy` overwrites them unless they are in `wrangler.jsonc`.

### Configure network bindings in the admin page (optional)

To add, remove, or retarget VPC bindings from the Settings page without editing `wrangler.jsonc`, give the gateway a Cloudflare API token. This grants the gateway permission to modify its own Worker, so read [security.md](security.md#configuring-network-bindings-in-the-admin-page) first. Without it, the VPC section on Settings stays read-only.

This feature **only works behind Cloudflare Access for a human signed in through Access from the admin UI**. Without Access, or with a service token or direct API script, edits are refused.

1. Set up Cloudflare Access per [access.md](access.md).
2. In the Cloudflare dashboard (My Profile → API Tokens), create a custom token:
   - Worker permission: under Resources, select specific Workers and choose only this gateway Worker, with `Individual Workers → Editor`. On older dashboards without per-Worker scoping, fall back to `Account → Workers Scripts → Edit` scoped to this account only (which also covers other Workers in the account). Treat this token with the same sensitivity as full credential access.
   - VPC permission: add `Account → Connectivity Directory → Bind`. Without it, saving fails with error 10196. Binding a raw `tunnel_id` requires `Connectivity Directory Admin` (which can create/delete VPC services); prefer `cf1:network` or `cf1:vnet:<ID>` so `Bind` is enough.
3. Configure the Worker (the token cannot be entered or read from the web UI):

   ```bash
   npx wrangler secret put CF_API_TOKEN
   npx wrangler secret put CF_ACCOUNT_ID     # shown on the Workers overview sidebar; can also live in wrangler.jsonc vars
   ```

   If the Worker name is not `cf-ssh-gateway` (renamed `name` or deployed with `--env`, which yields `<name>-<env>`), also set `CF_SCRIPT_NAME`. Before patching, the gateway checks the built-in `version_metadata` binding to verify `CF_SCRIPT_NAME` points to itself; do not delete that binding.
4. Sign in via Access as an admin and edit networks under Settings → VPC networks. Targets accept `cf1:network`, `cf1:vnet:<ID>`, or a tunnel ID. Networks still used by a machine cannot be deleted, and names cannot be renamed.

**The next `wrangler deploy` (including upgrades and auto-builds) overwrites bindings edited in the web UI.** Either paste the generated `vpc_networks` snippet from Settings into `wrangler.jsonc` (recommended), or click "Reapply" on the Settings page after deploying when drift is detected.

Saving deploys a new Worker version that takes effect in a few seconds; open terminals and cached SSH connections may disconnect. Undo mistakes from Settings or run `npx wrangler rollback <version ID>` (using the `from=` ID in the `vpc.update` audit entry, or omit the ID for the previous version). Cloudflare blocks binding edits while an undeployed version or gradual rollout is active.

## Using certificates (optional)

For larger fleets, certificates remove the need to trust fingerprints per host or copy keys into `authorized_keys`. Security rules are in [security.md](security.md#host-cas).

**Host certificates**: sign each host key with your host CA, load it in `sshd_config`, and register the CA public key and host patterns on the Host keys page:

```bash
# -n lists the host value configured in the gateway (comma-separated if multiple)
ssh-keygen -s host_ca -h -I web-1 -n web-1.example.com,10.0.0.5 -V +52w ssh_host_ed25519_key.pub
# Copy ssh_host_ed25519_key-cert.pub to /etc/ssh/ on the target, add to sshd_config, and reload sshd:
HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub
```

**User certificates**: generate a dedicated key in the Key vault as your user CA (do not reuse a direct-login key), put its public key on targets (e.g. `/etc/ssh/cfssh_user_ca.pub`), add `TrustedUserCAKeys /etc/ssh/cfssh_user_ca.pub` to `sshd_config`, and reload sshd. Select that key on the machine and choose "Short-lived certificate". Each connection then signs a 5-minute certificate scoped strictly to that machine's username.

## Notes

- Cloudflare Workers do not have static egress IPs. If port 22 only allows specific IPs, use Workers VPC above.
- All credentials live in your Cloudflare account. Enable 2FA and restrict Workers edit access to yourself.
