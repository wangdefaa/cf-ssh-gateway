# Deploy and upgrade

[中文](../deploy.md) | English

You need a Cloudflare account. The free Workers plan is enough.

## One-click deploy

Click the Deploy button in the README. Cloudflare forks the repository, creates the D1 database and Durable Object, and asks you for two secrets:

```bash
openssl rand -base64 32                  # MASTER_KEY, the master key
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN, for signing in to the admin page
```

> **Back up `MASTER_KEY` in a password manager.** If you lose it, the encrypted passwords and private keys in D1 cannot be decrypted.

The build runs `npm run deploy` automatically (it applies D1 migrations first, then publishes the Worker). When it finishes, open `https://cf-ssh-gateway.<your-subdomain>.workers.dev/` and sign in with `ADMIN_TOKEN`.

## Manual deploy

```bash
git clone https://github.com/wangdefaa/cf-ssh-gateway.git
cd cf-ssh-gateway
npm install
npx wrangler login
npx wrangler d1 create cf-ssh-gateway        # put the printed database_id into wrangler.jsonc
npx wrangler r2 bucket create cf-ssh-gateway-audit   # bucket for audit archives, command output retention and terminal recordings (optional; remove r2_buckets from wrangler.jsonc to skip)
openssl rand -base64 32 | npx wrangler secret put MASTER_KEY
openssl rand -base64 32 | tr -d '=+/' | npx wrangler secret put ADMIN_TOKEN
npm run deploy
```

Before deploying, wrangler runs `scripts/vendor.mjs`, which copies xterm.js into `public/vendor/`.

### R2 bucket (optional)

The R2 bucket `cf-ssh-gateway-audit` (binding `ARCHIVE`) has two uses, each with a switch on the Settings page:

- **Audit archiving** (on by default once the bucket is configured): before scheduled cleanup deletes expired audit entries, the gateway compresses them in batches as `.jsonl.gz` objects under `audit/` in the bucket and then deletes them from D1. When it is off, cleanup deletes directly.
- **Command output retention** (off by default): encrypts `exec` output and saves it under `exec/` in the bucket, to be viewed on the Audit page. Output can contain secrets, so read [security.md](security.md#command-output-retention) before turning it on.
- **Terminal recordings** (off by default): encrypts what the web terminal shows, chunk by chunk, and saves it under `rec/` in the bucket, to be replayed on the Audit page. Echoed commands appear in plain text in recordings, so read [security.md](security.md#terminal-recordings) before turning it on.

Setup:

- Create the bucket before the first deploy: `npx wrangler r2 bucket create cf-ssh-gateway-audit`.
- Enabling R2 requires a payment card on your Cloudflare account for verification, but staying within the free tier (10 GB storage, 1 million Class A ops, 10 million Class B ops per month, and zero egress fees) incurs no charge.
- If you do not want R2, remove the `r2_buckets` section from `wrangler.jsonc`: scheduled cleanup deletes old entries directly as before, and command output retention and terminal recording cannot be turned on (the Settings page explains why). If you saved output or recordings before, the gateway no longer cleans up `exec/` and `rec/` in the bucket once the binding is removed; delete them yourself.
- Saved output is encrypted with a key derived from `MASTER_KEY`. If `MASTER_KEY` changes, earlier output can no longer be viewed.

### Optional secrets

| Variable | Purpose |
|---|---|
| `API_TOKENS` | Static tokens as JSON `{"name": "token"}`. You can usually just issue tokens in the admin page instead |
| `ACCESS_TEAM_DOMAIN` / `ACCESS_AUD` | Turn on Cloudflare Access JWT verification, see [access.md](access.md) |
| `ACCESS_ADMIN_EMAILS` | Comma-separated emails that skip the admin token after signing in through Access |
| `CF_API_TOKEN` | Cloudflare API token, used to configure VPC network bindings in the admin page, see [below](#configure-network-bindings-in-the-admin-page-optional). Only takes effect with Access turned on |
| `CF_ACCOUNT_ID` | Cloudflare account id, set together with `CF_API_TOKEN`. Not a secret; it can also go into `vars` in `wrangler.jsonc` |
| `CF_SCRIPT_NAME` | The Worker's name, `cf-ssh-gateway` by default. Only needed if you changed `name` in `wrangler.jsonc` or deploy with `--env` (the name becomes `name-environment`) |

## Upgrade

For a manual deployment, pull the code and deploy again. New migrations run automatically:

```bash
git pull && npm install && npm run deploy
```

For a one-click deployment, sync the upstream repository on GitHub and push. Cloudflare rebuilds automatically.

## Free plan limits

Enough for personal use. On the free plan a Worker request gets only 10 ms of CPU, but a Durable Object gets 30 seconds (the same on free and paid). The SSH handshake, encryption, file transfer, terminals and key generation all run in the DO. The Worker only handles auth and database lookups, usually 1–4 ms.

Daily limits reset at 00:00 UTC. Once a limit is hit, the matching operations fail until the reset:

| Item | Free limit per day | How it is used |
|---|---|---|
| Worker requests | 100,000 | 1 per API call; opening the admin page takes about 25 (static assets also go through the Worker) |
| DO requests | 100,000 | 1 per exec or transfer; terminal keystrokes and heartbeats count as 1 per 20 messages |
| DO duration | 13,000 GB-s (about 28 hours) | Connection lifetime; an open terminal keeps billing, and exec keeps the connection alive for 180 seconds by default |
| D1 reads | 5 million rows | The Audit page counts up to 1000 rows per load; paging uses a cursor |
| D1 writes | 100,000 rows | Each audit entry with its indexes is about 3–4 rows; the scheduled cleanup deletes at most 5000 entries per run; with command output retention on, each command writes 1 more row |

With command output retention on, each command that has output also makes one R2 write (counted in the 1 million Class A ops per month). An object is at most 256 KiB and is kept for 30 days by default. With terminal recording on, a terminal with continuous output writes at most one object a minute (about 64 KiB per chunk when output is heavy), up to 2048 objects and 8 MiB per recording; replaying a recording makes one read per chunk. Each session writes its marker to D1 only once or twice.

If you keep several web terminals open (they use DO duration), or you have many machines and AI clients run commands often enough to approach 100,000 requests or writes, upgrade to Workers Paid ($5/month). Audit entries are kept for 90 days by default and cleaned up daily at 19:00 UTC. You can change this on the Settings page.

## Private machines (Workers VPC)

By default the gateway connects to machines directly over the internet. Machines without a public address (at home, on an office network) can be reached through a Cloudflare Tunnel: run the connector `cloudflared` on a machine inside the private network, and the gateway uses Workers VPC to deliver the TCP connection to the far side of the tunnel. Workers VPC is in beta and free for now; pricing after general availability has not been announced.

1. Create a tunnel and run the connector on a machine inside the private network. Creating it in the Cloudflare dashboard is recommended:

   - Go to Networking → Tunnels → Create a tunnel, give it a name (such as `home`), pick the private machine's operating system, and run the install command the page gives you (something like `cloudflared service install <token>`) on that machine. The connector is installed as a system service and starts on boot.
   - Once the page shows it connected, you are done. Note the tunnel id; you need it to bind a single tunnel.
   - The machine only holds this tunnel's token. The token is the key to this tunnel, so keep it private.

   The install command shown on an existing tunnel's page (for adding a replica) adds another connector to that tunnel for high availability. It does not create a new tunnel.

   For a quick test you can also create one from the command line:

   ```bash
   cloudflared tunnel login            # leaves cert.pem on this machine, which can manage every tunnel in the account
   cloudflared tunnel create home      # note the tunnel id it prints
   cloudflared tunnel --config home.yml run
   ```

   `home.yml`:

   ```yaml
   tunnel: <tunnel id>
   credentials-file: /path/to/<tunnel id>.json
   ingress:
     - service: http_status:404
   # Add this line if a local proxy keeps QUIC from reaching Cloudflare
   # protocol: http2
   ```

   This runs the connector in the foreground, so it stops when the terminal closes. For real use you would still have to set it up as a service yourself.

2. Add a binding to `wrangler.jsonc`. The binding name must start with `VPC` (`VPC`, `VPC_HOME`, `VPC_OFFICE`…). Then run `npm run deploy`. There are two ways to write it; the first is recommended:

   - **Bind the whole account network** (recommended): one binding reaches every subnet that any tunnel in the account announces. Adding tunnels or machines later needs no config change or redeploy; just add a subnet route to the tunnel:

     ```jsonc
     "vpc_networks": [
       { "binding": "VPC", "network_id": "cf1:network" }
     ]
     ```

     To add a subnet route, go to Networking → Routes → Create route → Tunnel CIDR in the dashboard, pick this tunnel, and enter the subnet it serves, such as `192.168.1.0/24`. For a tunnel created from the command line you can also run `cloudflared tunnel route ip add 192.168.1.0/24 home`.

   - **Bind a single tunnel**: reaches only the far side of this one tunnel, the narrowest scope. Each tunnel needs its own binding, and adding a tunnel means editing the config and deploying again:

     ```jsonc
     "vpc_networks": [
       { "binding": "VPC_HOME", "tunnel_id": "<tunnel id>" }
     ]
     ```

3. In the machine form, set Connection to "Via VPC", pick the network (`VPC` or `VPC_HOME` above), and enter the host address as seen from the connector's network, such as `192.168.1.10`.

If several sites use overlapping subnets (all `192.168.1.0/24`), `cf1:network` cannot tell them apart: create separate virtual networks in Cloudflare One and bind each with `"network_id": "cf1:vnet:<virtual network id>"`. If the private network has a jump host, you can set only the jump host to "Via VPC" and route the other machines through it as usual. Whatever the connector can reach, the gateway can reach, so read [security.md](security.md#private-machines-workers-vpc) before deploying.

If you would rather not edit `wrangler.jsonc`, you can add the binding in the Cloudflare dashboard: this Worker → Settings → Bindings → Add → VPC Network, then enter the binding name and the network (or tunnel). It works the same as `wrangler.jsonc`, but the next `wrangler deploy` overwrites it, so add the same entry to `wrangler.jsonc` as well.

### Configure network bindings in the admin page (optional)

In step 2 above, every new binding means editing `wrangler.jsonc` and deploying again. You can let the gateway do it instead: add and remove bindings and change targets under "VPC networks" on the Settings page, and the change takes effect a few seconds after saving. The price is that the gateway holds a Cloudflare API token that can change the Worker. Read [security.md](security.md#configuring-network-bindings-in-the-admin-page) before deciding. If you do not turn it on, there is nothing to configure and the card is read-only.

**It only works with Cloudflare Access turned on, and only a person signed in to Access can make changes, from the admin page.** Without `ACCESS_TEAM_DOMAIN` and `ACCESS_AUD`, nothing can be changed even with the token configured. An Access service token (the kind the CLI and MCP use) does not count as a signed-in person, and calling the API directly from a script or the command line does not work either.

1. Turn on Cloudflare Access as described in [access.md](access.md).
2. In the Cloudflare dashboard, go to My Profile → API Tokens and create a custom token:
   - For resources, choose specific Workers and select only the gateway's Worker (named `cf-ssh-gateway` by default).
   - For the Worker, grant only Individual Workers → Editor. Do not select the account-wide Workers Editor or Workers Scripts Edit, which can change every Worker in the account.
   - If your dashboard still shows the older form without specific Workers, fall back to Account → Workers Scripts → Edit with account resources limited to the gateway's account; other Workers in that account are then within its reach too.
   - This permission can change the Worker's code and bindings, which means access to every credential in the gateway. A leaked token is about as bad as a stolen Cloudflare account, so guard it accordingly.
   - Also add the account permission Account → Connectivity Directory → Bind. Workers permissions alone are not enough: adding a VPC binding fails with 10196 (credentials are not authorized for the requested VPC resource).
   - Binding a single tunnel directly (`tunnel_id`) needs Connectivity Directory Admin instead, which can also create and delete Workers VPC services and is far broader. So bind `cf1:network` (or `cf1:vnet:<id>`) and give the token only Bind.
3. Give it to the Worker. This is the only way to set the token; the admin page can neither enter nor show it:

   ```bash
   npx wrangler secret put CF_API_TOKEN
   npx wrangler secret put CF_ACCOUNT_ID     # the account id, shown on the right of the Workers overview page
   ```

   `CF_ACCOUNT_ID` is not a secret, so it can also go into `wrangler.jsonc`: `"vars": { "CF_ACCOUNT_ID": "<account id>" }`, then deploy again.

   If the Worker's name is not `cf-ssh-gateway`, also set `CF_SCRIPT_NAME`: that is the case when you changed `name` in `wrangler.jsonc`, or when you deploy with `wrangler deploy --env <environment>`, which makes the name `<name>-<environment>`, such as `cf-ssh-gateway-staging`. A wrong value cannot change another Worker: before every change the gateway confirms that this name is itself, and refuses if it is not. This check uses the `version_metadata` binding in `wrangler.jsonc` (included in the repository), so keep it if you maintain your own config.
4. Sign in to Access and open the Settings page with an admin identity, and "VPC networks" becomes editable. A target is `cf1:network` (the whole account network), `cf1:vnet:<virtual network id>`, or a tunnel id. A network still used by machines cannot be removed, and bindings cannot be renamed: you can only add, remove, or change the target. Every change is audited (`vpc.update`), with the new version id and the version id from before the change on success.

**The next `wrangler deploy` overwrites bindings configured in the admin page.** On deploy, Cloudflare rebuilds all bindings from `wrangler.jsonc`; VPC bindings not written there are gone, and machines using them fail with "Network X is not configured". Upgrades (`npm run deploy`) and the automatic builds of one-click deployments count too. Two ways to handle it:

- **Write them into `wrangler.jsonc`** (recommended): the Settings page gives a `vpc_networks` snippet matching what the admin page has. Paste it into `wrangler.jsonc` and deploy, and the two stay in sync. One-click users edit `wrangler.jsonc` in their own fork.
- **Reapply after deploying**: the gateway remembers the list last applied from the admin page. After a deploy, open the Settings page; it says the deploy overwrote the networks configured in the admin page, and "Reapply" restores them.

Saving publishes a new version, so open terminals and cached connections may be dropped, as with any deploy. If you got it wrong, change it back in the admin page, or roll back to the version from before the change: `npx wrangler rollback <version id>`, where the version id is the one after `from=` in the result of that `vpc.update` audit entry. `npx wrangler rollback` without an argument also goes back to the previous version.

While there is an undeployed version (uploaded with `wrangler versions upload` but not deployed) or a gradual rollout in progress, Cloudflare does not allow bindings to be changed; the admin page tells you to deploy first.

## Notes

- Workers egress IPs are not fixed. If a target machine allows port 22 only from specific IPs, the gateway cannot connect. Use Workers VPC above instead.
- Your Cloudflare account holds all the credentials. Turn on two-step verification and keep Workers edit permission to yourself.
