<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" width="72" height="72" alt="SSH Gateway">
  </picture>
</p>

<h1 align="center">SSH Gateway</h1>

<p align="center"><a href="README.md">中文</a> | English</p>

<p align="center">A self-hosted SSH gateway that runs on Cloudflare Workers.<br>Manage servers from one web page, share the same machines with every AI assistant, and keep a full record of every action.</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/wangdefaa/cf-ssh-gateway"><img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare"></a>
</p>

![Machines](docs/images/en/machines.jpg)

One web page manages machines, the key vault, host key fingerprints, tokens and the audit log. It includes an overview dashboard, a multi-tab browser terminal, up to 3 levels of jump hosts, and `sudo` / `su` privilege escalation. Machines without a public address can be reached through a Cloudflare Tunnel (Workers VPC); with Access turned on, the networks can be configured on the Settings page. For AI clients it provides the `cfssh` command line (packaged as an Agent Skill), MCP and an HTTP API. Each token can be limited to specific machines, a command allowlist or denylist (regular expressions), an expiry time, and a maximum number of uses. The audit log can be filtered by keyword, identity, time and more, and exported as CSV or JSON Lines. Optionally, the output of every command can be encrypted and saved for later review. The admin UI is available in English and Chinese.

All credentials are encrypted in your own Cloudflare D1 database. The gateway refuses any host whose fingerprint is not registered. It writes an audit entry before running a command and refuses the command if the write fails. Passwords and tokens are redacted automatically.

| Terminal | Tokens | Audit |
|---|---|---|
| ![Terminal](docs/images/en/terminal.jpg) | ![Tokens](docs/images/en/tokens.jpg) | ![Audit](docs/images/en/audit.jpg) |

## Get started

### 1. Deploy

Click the Deploy button above and fill in two secrets when prompted:

```bash
openssl rand -base64 32                  # MASTER_KEY. Back it up separately; without it the credentials cannot be decrypted
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN, used to sign in to the admin web page
```

The free Workers plan is enough for personal use. For manual deployment and free-plan limits, see [docs/en/deploy.md](docs/en/deploy.md).

### 2. Add a machine

Open `https://cf-ssh-gateway.<your-subdomain>.workers.dev/` and sign in with `ADMIN_TOKEN`. Create a machine, check its host key fingerprint, then trust it.

### 3. Connect your AI

On the Tokens page, issue a separate token for each client, then pick one of the options below. For details and `client.json`, see [docs/en/clients.md](docs/en/clients.md).

**Skill + `cfssh` (recommended)**

Send the text below to an AI agent such as Claude Code or Codex. You paste the token into your own terminal, so it never passes through the chat. The Help page in the admin UI has a version with your gateway URL filled in.

```text
Install the SSH Gateway skill for me (the cfssh command line is part of the skill and needs Python 3.8+):
1. Install the skills/cf-ssh-gateway directory from the https://github.com/wangdefaa/cf-ssh-gateway repository into your skills directory (for Claude Code, ~/.claude/skills/cf-ssh-gateway). You can run git clone --depth 1 into a temporary directory, copy the folder, then delete the temporary directory.
2. Run python3 <skill dir>/scripts/cfssh.py --version to confirm it works.
3. Replace the placeholder in the command below with the real path and give it to me. I will run it in my own terminal and paste the token there. Do not ask me to send the token to you:
   python3 <skill dir>/scripts/cfssh.py init --url https://cf-ssh-gateway.<your-subdomain>.workers.dev --token-stdin
4. After I say it is done, run python3 <skill dir>/scripts/cfssh.py list and confirm it lists my machines.
```

**MCP**

```bash
claude mcp add --transport http cf-ssh https://cf-ssh-gateway.<your-subdomain>.workers.dev/mcp \
  --header "Authorization: Bearer <token>"
```

To add another sign-in layer in front of the admin page, see [docs/en/access.md](docs/en/access.md).

## Architecture

```
Browser / cfssh / MCP ──HTTPS──► Worker (auth, policy, audit)
                                  │
                                  ▼
                        Durable Object (one per machine, caches SSH connections)
                                  │ TCP
                                  ▼
                              Target server

D1: machines and credentials (AES-256-GCM), key vault, token hashes, host keys, audit log
R2 (optional): audit archives, saved command output and terminal recordings (encrypted)
```

## Documentation

- [Deploy and upgrade](docs/en/deploy.md)
- [Cloudflare Access](docs/en/access.md)
- [Clients and API](docs/en/clients.md)
- [Security model](docs/en/security.md)
- [Admin API and terminal protocol](docs/en/web-ui-api.md)
- [Development and testing](docs/en/development.md)

## License

[MIT](LICENSE)
