<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" width="72" height="72" alt="SSH Gateway">
  </picture>
</p>

<h1 align="center">SSH Gateway</h1>

<p align="center"><a href="README.md">中文</a> | English</p>

<p align="center">A self-hosted SSH gateway running on Cloudflare Workers.<br>Manage servers from one web page, share them across AI assistants, and keep an audit trail of every action.</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/wangdefaa/cf-ssh-gateway"><img src="https://deploy.workers.cloudflare.com/button" alt="Deploy to Cloudflare"></a>
</p>

![Machines](docs/images/en/machines.jpg)

One web UI manages machines, the key vault, host key fingerprints and host CAs, API tokens, and the audit log, with an overview dashboard, a multi-tab browser terminal, and English/Chinese support. Machines can authenticate with passwords, private keys, or short-lived OpenSSH user certificates signed per connection, with up to 3 jump hosts and `sudo` / `su` privilege escalation. Private machines without a public IP connect over Cloudflare Tunnel (Workers VPC), and when Cloudflare Access is enabled you can manage VPC bindings right from the Settings page.

AI clients connect through the `cfssh` CLI (packaged as an Agent Skill), MCP, or the HTTP API, with support for multi-step tasks and long-running background commands. Each token can be scoped to specific machines, regex command allowlists or denylists, an expiry time, and a use limit. All credentials are encrypted in your own Cloudflare D1 database, and SSH connections prefer post-quantum key exchange (ML-KEM-768 + X25519). Hosts without a registered fingerprint or a valid host CA certificate are refused; commands write an audit record before execution (fail-closed) with automatic secret redaction; with an optional R2 bucket, you can also enable audit archiving, encrypted command output retention, and terminal recordings.

| Terminal | Tokens | Audit |
|---|---|---|
| ![Terminal](docs/images/en/terminal.jpg) | ![Tokens](docs/images/en/tokens.jpg) | ![Audit](docs/images/en/audit.jpg) |

## Get started

### 1. Deploy

Click the Deploy button above and fill in two secrets when prompted:

```bash
openssl rand -base64 32                  # MASTER_KEY: back it up separately; lost key means lost credentials
openssl rand -base64 32 | tr -d '=+/'    # ADMIN_TOKEN: signs you in to the admin UI
```

The free Workers plan is enough for personal use. For manual deployment and plan limits, see [docs/en/deploy.md](docs/en/deploy.md).

### 2. Add a machine

Open `https://cf-ssh-gateway.<your-subdomain>.workers.dev/`, sign in with `ADMIN_TOKEN`, add a machine, and verify and trust its host key fingerprint.

### 3. Connect your AI

Issue a separate token per client on the Tokens page, then pick one of the methods below (details and `client.json` are in [docs/en/clients.md](docs/en/clients.md)).

**Skill + `cfssh` (recommended)**

Send the prompt below to Claude Code, Codex, or another agent. You paste the token in your own terminal so it never enters the chat; the Help page in the admin UI has a copy with your gateway URL filled in.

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

claude.ai custom connectors sign in via OAuth; see [docs/en/clients.md](docs/en/clients.md#claudeai-custom-connectors).

To put Cloudflare Access in front of the gateway, see [docs/en/access.md](docs/en/access.md).

## Architecture

```
Browser / cfssh / MCP ──HTTPS──► Worker (auth, policy, audit)
                                  │
                                  ▼
                        Durable Object (one per machine, caches SSH connections)
                                  │ TCP / Workers VPC
                                  ▼
                              Target server

D1: machines and credentials (AES-256-GCM), key vault, token hashes, host keys and CAs, audit log
R2 (optional): audit archives, encrypted command output and terminal recordings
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
