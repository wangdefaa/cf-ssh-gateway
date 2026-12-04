#!/bin/sh
# 生成本地开发用的 .dev.vars 和测试客户端配置（已存在则跳过）
set -e
cd "$(dirname "$0")/.."
# OAuth 的 e2e 用：一份客户端元数据文档，代替联网去 claude.ai 取。只在本地 dev（回环地址）生效，见 src/oauthroute.ts
CIMD='{"client_id":"https://claude.ai/oauth/mcp-oauth-client-metadata","client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}'
add_cimd() { printf "OAUTH_CIMD_FIXTURE='%s'\n" "$CIMD" >> .dev.vars; }
if [ -e .dev.vars ]; then
  if grep -q '^OAUTH_CIMD_FIXTURE=' .dev.vars; then
    echo ".dev.vars 已存在，跳过"
  else
    add_cimd
    echo ".dev.vars 已存在，补上了 OAUTH_CIMD_FIXTURE（重启 wrangler dev 后生效）"
  fi
  exit 0
fi
python3 -I - <<'PY'
import secrets, base64, json, os
mk = base64.b64encode(secrets.token_bytes(32)).decode()
api = secrets.token_urlsafe(32); admin = secrets.token_urlsafe(32)
with open('.dev.vars', 'w') as f:
    f.write(f'MASTER_KEY="{mk}"\n')
    f.write("API_TOKENS='" + json.dumps({"cli": api}) + "'\n")
    f.write(f'ADMIN_TOKEN="{admin}"\n')
os.chmod('.dev.vars', 0o600)
os.makedirs('test/fixtures', exist_ok=True)
for name, cfg in [('client.json', {"url": "http://127.0.0.1:8787", "token": api}),
                  ('admin.json', {"url": "http://127.0.0.1:8787", "token": admin, "adminToken": admin})]:
    with open(f'test/fixtures/{name}', 'w') as f: json.dump(cfg, f)
    os.chmod(f'test/fixtures/{name}', 0o600)
print("已生成 .dev.vars 和 test/fixtures/{client,admin}.json")
PY
add_cimd
