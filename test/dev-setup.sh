#!/bin/sh
# 生成本地开发用的 .dev.vars 和测试客户端配置（已存在则跳过）
set -e
cd "$(dirname "$0")/.."
[ -e .dev.vars ] && { echo ".dev.vars 已存在，跳过"; exit 0; }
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
