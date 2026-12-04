// 管理网页相关接口的端到端测试：API token（含机器范围和命令名单）、密钥库、安装公钥、测试连接、交互式终端、静态资源。
// 前置条件同 test/e2e.mjs：./test/sshd/up.sh、npm run db:migrate:local、npm run dev。
// 用法：node test/e2e-ui.mjs
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FX = path.join(ROOT, 'test', 'fixtures');
const admin = JSON.parse(fs.readFileSync(path.join(FX, 'admin.json'), 'utf8'));
const client = JSON.parse(fs.readFileSync(path.join(FX, 'client.json'), 'utf8'));
const U = admin.url;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'cfssh-e2e-ui-'));
const RUN = Date.now().toString(36);
const SSHD = 'cf-ssh-gateway-testsshd';

let passed = 0;
const failures = [];
async function t(name, fn) {
  const t0 = Date.now();
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name} (${Date.now() - t0}ms)`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  }
}

async function api(method, p, { token = admin.token, json } = {}) {
  const res = await fetch(U + p, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(json ? { 'content-type': 'application/json' } : {}) },
    body: json ? JSON.stringify(json) : undefined,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { status: res.status, data, headers: res.headers };
}

const ok = (r, status = 200) => assert.equal(r.status, status, JSON.stringify(r.data));
const fx = (f) => fs.readFileSync(path.join(FX, f), 'utf8');
const sshFp = (pubLine) => {
  const f = path.join(TMP, `k-${crypto.randomUUID()}.pub`);
  fs.writeFileSync(f, pubLine + '\n');
  return execFileSync('ssh-keygen', ['-lf', f], { encoding: 'utf8' }).split(' ')[1];
};
const authorizedKeys = () => execFileSync('docker', ['exec', SSHD, 'cat', '/home/tester/.ssh/authorized_keys'], { encoding: 'utf8' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const until = async (fn, ms = 15_000, what = '条件') => {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`等待${what}超时`);
};

/** 直接在本地 D1 上执行 SQL（和 npm run dev 用的是同一个库），返回最后一条语句的结果行 */
const d1 = (sql) => {
  const out = execFileSync('npx', ['wrangler', 'd1', 'execute', 'DB', '--local', '--json', '--command', sql], {
    cwd: ROOT,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'ignore'],
  });
  const res = JSON.parse(out);
  return res[res.length - 1]?.results ?? [];
};
const DAY = 86_400_000;

/** 浏览器式 WebSocket（Node 自带），收集输出和控制消息 */
function openShell(ticket, { cols = 80, rows = 24, lang } = {}) {
  const ws = new WebSocket(`${U.replace(/^http/, 'ws')}/v1/shell?ticket=${encodeURIComponent(ticket)}&cols=${cols}&rows=${rows}${lang ? `&lang=${lang}` : ''}`);
  ws.binaryType = 'arraybuffer';
  const dec = new TextDecoder();
  const s = { ws, out: '', msgs: [], opened: false, closed: false, closeCode: null, error: false };
  ws.addEventListener('open', () => (s.opened = true));
  ws.addEventListener('message', (ev) => {
    if (typeof ev.data === 'string') s.msgs.push(JSON.parse(ev.data));
    else s.out += dec.decode(new Uint8Array(ev.data), { stream: true });
  });
  ws.addEventListener('close', (ev) => {
    s.closed = true;
    s.closeCode = ev.code;
  });
  ws.addEventListener('error', () => (s.error = true));
  s.send = (m) => ws.send(JSON.stringify(m));
  s.has = (type) => s.msgs.find((m) => m.t === type);
  return s;
}

/** 手工发 WebSocket 握手，只看服务端返回的状态码（可以自定义 Origin） */
function rawUpgrade(query, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(`${U}/v1/shell?${query}`, {
      headers: {
        Connection: 'Upgrade',
        Upgrade: 'websocket',
        'Sec-WebSocket-Key': crypto.randomBytes(16).toString('base64'),
        'Sec-WebSocket-Version': '13',
        ...headers,
      },
    });
    req.on('upgrade', (res, socket) => {
      socket.destroy();
      resolve({ status: 101 });
    });
    req.on('response', (res) => {
      let body = '';
      res.on('data', (d) => (body += d));
      res.on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

async function ticketFor(connection) {
  const r = await api('POST', '/v1/admin/shell/ticket', { json: { connection } });
  ok(r);
  return r.data.ticket;
}

// ---------- 准备 ----------
const base = { host: '127.0.0.1', port: 2222, username: 'tester' };
// 网关优先协商 RSA 主机公钥（256 位曲线排在后面），没指定类型时登记的是 RSA 那把
const hostFp = execFileSync('docker', ['exec', SSHD, 'ssh-keygen', '-lf', '/etc/ssh/ssh_host_rsa_key.pub'], { encoding: 'utf8' }).split(' ')[1];
const C = {
  pw: `ui-pw-${RUN}`,
  pw2: `ui-pw2-${RUN}`,
  wl: `ui-wl-${RUN}`,
  bl: `ui-bl-${RUN}`,
  bad: `ui-badpw-${RUN}`,
  unk: `ui-unknown-${RUN}`,
  kid: `ui-keyid-${RUN}`,
};
console.log('准备连接…');
for (const [name, body] of [
  [C.pw, { ...base, password: 'testpass123' }],
  [C.pw2, { ...base, password: 'testpass123' }],
  [C.wl, { ...base, password: 'testpass123', commandWhitelist: ['^echo\\s'] }],
  [C.bl, { ...base, password: 'testpass123', commandBlacklist: ['^rm\\s'] }],
  [C.bad, { ...base, password: 'wrong-password' }],
  // localhost 和 127.0.0.1 在 known_hosts 里是不同的主机，用来制造“未登记”
  [C.unk, { ...base, host: 'localhost', password: 'testpass123' }],
]) {
  ok(await api('PUT', `/v1/admin/connections/${encodeURIComponent(name)}`, { json: body }));
}
await api('POST', '/v1/admin/known-hosts/delete', { json: { host: 'localhost', port: 2222 } });
{
  const p = await api('POST', '/v1/admin/probe', { json: { connection: C.pw, keyTypes: ['ssh-rsa'] } });
  ok(p);
  if (p.data.registered === 'none') ok(await api('POST', '/v1/trust-host', { json: { connection: C.pw, fingerprint: hostFp } }));
  else assert.equal(p.data.registered, 'match', '127.0.0.1:2222 的登记记录与测试 sshd 不一致');
}

console.log('\n账号与静态资源');
await t('whoami：管理 token', async () => {
  const r = await api('GET', '/v1/whoami');
  ok(r);
  assert.equal(r.data.admin, true);
  assert.match(r.data.version, /^\d+\.\d+\.\d+$/);
});
await t('whoami：API token 不是管理员', async () => {
  const r = await api('GET', '/v1/whoami', { token: client.token });
  ok(r);
  assert.equal(r.data.admin, false);
});
await t('未登录访问 /v1/* 返回 401，未知静态路径 404', async () => {
  assert.equal((await fetch(U + '/v1/whoami')).status, 401);
  assert.equal((await fetch(U + '/no-such-page.html')).status, 404);
});
if (fs.existsSync(path.join(ROOT, 'public', 'index.html'))) {
  await t('首页带 CSP 等安全头，xterm 资源可加载', async () => {
    const r = await fetch(U + '/');
    assert.equal(r.status, 200);
    assert.match(r.headers.get('content-type') || '', /text\/html/);
    const csp = r.headers.get('content-security-policy') || '';
    assert.match(csp, /script-src 'self'/);
    assert.match(csp, /frame-ancestors 'none'/);
    assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    for (const p of ['/app/main.js', '/vendor/xterm.mjs', '/vendor/addon-fit.mjs', '/vendor/xterm.css']) {
      assert.equal((await fetch(U + p)).status, 200, p);
    }
  });
} else console.log('  - 跳过首页检查（public/index.html 还不存在）');

console.log('\nAPI token');
let issued;
await t('API token 不能管理 token（403）', async () => {
  assert.equal((await api('GET', '/v1/admin/tokens', { token: client.token })).status, 403);
  assert.equal((await api('POST', '/v1/admin/tokens', { token: client.token, json: { name: 'x' } })).status, 403);
});
await t('签发 token：明文只返回一次，列表里只有前缀', async () => {
  const r = await api('POST', '/v1/admin/tokens', { json: { name: `laptop-${RUN}` } });
  ok(r, 201);
  issued = r.data;
  assert.match(issued.token, /^cfs_[A-Za-z0-9_-]{43}$/);
  assert.equal(issued.prefix, issued.token.slice(0, 8));
  const list = await api('GET', '/v1/admin/tokens');
  ok(list);
  assert.ok(!JSON.stringify(list.data).includes(issued.token));
  const row = list.data.find((x) => x.id === issued.id);
  assert.equal(row.source, 'd1');
  assert.equal(row.revokedAt, null);
  assert.ok(list.data.some((x) => x.source === 'secret' && x.name === 'cli' && x.id === null));
});
await t('签发的 token 可调用 API，不能调用管理接口；记录最近使用时间', async () => {
  const r = await api('GET', '/v1/connections', { token: issued.token });
  ok(r);
  assert.ok(r.data.some((c) => c.name === C.pw));
  const ex = await api('POST', '/v1/exec', { token: issued.token, json: { connection: C.pw, command: 'echo via-issued' } });
  ok(ex);
  assert.equal(ex.data.stdout, 'via-issued\n');
  assert.equal((await api('GET', '/v1/admin/connections', { token: issued.token })).status, 403);
  assert.equal((await api('POST', '/v1/admin/shell/ticket', { token: issued.token, json: { connection: C.pw } })).status, 403);
  await sleep(300);
  const row = (await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === issued.id);
  assert.ok(row.lastUsedAt && row.lastUsedAt >= issued.createdAt, JSON.stringify(row));
  const audit = await api('GET', `/v1/admin/audit?limit=50&connection=${encodeURIComponent(C.pw)}`);
  assert.ok(audit.data.some((a) => a.actor === `laptop-${RUN}` && a.action === 'exec'), '审计里记录 token 名');
});
await t('token 名冲突与非法名字', async () => {
  assert.equal((await api('POST', '/v1/admin/tokens', { json: { name: `laptop-${RUN}` } })).status, 409);
  assert.equal((await api('POST', '/v1/admin/tokens', { json: { name: 'admin' } })).status, 409);
  assert.equal((await api('POST', '/v1/admin/tokens', { json: { name: 'cli' } })).status, 409);
  for (const name of ['', 'a b', 'x(y)', 'x'.repeat(65), 'a\nb', 12]) {
    assert.equal((await api('POST', '/v1/admin/tokens', { json: { name } })).status, 400, JSON.stringify(name));
  }
});
await t('吊销后立即失效，名字可以重新使用', async () => {
  ok(await api('DELETE', `/v1/admin/tokens/${issued.id}`));
  assert.equal((await api('GET', '/v1/connections', { token: issued.token })).status, 401);
  assert.equal((await api('DELETE', `/v1/admin/tokens/${issued.id}`)).status, 404);
  assert.equal((await api('DELETE', '/v1/admin/tokens/bad id')).status, 400);
  const row = (await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === issued.id);
  assert.ok(row.revokedAt);
  const again = await api('POST', '/v1/admin/tokens', { json: { name: `laptop-${RUN}` } });
  ok(again, 201);
  ok(await api('DELETE', `/v1/admin/tokens/${again.data.id}`));
});
await t('伪造格式正确的 token 返回 401', async () => {
  const fake = 'cfs_' + crypto.randomBytes(32).toString('base64url');
  assert.equal((await api('GET', '/v1/connections', { token: fake })).status, 401);
});

console.log('\n密钥库');
let gen;
let imp;
await t('API token 不能访问密钥库（403）', async () => {
  assert.equal((await api('GET', '/v1/admin/keys', { token: client.token })).status, 403);
});
await t('默认生成 P-384：公钥格式正确，指纹与 ssh-keygen 一致', async () => {
  const r = await api('POST', '/v1/admin/keys', { json: { name: `gen-${RUN}`, generate: true, comment: `cfssh-e2e-${RUN}` } });
  ok(r, 201);
  gen = r.data;
  assert.equal(gen.keyType, 'ecdsa-sha2-nistp384');
  assert.match(gen.publicKey, new RegExp(`^ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQ[A-Za-z0-9+/=]+ cfssh-e2e-${RUN}$`));
  assert.equal(sshFp(gen.publicKey), gen.fingerprint);
  assert.equal(gen.encrypted, false);
  assert.deepEqual(gen.usedBy, []);
});
await t('生成 Ed25519 / ECDSA / RSA：类型和指纹正确，装到机器后能用这把密钥登录', async () => {
  const want = {
    ed25519: 'ssh-ed25519',
    'ecdsa-p256': 'ecdsa-sha2-nistp256',
    'ecdsa-p384': 'ecdsa-sha2-nistp384',
    'ecdsa-p521': 'ecdsa-sha2-nistp521',
    'rsa-2048': 'ssh-rsa',
    'rsa-3072': 'ssh-rsa',
  };
  for (const [algorithm, keyType] of Object.entries(want)) {
    const r = await api('POST', '/v1/admin/keys', { json: { name: `alg-${algorithm}-${RUN}`, generate: true, algorithm, comment: `cfssh-e2e-${RUN}` } });
    ok(r, 201);
    assert.equal(r.data.keyType, keyType, algorithm);
    assert.equal(sshFp(r.data.publicKey), r.data.fingerprint, algorithm);
    if (algorithm.startsWith('rsa-')) {
      const bits = execFileSync('ssh-keygen', ['-lf', '/dev/stdin'], { input: r.data.publicKey + '\n', encoding: 'utf8' }).split(' ')[0];
      assert.equal(bits, algorithm.slice(4));
    }
    const ins = await api('POST', `/v1/admin/keys/${r.data.id}/install`, { json: { connection: C.pw2, switchAuth: false } });
    ok(ins);
    assert.equal(ins.data.verified, true, algorithm);
    ok(await api('DELETE', `/v1/admin/keys/${r.data.id}`));
  }
  const bad = await api('POST', '/v1/admin/keys', { json: { name: `alg-bad-${RUN}`, generate: true, algorithm: 'dsa' } });
  assert.equal(bad.status, 400);
  const noGen = await api('POST', '/v1/admin/keys', { json: { name: `alg-bad-${RUN}`, privateKey: fx('id_ed25519'), algorithm: 'rsa-2048' } });
  assert.equal(noGen.status, 400);
});
await t('导入 ed25519 / RSA 私钥，指纹与本地公钥一致', async () => {
  const r = await api('POST', '/v1/admin/keys', { json: { name: `imp-${RUN}`, privateKey: fx('id_ed25519') } });
  ok(r, 201);
  imp = r.data;
  assert.equal(imp.fingerprint, sshFp(fx('id_ed25519.pub').trim()));
  assert.equal(imp.comment, 'test-ed25519');
  const rsa = await api('POST', '/v1/admin/keys', { json: { name: `rsa-${RUN}`, privateKey: fx('id_rsa'), comment: 'my rsa' } });
  ok(rsa, 201);
  assert.equal(rsa.data.keyType, 'ssh-rsa');
  assert.equal(rsa.data.fingerprint, sshFp(fx('id_rsa.pub').trim()));
  assert.match(rsa.data.publicKey, / my rsa$/);
  ok(await api('DELETE', `/v1/admin/keys/${rsa.data.id}`));
});
await t('导入时注释里的换行和控制字符被替换，列表里的注释和公钥一致', async () => {
  const r = await api('POST', '/v1/admin/keys', { json: { name: `cc-${RUN}`, privateKey: fx('id_rsa'), comment: ' a\nb\tc ' } });
  ok(r, 201);
  assert.equal(r.data.comment, 'a b c');
  assert.match(r.data.publicKey, /^ssh-rsa \S+ a b c$/);
  const listed = (await api('GET', '/v1/admin/keys')).data.find((k) => k.id === r.data.id);
  assert.equal(listed.comment, 'a b c');
  ok(await api('DELETE', `/v1/admin/keys/${r.data.id}`));
});
await t('带口令的私钥：缺口令、错口令 400，正确口令成功', async () => {
  const a = await api('POST', '/v1/admin/keys', { json: { name: `pass-${RUN}`, privateKey: fx('id_ed25519_pass') } });
  assert.equal(a.status, 400);
  assert.match(a.data.error, /口令/);
  const b = await api('POST', '/v1/admin/keys', { json: { name: `pass-${RUN}`, privateKey: fx('id_ed25519_pass'), passphrase: 'nope' } });
  assert.equal(b.status, 400);
  assert.match(b.data.error, /口令/);
  const c = await api('POST', '/v1/admin/keys', { json: { name: `pass-${RUN}`, privateKey: fx('id_ed25519_pass'), passphrase: 'keypass789' } });
  ok(c, 201);
  assert.equal(c.data.encrypted, true);
  assert.equal(c.data.fingerprint, sshFp(fx('id_ed25519_pass.pub').trim()));
  ok(await api('DELETE', `/v1/admin/keys/${c.data.id}`));
});
await t('非法私钥、重名、参数冲突', async () => {
  assert.equal((await api('POST', '/v1/admin/keys', { json: { name: `x-${RUN}`, privateKey: 'not a key' } })).status, 400);
  assert.equal(
    (await api('POST', '/v1/admin/keys', { json: { name: `x-${RUN}`, privateKey: '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n' } })).status,
    400,
  );
  assert.equal((await api('POST', '/v1/admin/keys', { json: { name: `gen-${RUN}`, generate: true } })).status, 409);
  assert.equal((await api('POST', '/v1/admin/keys', { json: { name: `y-${RUN}`, generate: true, privateKey: fx('id_ed25519') } })).status, 400);
  assert.equal((await api('POST', '/v1/admin/keys', { json: { name: 'has space', generate: true } })).status, 400);
  assert.equal((await api('POST', '/v1/admin/keys', { json: { name: `z-${RUN}` } })).status, 400);
});
await t('任何接口都不返回私钥', async () => {
  const s = JSON.stringify((await api('GET', '/v1/admin/keys')).data) + JSON.stringify((await api('GET', '/v1/admin/connections')).data);
  assert.ok(!/PRIVATE KEY|secret_ct|secret_iv|keypass789/.test(s));
});
await t('连接引用密钥库的密钥：可执行命令，列表显示密钥名', async () => {
  ok(await api('PUT', `/v1/admin/connections/${encodeURIComponent(C.kid)}`, { json: { ...base, keyId: imp.id } }));
  const r = await api('POST', '/v1/exec', { json: { connection: C.kid, command: 'echo key-$(id -un)' } });
  ok(r);
  assert.equal(r.data.stdout, 'key-tester\n');
  const row = (await api('GET', '/v1/admin/connections')).data.find((c) => c.name === C.kid);
  assert.deepEqual([row.authType, row.keyId, row.keyName], ['key', imp.id, `imp-${RUN}`]);
  assert.deepEqual((await api('GET', '/v1/admin/keys')).data.find((k) => k.id === imp.id).usedBy, [C.kid]);
});
await t('引用密钥库的连接改 host 不需要重新提供凭据；凭据参数互斥；不存在的 keyId 被拒', async () => {
  ok(await api('PUT', `/v1/admin/connections/${encodeURIComponent(C.kid)}`, { json: { ...base, host: 'localhost' } }));
  ok(await api('PUT', `/v1/admin/connections/${encodeURIComponent(C.kid)}`, { json: { ...base } }));
  assert.equal((await api('POST', '/v1/exec', { json: { connection: C.kid, command: 'true' } })).status, 200);
  const both = await api('PUT', `/v1/admin/connections/${encodeURIComponent(C.kid)}`, { json: { ...base, keyId: imp.id, password: 'x' } });
  assert.equal(both.status, 400);
  const missing = await api('PUT', `/v1/admin/connections/x-${RUN}`, { json: { ...base, keyId: 'k_doesnotexist000' } });
  assert.equal(missing.status, 400);
  assert.match(missing.data.error, /密钥不存在/);
  assert.equal((await api('PUT', `/v1/admin/connections/x-${RUN}`, { json: { ...base, keyId: '../etc' } })).status, 400);
});
await t('删除仍被使用的密钥返回 409 和 usedBy', async () => {
  const r = await api('DELETE', `/v1/admin/keys/${imp.id}`);
  assert.equal(r.status, 409);
  assert.deepEqual(r.data.usedBy, [C.kid]);
  assert.equal((await api('DELETE', '/v1/admin/keys/k_doesnotexist000')).status, 404);
  assert.equal((await api('DELETE', '/v1/admin/keys/bad')).status, 400);
});

console.log('\n安装公钥');
await t('API token 不能安装公钥（403）', async () => {
  const r = await api('POST', `/v1/admin/keys/${gen.id}/install`, { token: client.token, json: { connection: C.pw } });
  assert.equal(r.status, 403);
});
await t('安装生成的公钥并切换登录方式，之后用密钥登录', async () => {
  const r = await api('POST', `/v1/admin/keys/${gen.id}/install`, { json: { connection: C.pw } });
  ok(r);
  assert.deepEqual(r.data, { ok: true, installed: 'added', verified: true, switched: true });
  const lines = authorizedKeys().split('\n').filter((l) => l.includes(gen.publicKey.split(' ')[1]));
  assert.equal(lines.length, 1);
  assert.equal(lines[0], gen.publicKey);
  const row = (await api('GET', '/v1/admin/connections')).data.find((c) => c.name === C.pw);
  assert.deepEqual([row.authType, row.keyId], ['key', gen.id]);
  const ex = await api('POST', '/v1/exec', { json: { connection: C.pw, command: 'echo switched' } });
  ok(ex);
  assert.equal(ex.data.stdout, 'switched\n');
  const audit = (await api('GET', `/v1/admin/audit?limit=20&connection=${encodeURIComponent(C.pw)}`)).data;
  assert.ok(audit.some((a) => a.action === 'key.install' && /installed=added/.test(a.outcome)));
});
await t('重复安装返回 exists，不会写第二行', async () => {
  const r = await api('POST', `/v1/admin/keys/${gen.id}/install`, { json: { connection: C.pw } });
  ok(r);
  assert.equal(r.data.installed, 'exists');
  assert.equal(authorizedKeys().split('\n').filter((l) => l.includes(gen.publicKey.split(' ')[1])).length, 1);
});
await t('switchAuth=false 只安装不切换；配置了白名单的连接也能安装（管理操作）', async () => {
  const r = await api('POST', `/v1/admin/keys/${gen.id}/install`, { json: { connection: C.pw2, switchAuth: false } });
  ok(r);
  assert.equal(r.data.switched, false);
  assert.equal((await api('GET', '/v1/admin/connections')).data.find((c) => c.name === C.pw2).authType, 'password');
  const w = await api('POST', `/v1/admin/keys/${gen.id}/install`, { json: { connection: C.wl, switchAuth: false } });
  ok(w);
  assert.equal(w.data.installed, 'exists');
});
await t('主机公钥未登记时安装返回 412 和指纹', async () => {
  const r = await api('POST', `/v1/admin/keys/${gen.id}/install`, { json: { connection: C.unk } });
  assert.equal(r.status, 412);
  assert.equal(r.data.fingerprint, hostFp);
});
await t('authorized_keys 末尾没有换行时，追加的公钥单独成行', async () => {
  execFileSync('docker', ['exec', SSHD, 'sh', '-c', "printf '# no-newline-marker' >> /home/tester/.ssh/authorized_keys"]);
  const k = await api('POST', '/v1/admin/keys', { json: { name: `nl-${RUN}`, generate: true, comment: `cfssh-e2e-${RUN}` } });
  ok(k, 201);
  ok(await api('POST', `/v1/admin/keys/${k.data.id}/install`, { json: { connection: C.pw2, switchAuth: false } }));
  const text = authorizedKeys();
  assert.ok(text.includes(`# no-newline-marker\n${k.data.publicKey}\n`), text.slice(-300));
  ok(await api('DELETE', `/v1/admin/keys/${k.data.id}`));
});

console.log('\n测试连接');
await t('测试连接成功，返回延迟和主机公钥', async () => {
  const r = await api('POST', '/v1/admin/test', { json: { connection: C.pw2 } });
  ok(r);
  assert.equal(r.data.keyType, 'ssh-rsa');
  assert.equal(r.data.fingerprint, hostFp);
  assert.equal(r.data.kex, 'mlkem768x25519-sha256');
  assert.ok(Number.isInteger(r.data.latencyMs));
});
await t('测试连接：密码错误 502，主机未登记 412', async () => {
  const a = await api('POST', '/v1/admin/test', { json: { connection: C.bad } });
  assert.equal(a.status, 502);
  assert.match(a.data.error, /认证失败/);
  const b = await api('POST', '/v1/admin/test', { json: { connection: C.unk } });
  assert.equal(b.status, 412);
  assert.equal(b.data.fingerprint, hostFp);
  assert.equal((await api('POST', '/v1/admin/test', { json: { connection: `none-${RUN}` } })).status, 404);
});

console.log('\n交互式终端');
await t('配置了黑白名单的连接也能开终端；exec 仍受名单约束；API token 拿不到票据', async () => {
  for (const c of [C.wl, C.bl]) {
    const s = openShell(await ticketFor(c));
    await until(() => s.has('ready') || s.closed, 15_000, 'ready');
    assert.ok(s.has('ready'), JSON.stringify(s.msgs));
    s.send({ t: 'i', d: 'id -un; echo pol-$((3*3))\r' });
    await until(() => s.out.includes('pol-9'), 10_000, '名单外的命令在终端里可用');
    assert.match(s.out, /tester/);
    s.ws.close();
    await until(() => s.closed, 5_000, '关闭');
  }
  const ex = await api('POST', '/v1/exec', { json: { connection: C.wl, command: 'id -un' } });
  assert.equal(ex.status, 403, JSON.stringify(ex.data));
  assert.match(ex.data.error, /白名单/);
  const fresh = await api('POST', '/v1/admin/tokens', { json: { name: `shell-deny-${RUN}` } });
  ok(fresh, 201);
  for (const token of [fresh.data.token, client.token]) {
    assert.equal((await api('POST', '/v1/admin/shell/ticket', { token, json: { connection: C.wl } })).status, 403);
  }
  ok(await api('DELETE', `/v1/admin/tokens/${fresh.data.id}`));
  assert.equal((await api('POST', '/v1/admin/shell/ticket', { json: { connection: `none-${RUN}` } })).status, 404);
});
await t('完整会话：输入先于 ready 也不丢、调整尺寸、心跳、退出码', async () => {
  const s = openShell(await ticketFor(C.pw2), { cols: 100, rows: 30 });
  await until(() => s.opened || s.closed, 10_000, '握手');
  assert.ok(s.opened, '握手失败');
  s.send({ t: 'i', d: 'stty size; echo "early-$((40+2))"\r' });
  await until(() => s.has('ready') || s.has('error'), 15_000, 'ready');
  assert.ok(s.has('ready'), JSON.stringify(s.msgs));
  await until(() => s.out.includes('early-42'), 10_000, '早到的输入');
  assert.match(s.out, /30 100/);
  s.send({ t: 'r', c: 120, r: 40 });
  s.send({ t: 'i', d: 'stty size; tty\r' });
  await until(() => /40 120/.test(s.out), 10_000, '新尺寸');
  assert.match(s.out, /\/dev\/pts\//);
  s.send({ t: 'p' });
  await until(() => s.has('p'), 5_000, '心跳回应');
  s.send({ t: 'i', d: 'exit 3\r' });
  await until(() => s.closed, 10_000, '关闭');
  assert.deepEqual(s.has('exit'), { t: 'exit', code: 3, signal: null });
});
await t('中文和二进制输入原样到达', async () => {
  const s = openShell(await ticketFor(C.pw2));
  await until(() => s.has('ready') || s.closed, 15_000, 'ready');
  s.send({ t: 'i', d: 'printf "%s|" 你好; printf "\\n"\r' });
  s.send({ t: 'b', d: 'echo bin-ok\r' });
  await until(() => s.out.includes('你好|') && s.out.includes('bin-ok'), 10_000, '输出');
  s.ws.close();
  await until(() => s.closed, 5_000, '关闭');
});
await t('票据只能用一次', async () => {
  const ticket = await ticketFor(C.pw2);
  const first = await rawUpgrade(`ticket=${encodeURIComponent(ticket)}`);
  assert.equal(first.status, 101);
  const second = await rawUpgrade(`ticket=${encodeURIComponent(ticket)}`);
  assert.equal(second.status, 401);
  assert.match(second.body, /已使用/);
});
await t('篡改、伪造、缺少票据被拒（401）', async () => {
  const ticket = await ticketFor(C.pw2);
  const [payload, sig] = ticket.split('.');
  const p = JSON.parse(Buffer.from(payload, 'base64url').toString());
  const forged = Buffer.from(JSON.stringify({ ...p, c: C.wl })).toString('base64url') + '.' + sig;
  assert.equal((await rawUpgrade(`ticket=${encodeURIComponent(forged)}`)).status, 401);
  const badSig = payload + '.' + Buffer.from(crypto.randomBytes(32)).toString('base64url');
  assert.equal((await rawUpgrade(`ticket=${encodeURIComponent(badSig)}`)).status, 401);
  assert.equal((await rawUpgrade('')).status, 401);
  assert.equal((await rawUpgrade('ticket=' + 'a'.repeat(5000))).status, 401);
});
await t('跨站 Origin 被拒（403），非 WebSocket 请求 426', async () => {
  const ticket = await ticketFor(C.pw2);
  assert.equal((await rawUpgrade(`ticket=${encodeURIComponent(ticket)}`, { Origin: 'https://evil.example' })).status, 403);
  assert.equal((await rawUpgrade(`ticket=${encodeURIComponent(ticket)}`, { Origin: U })).status, 101);
  assert.equal((await fetch(`${U}/v1/shell?ticket=x`)).status, 426);
});
await t('主机公钥未登记：终端收到 412 错误和指纹后关闭', async () => {
  const s = openShell(await ticketFor(C.unk));
  await until(() => s.closed, 15_000, '关闭');
  const e = s.has('error');
  assert.ok(e, JSON.stringify(s.msgs));
  assert.equal(e.status, 412);
  assert.equal(e.fingerprint, hostFp);
});
await t('英文界面：终端的报错是英文', async () => {
  const s = openShell(await ticketFor(C.unk), { lang: 'en' });
  await until(() => s.closed, 15_000, '关闭');
  const e = s.has('error');
  assert.ok(e && e.status === 412, JSON.stringify(s.msgs));
  assert.ok(!/[一-鿿]/.test(e.error), e.error);
});
await t('同一连接最多 4 个终端，第 5 个返回 429', async () => {
  await sleep(1000); // 等前面测试里被直接断开的终端在 DO 里收尾
  const shells = [];
  for (let i = 0; i < 4; i++) shells.push(openShell(await ticketFor(C.pw2)));
  await until(() => shells.every((s) => s.has('ready')), 20_000, '4 个终端就绪');
  const fifth = await rawUpgrade(`ticket=${encodeURIComponent(await ticketFor(C.pw2))}`);
  assert.equal(fifth.status, 429);
  for (const s of shells) s.ws.close();
  await until(() => shells.every((s) => s.closed), 10_000, '关闭');
  await sleep(500);
  const again = openShell(await ticketFor(C.pw2));
  await until(() => again.has('ready') || again.closed, 15_000, '关闭后重新打开');
  assert.ok(again.has('ready'));
  again.ws.close();
});
await t('终端输出限速（约 4 MiB/s），大量输出不丢数据', async () => {
  const s = openShell(await ticketFor(C.pw2));
  await until(() => s.has('ready') || s.closed, 15_000, 'ready');
  const t0 = Date.now();
  s.send({ t: 'i', d: "stty -echo; head -c 12582912 /dev/zero | tr '\\0' a; echo; echo DONE-$((6*7))\r" });
  await until(() => s.out.includes('DONE-42'), 30_000, '输出完成');
  const elapsed = Date.now() - t0;
  assert.ok(elapsed >= 2000, `12 MiB 只用了 ${elapsed}ms，限速没有生效`);
  assert.ok((s.out.match(/a/g) || []).length >= 12582912, '输出有丢失');
  s.ws.close();
  await until(() => s.closed, 5_000, '关闭');
});
await t('删除连接时，打开中的终端被断开', async () => {
  const name = `ui-tmp-${RUN}`;
  ok(await api('PUT', `/v1/admin/connections/${encodeURIComponent(name)}`, { json: { ...base, password: 'testpass123' } }));
  const s = openShell(await ticketFor(name));
  await until(() => s.has('ready') || s.closed, 15_000, 'ready');
  assert.ok(s.has('ready'));
  ok(await api('DELETE', `/v1/admin/connections/${encodeURIComponent(name)}`));
  await until(() => s.closed, 5_000, '终端被关闭');
  assert.equal(s.has('error')?.status, 410);
});
await t('改黑白名单和标签不影响已开的终端，改登录目标时断开', async () => {
  const name = `ui-tmp2-${RUN}`;
  const url = `/v1/admin/connections/${encodeURIComponent(name)}`;
  ok(await api('PUT', url, { json: { ...base, password: 'testpass123' } }));
  const s = openShell(await ticketFor(name));
  await until(() => s.has('ready') || s.closed, 15_000, 'ready');
  ok(await api('PUT', url, { json: { ...base, tags: ['only-tags'] } }));
  s.send({ t: 'i', d: 'echo still-$((2+2))\r' });
  await until(() => s.out.includes('still-4'), 10_000, '改标签后仍可用');
  assert.equal(s.closed, false);
  ok(await api('PUT', url, { json: { ...base, tags: ['only-tags'], commandBlacklist: ['^rm\\s'] } }));
  s.send({ t: 'i', d: 'echo still-$((2+3))\r' });
  await until(() => s.out.includes('still-5'), 10_000, '改黑名单后仍可用');
  assert.equal(s.closed, false);
  ok(await api('PUT', url, { json: { ...base, username: 'admin2', password: 'adminpass456' } }));
  await until(() => s.closed, 5_000, '终端被关闭');
  assert.equal(s.has('error')?.status, 410);
  ok(await api('DELETE', url));
});
await t('authorized_keys 里注释掉的同一把公钥不算已安装', async () => {
  const k = await api('POST', '/v1/admin/keys', { json: { name: `cm-${RUN}`, generate: true, comment: `cfssh-e2e-${RUN}` } });
  ok(k, 201);
  execFileSync('docker', ['exec', SSHD, 'sh', '-c', `printf '%s\\n' '# ${k.data.publicKey}' >> /home/tester/.ssh/authorized_keys`]);
  const r = await api('POST', `/v1/admin/keys/${k.data.id}/install`, { json: { connection: C.pw2, switchAuth: false } });
  ok(r);
  assert.equal(r.data.installed, 'added');
  assert.ok(authorizedKeys().split('\n').includes(k.data.publicKey));
  ok(await api('DELETE', `/v1/admin/keys/${k.data.id}`));
});
await t('终端命令逐条记进审计：口令打码，不回显的输入不记内容', async () => {
  const s = openShell(await ticketFor(C.pw2));
  await until(() => s.has('ready') || s.closed, 15_000, 'ready');
  assert.ok(s.has('ready'));
  const line = async (text, marker, what) => {
    s.send({ t: 'i', d: text + '\r' });
    await until(() => s.out.includes(marker), 10_000, what);
  };
  await line('echo audit-$((20+1))', 'audit-21', '第一条命令');
  await line('export DB_PASSWORD=hunter2xyz; echo set-ok', 'set-ok', '带口令的命令');
  await line("read -s -p 'Password: ' pw; echo; echo got-${#pw}", 'Password: ', '密码提示');
  await line('s3cretPW9', 'got-9', '不回显的输入');
  for (const ch of 'ech') s.send({ t: 'i', d: ch });
  s.send({ t: 'i', d: '\t' });
  await until(() => /echo $/.test(s.out.split('\n').pop()), 10_000, 'Tab 补全');
  await line('tab-ok', 'tab-ok\r\n', 'Tab 补全后的命令');
  s.send({ t: 'i', d: 'exit\r' });
  await until(() => s.closed, 10_000, '关闭');
  await sleep(800);
  const all = await api('GET', `/v1/admin/audit?limit=20&connection=${encodeURIComponent(C.pw2)}`);
  ok(all);
  assert.ok(!all.data.some((a) => a.action === 'shell.cmd'), '命令不应出现在顶层列表');
  const row = all.data.find((a) => a.action === 'shell' && (a.commands || []).some((c) => c.detail === 'echo audit-$((20+1))'));
  assert.ok(row, JSON.stringify(all.data.slice(0, 3)).slice(0, 600));
  const got = row.commands.map((c) => [c.outcome, c.detail]);
  assert.deepEqual(got.slice(0, 4), [
    ['cmd', 'echo audit-$((20+1))'],
    ['cmd', 'export DB_PASSWORD=***; echo set-ok'],
    ['cmd', "read -s -p 'Password: ' pw; echo; echo got-${#pw}"],
    ['hidden', 'Password:'],
  ]);
  assert.deepEqual(got[4], ['cmd-screen', 'echo tab-ok']);
  assert.equal(row.command_count, row.commands.length);
  assert.match(row.outcome, /^exit=0 in=\d+ out=\d+ cmds=6$/);
  const raw = JSON.stringify(all.data);
  assert.ok(!raw.includes('hunter2xyz') && !raw.includes('s3cretPW9'), '审计里不应出现明文口令');
  const kids = await api('GET', `/v1/admin/audit?parent=${row.id}&limit=100`);
  ok(kids);
  assert.equal(kids.data.length, row.command_count);
  assert.ok(kids.data.every((c) => c.parent_id === row.id && c.action === 'shell.cmd' && c.connection === C.pw2));
});
await t('exec 的审计详情也打码', async () => {
  ok(await api('POST', '/v1/exec', { json: { connection: C.pw, command: 'echo masked --token abc123xyz' } }));
  const a = await api('GET', `/v1/admin/audit?limit=5&connection=${encodeURIComponent(C.pw)}`);
  const row = a.data.find((r) => r.action === 'exec' && /^echo masked/.test(r.detail));
  assert.equal(row?.detail, 'echo masked --token ***');
});
await t('审计记录终端会话的开始和结束', async () => {
  await sleep(500);
  const rows = (await api('GET', `/v1/admin/audit?limit=100&connection=${encodeURIComponent(C.pw2)}`)).data.filter((a) => a.action === 'shell');
  assert.ok(rows.some((a) => /^exit=3 in=\d+ out=\d+ cmds=\d+$/.test(a.outcome) && a.duration_ms > 0), JSON.stringify(rows.slice(0, 5)));
  assert.ok(rows.some((a) => /^error 429/.test(a.outcome)));
  assert.ok(!rows.some((a) => a.outcome === 'started' && Date.now() - a.ts > 30_000), '不应遗留 started');
});

await t('审计翻页：offset + before 固定页码，总条数在 X-Total-Count', async () => {
  const get = async (qs) => {
    const r = await fetch(`${U}/v1/admin/audit?${qs}`, { headers: { Authorization: `Bearer ${admin.token}` } });
    assert.equal(r.status, 200);
    return { rows: await r.json(), total: r.headers.get('X-Total-Count') };
  };
  const c = encodeURIComponent(C.pw2);
  const p1 = await get(`limit=3&count=1&connection=${c}`);
  assert.equal(p1.rows.length, 3);
  const total = Number(p1.total);
  assert.ok(total >= 6, `总数 ${p1.total}`);
  const before = p1.rows[0].id + 1;
  // 中间插入一条新记录，翻页结果不受影响
  ok(await api('POST', '/v1/exec', { json: { connection: C.pw2, command: 'echo page-shift' } }));
  const p2 = await get(`limit=3&offset=3&before=${before}&count=1&connection=${c}`);
  assert.equal(Number(p2.total), total);
  assert.ok(p2.rows.every((r) => r.id < p1.rows[2].id), '第二页应接在第一页之后');
  const again = await get(`limit=3&offset=0&before=${before}&connection=${c}`);
  assert.deepEqual(again.rows.map((r) => r.id), p1.rows.map((r) => r.id));
  assert.equal(again.total, null, '不带 count=1 时不算总数');
  assert.equal((await api('GET', '/v1/admin/audit?offset=-1')).status, 400);
});

await t('审计计数最多往后数 1000 条，X-Total-More 表示还有；从后面的页接着数；游标翻页和 offset 结果一致', async () => {
  const conn = `cap-${RUN}`;
  d1(
    `WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1100)
     INSERT INTO audit (ts, actor, action, connection, detail, outcome) SELECT ${Date.now()}, 'e2e', 'test.cap', '${conn}', 'row ' || i, 'ok' FROM n`,
  );
  try {
    const get = async (qs) => {
      const r = await fetch(`${U}/v1/admin/audit?connection=${conn}&${qs}`, { headers: { Authorization: `Bearer ${admin.token}` } });
      assert.equal(r.status, 200);
      return {
        rows: await r.json(),
        total: r.headers.get('X-Total-Count'),
        more: r.headers.get('X-Total-More'),
        outcomes: r.headers.get('X-Total-Outcomes'),
      };
    };
    const p1 = await get('limit=20&count=1');
    assert.equal(p1.rows.length, 20);
    assert.equal(p1.total, '1000');
    assert.equal(p1.more, '1');
    assert.equal(p1.outcomes, null, '没数完时不给分类');
    const tail = await get('limit=20&offset=990&count=1');
    assert.equal(tail.total, '1100');
    assert.equal(tail.more, null);
    assert.equal(tail.outcomes, 'success=110,failure=0,denied=0,running=0', '分类只算从这一页开头数到的');
    const before = p1.rows[0].id + 1;
    const byOffset = await get(`limit=20&offset=20&before=${before}`);
    const byCursor = await get(`limit=20&before=${p1.rows[19].id}`);
    assert.deepEqual(byCursor.rows.map((r) => r.id), byOffset.rows.map((r) => r.id));
    const last = await get(`limit=20&before=${p1.rows[19].id}&offset=1060&count=1`);
    assert.equal(last.rows.length, 20);
    assert.equal(last.total, '1080', '从第 2 页开头算：跳过 1060 条后还剩 20 条');
  } finally {
    d1(`DELETE FROM audit WHERE connection = '${conn}'`);
  }
});

const origSettings = (await api('GET', '/v1/admin/settings')).data;
await t('设置：令牌不能读写；参数校验；修改保留期限记审计', async () => {
  assert.equal((await api('GET', '/v1/admin/settings', { token: client.token })).status, 403);
  assert.equal((await api('PATCH', '/v1/admin/settings', { token: client.token, json: { auditRetentionDays: 30 } })).status, 403);
  const cur = await api('GET', '/v1/admin/settings');
  ok(cur);
  assert.ok(cur.data.auditRetentionDays === null || Number.isInteger(cur.data.auditRetentionDays));
  assert.equal(cur.data.auditPruneMax, 5000);
  for (const bad of [{ auditRetentionDays: 0 }, { auditRetentionDays: 3651 }, { auditRetentionDays: '30' }, { auditRetentionDays: 1.5 }, { foo: 1 }, {}]) {
    assert.equal((await api('PATCH', '/v1/admin/settings', { json: bad })).status, 400, JSON.stringify(bad));
  }
  const first = cur.data.auditRetentionDays === 30 ? 31 : 30;
  const r = await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: first } });
  ok(r);
  assert.equal(r.data.auditRetentionDays, first);
  assert.ok(r.data.updatedBy, 'updatedBy');
  assert.ok(Date.now() - r.data.updatedAt < 60_000);
  const n = await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: null } });
  ok(n);
  assert.equal(n.data.auditRetentionDays, null);
  assert.equal((await api('GET', '/v1/admin/settings')).data.auditRetentionDays, null);
  const logs = (await api('GET', '/v1/admin/audit?limit=20')).data.filter((e) => e.action === 'settings.update');
  assert.ok(logs.some((e) => e.detail.includes(`→ ${first} 天`)), JSON.stringify(logs.slice(0, 2)));
  assert.ok(logs.some((e) => e.detail.endsWith(`${first} 天 → 永久保留`)));
});
await t('定时清理：删掉超过期限的记录和终端命令，新的留着；永久保留时不删', async () => {
  const conn = `prune-${RUN}`;
  const now = Date.now();
  d1(
    `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES
       (${now - 100 * DAY}, 'e2e', 'test.old', '${conn}', 'old', 'ok'),
       (${now - 100 * DAY}, 'e2e', 'shell', '${conn}', 'old shell', 'exit 0'),
       (${now - 10 * DAY}, 'e2e', 'test.new', '${conn}', 'new', 'ok');
     INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
       SELECT ${now - 100 * DAY + 1000}, 'e2e', 'shell.cmd', '${conn}', 'ls', 'cmd', id FROM audit WHERE connection = '${conn}' AND action = 'shell'`,
  );
  const left = () => d1(`SELECT action FROM audit WHERE connection = '${conn}' ORDER BY id`).map((r) => r.action);
  const trigger = async () => assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
  try {
    assert.equal(left().length, 4);
    // 永久保留：什么都不删
    ok(await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: null } }));
    await trigger();
    await sleep(1500);
    assert.equal(left().length, 4);
    // 保留 90 天：100 天前的会话、它的命令和另一条旧记录都删掉
    ok(await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: 90 } }));
    await trigger();
    const t0 = Date.now();
    while (left().length !== 1 && Date.now() - t0 < 15_000) await sleep(300);
    assert.deepEqual(left(), ['test.new']);
    const s = (await api('GET', '/v1/admin/settings')).data;
    assert.ok(s.auditLastPrune.deleted >= 3, JSON.stringify(s.auditLastPrune));
    assert.ok(Date.now() - s.auditLastPrune.at < 60_000);
    assert.ok(Math.abs(s.auditLastPrune.cutoff - (s.auditLastPrune.at - 90 * DAY)) < 1000);
    const pruneLog = (await api('GET', '/v1/admin/audit?limit=20')).data.find((e) => e.action === 'audit.prune');
    assert.ok(pruneLog, '清理本身记一条审计');
    assert.equal(pruneLog.actor, 'system');
    // 本地 wrangler dev 模拟了 R2：删掉的记录先归档进去了，能列出、下载、解开，里面有这次的三条（含终端命令）
    if (s.auditArchiveEnabled) {
      assert.ok(s.auditLastPrune.archived >= 3 && s.auditLastPrune.objects >= 1, JSON.stringify(s.auditLastPrune));
      assert.match(pruneLog.detail, /R2/);
      const list = (await api('GET', '/v1/admin/audit/archives?limit=50')).data;
      assert.equal(list.enabled, true);
      let found = [];
      for (const item of list.items) {
        const res = await fetch(`${U}/v1/admin/audit/archives/download?key=${encodeURIComponent(item.key)}`, {
          headers: { Authorization: `Bearer ${admin.token}` },
        });
        assert.equal(res.status, 200);
        assert.equal(res.headers.get('content-type'), 'application/gzip');
        const rows = zlib.gunzipSync(Buffer.from(await res.arrayBuffer())).toString('utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
        found = found.concat(rows.filter((r) => r.connection === conn));
        if (found.length >= 3) break;
      }
      assert.deepEqual(found.map((r) => r.action).sort(), ['shell', 'shell.cmd', 'test.old']);
      const dl = (await api('GET', '/v1/admin/audit?limit=20&action=audit.archive.download')).data;
      assert.ok(dl.length >= 1 && dl[0].outcome === 'ok', '下载记了审计');
    }
  } finally {
    d1(`DELETE FROM audit WHERE connection = '${conn}'`);
    ok(await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: origSettings.auditRetentionDays } }));
  }
});
await t('审计归档接口：只限管理身份；key 不合规 400，不存在 404', async () => {
  const tok = (await api('POST', '/v1/admin/tokens', { json: { name: `arch-${RUN}` } })).data;
  try {
    assert.equal((await api('GET', '/v1/admin/audit/archives', { token: tok.token })).status, 403);
    assert.equal((await api('GET', '/v1/admin/audit/archives/download?key=audit/2026/01/01/x.jsonl.gz', { token: tok.token })).status, 403);
  } finally {
    await api('DELETE', `/v1/admin/tokens/${tok.id}`);
  }
  for (const key of ['audit/../x.jsonl.gz', 'other/x.jsonl.gz', 'audit/x.txt', 'audit/a%22b.jsonl.gz']) {
    assert.equal((await api('GET', `/v1/admin/audit/archives/download?key=${encodeURIComponent(key)}`)).status, 400, key);
  }
  // 桶里没有这个对象，或者根本没配桶，都是 404
  const missing = await api('GET', '/v1/admin/audit/archives/download?key=audit/1999/01/01/000000000001-000000000002.jsonl.gz');
  assert.equal(missing.status, 404);
});

await t('没配 Access 时不带 token 一律 401，带网页头也不行；whoami 标明不是 SSO', async () => {
  for (const headers of [{}, { 'X-CFSSH-Web': '1' }, { 'X-CFSSH-Web': '1', 'Cf-Access-Jwt-Assertion': 'x.y.z' }]) {
    const r = await fetch(`${U}/v1/whoami`, { headers });
    assert.equal(r.status, 401, JSON.stringify(headers));
    assert.equal((await fetch(`${U}/v1/admin/connections`, { headers })).status, 401);
  }
  const me = await api('GET', '/v1/whoami');
  ok(me);
  assert.equal(me.data.sso, false);
});

console.log('\n令牌范围');
// S：指定两台机器 + 黑名单；W：指定两台机器 + 白名单；P：不限
let S;
let W;
let P;
const scopeTokens = [];
const issue = async (name, body = {}) => {
  const r = await api('POST', '/v1/admin/tokens', { json: { name: `${name}-${RUN}`, ...body } });
  ok(r, 201);
  scopeTokens.push(r.data);
  return r.data;
};
const patchToken = (tok, json, opts = {}) => api('PATCH', `/v1/admin/tokens/${tok.id}`, { json, ...opts });
const tokenRow = async (tok) => (await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === tok.id);
const visible = async (token) => {
  const r = await api('GET', '/v1/connections', { token });
  ok(r);
  return r.data.map((c) => c.name).sort();
};
const run = (token, connection, command, extra = {}) =>
  api('POST', '/v1/exec', { token, json: { connection, command, ...extra } });
const denied = (r, re, what = '') => {
  assert.equal(r.status, 403, `${what} ${JSON.stringify(r.data)}`);
  assert.match(r.data.error, re, what);
};
const OUT_OF_SCOPE = /令牌不能访问这台机器/;
/** 这个 token 能调的所有文件类接口 */
const fileCalls = (token, connection) => {
  const id = { connection, path: `/tmp/cfssh-scope-${RUN}`, size: 1, mtime: 1, fileId: 'f'.repeat(16) };
  const qs = (o) => new URLSearchParams(Object.entries(o).map(([k, v]) => [k, String(v)])).toString();
  const put = async () => {
    const res = await fetch(`${U}/v1/upload?${qs({ ...id, offset: 0, final: 1 })}`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${token}` },
      body: 'x',
    });
    return { status: res.status, data: await res.json().catch(() => null) };
  };
  return {
    'upload/prepare': () => api('POST', '/v1/upload/prepare', { token, json: id }),
    upload: put,
    download: () => api('GET', `/v1/download?${qs({ connection, path: '/etc/hostname' })}`, { token }),
    'fs/stat': () => api('POST', '/v1/fs/stat', { token, json: { connection, path: '/etc/hostname' } }),
    'fs/mkdirp': () => api('POST', '/v1/fs/mkdirp', { token, json: { connection, path: `/tmp/cfssh-scope-dir-${RUN}` } }),
    'fs/walk': () => api('POST', '/v1/fs/walk', { token, json: { connection, path: '/etc/ssh' } }),
  };
};
const mcpCall = async (token, name, args) => {
  const r = await api('POST', '/mcp', {
    token,
    json: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } },
  });
  ok(r);
  assert.ok(r.data.result, JSON.stringify(r.data));
  return { isError: r.data.result.isError, text: r.data.result.content[0].text };
};
const auditFor = async (connection, limit = 50) =>
  (await api('GET', `/v1/admin/audit?limit=${limit}&connection=${encodeURIComponent(connection)}`)).data;

await t('签发时指定机器和名单；列表返回三个字段；不传就是不限', async () => {
  S = await issue('sc-s', { connections: [C.pw2, C.bl, C.pw2], commandBlacklist: ['forbidden'] });
  assert.deepEqual([...S.connections].sort(), [C.bl, C.pw2].sort(), '重复的名字去重');
  assert.deepEqual([S.commandWhitelist, S.commandBlacklist], [[], ['forbidden']]);
  W = await issue('sc-w', { connections: [C.pw2, C.wl], commandWhitelist: ['^echo\\s', '^id\\b'] });
  P = await issue('sc-p');
  assert.deepEqual([P.connections, P.commandWhitelist, P.commandBlacklist], [null, [], []]);
  const list = (await api('GET', '/v1/admin/tokens')).data;
  const s = list.find((x) => x.id === S.id);
  assert.deepEqual([...s.connections].sort(), [C.bl, C.pw2].sort());
  assert.deepEqual([s.commandWhitelist, s.commandBlacklist], [[], ['forbidden']]);
  assert.deepEqual(list.find((x) => x.id === W.id).commandWhitelist, ['^echo\\s', '^id\\b']);
  assert.equal(list.find((x) => x.id === P.id).connections, null);
  const secret = list.find((x) => x.source === 'secret' && x.name === 'cli');
  assert.deepEqual([secret.connections, secret.commandWhitelist, secret.commandBlacklist], [null, [], []]);
  // 不带这三个字段签发的 token（前面测试里的 laptop）默认全部机器、没有名单
  const old = list.find((x) => x.id === issued.id);
  assert.deepEqual([old.connections, old.commandWhitelist, old.commandBlacklist], [null, [], []]);
});
await t('签发时的校验：坏正则、不存在的机器、类型不对都是 400，且不会留下 token', async () => {
  const bad = [
    { commandWhitelist: ['('] },
    { commandBlacklist: ['[a-'] },
    { commandWhitelist: 'echo' },
    { commandBlacklist: [''] },
    { connections: [`none-${RUN}`] },
    { connections: [C.pw2, `none-${RUN}`] },
    { connections: 'all' },
    { connections: [1] },
    { connections: ['a/b'] },
    { connections: [''] },
  ];
  for (const body of bad) {
    const r = await api('POST', '/v1/admin/tokens', { json: { name: `sc-bad-${RUN}`, ...body } });
    assert.equal(r.status, 400, JSON.stringify(body) + JSON.stringify(r.data));
  }
  assert.match((await api('POST', '/v1/admin/tokens', { json: { name: `sc-bad-${RUN}`, commandWhitelist: ['('] } })).data.error, /非法正则/);
  assert.match((await api('POST', '/v1/admin/tokens', { json: { name: `sc-bad-${RUN}`, connections: [`none-${RUN}`] } })).data.error, /机器不存在/);
  assert.ok(!(await api('GET', '/v1/admin/tokens')).data.some((x) => x.name === `sc-bad-${RUN}`));
});
await t('范围外的机器：列表里看不到，exec 返回 403，审计记为被拒绝', async () => {
  assert.deepEqual(await visible(S.token), [C.bl, C.pw2].sort());
  const tagged = await api('GET', '/v1/connections?group=none-such', { token: S.token });
  assert.deepEqual(tagged.data, []);
  denied(await run(S.token, C.pw, 'echo out-of-scope'), OUT_OF_SCOPE);
  // 范围外的名字存不存在都一样是 403，探不出有哪些机器
  denied(await run(S.token, `none-${RUN}`, 'echo x'), OUT_OF_SCOPE);
  const inScope = await run(S.token, C.pw2, 'echo in-scope');
  ok(inScope);
  assert.equal(inScope.data.stdout, 'in-scope\n');
  await sleep(300);
  const row = (await auditFor(C.pw)).find((a) => a.actor === `sc-s-${RUN}` && a.action === 'exec');
  assert.ok(row, '被拒绝的 exec 要进审计');
  assert.equal(row.detail, 'echo out-of-scope');
  assert.match(row.outcome, /^error 403: 令牌不能访问这台机器/);
});
await t('范围外的机器：文件、登记指纹、断开连接也是 403；请求里塞 scope 改不了范围', async () => {
  for (const [name, call] of Object.entries(fileCalls(S.token, C.pw))) denied(await call(), OUT_OF_SCOPE, name);
  denied(await api('POST', '/v1/trust-host', { token: S.token, json: { connection: C.pw, fingerprint: hostFp } }), OUT_OF_SCOPE, 'trust-host');
  denied(await api('POST', '/v1/session/close', { token: S.token, json: { connection: C.pw } }), OUT_OF_SCOPE, 'session/close');
  // 先用管理 token 让范围外的 C.pw 建好缓存连接，受限令牌「断开全部」后它应该还在
  ok(await run(admin.token, C.pw, 'true'));
  const all = await api('POST', '/v1/session/close', { token: S.token, json: {} });
  ok(all);
  assert.ok(all.data.closed.every((n) => [C.pw2, C.bl].includes(n)), JSON.stringify(all.data));
  const still = await api('POST', '/v1/session/close', { json: { connection: C.pw } });
  ok(still);
  assert.deepEqual(still.data.closed, [C.pw], '范围外机器的缓存连接不该被受限令牌断开');
  for (const forged of [{ scope: null }, { scope: { connections: null, commandWhitelist: [], commandBlacklist: [] } }, { connections: null }]) {
    denied(await run(S.token, C.pw, 'echo forged', forged), OUT_OF_SCOPE, JSON.stringify(forged));
  }
  const q = await api('GET', `/v1/download?connection=${encodeURIComponent(C.pw)}&path=/etc/hostname&scope=null`, { token: S.token });
  denied(q, OUT_OF_SCOPE, 'query scope');
  // 范围内的机器文件接口照常
  const st = await fileCalls(S.token, C.pw2)['fs/stat']();
  ok(st);
  assert.equal(st.data.type, 'file');
  assert.equal((await fileCalls(S.token, C.pw2).download()).status, 200);
  await sleep(300);
  const rows = (await auditFor(C.pw)).filter((a) => a.actor === `sc-s-${RUN}` && /^error 403: 令牌不能访问/.test(a.outcome));
  for (const action of ['upload.prepare', 'upload', 'download', 'mkdirp', 'walk', 'trust-host', 'session.close']) {
    assert.ok(rows.some((a) => a.action === action), `审计缺少被拒绝的 ${action}`);
  }
});
await t('令牌黑名单生效，并和机器黑名单叠加', async () => {
  denied(await run(S.token, C.pw2, 'echo forbidden'), /令牌的黑名单/);
  ok(await run(S.token, C.pw2, 'echo fine'));
  // C.bl 自己禁了 rm：两边的名单各管各的，命中任一方都拒绝
  const machine = await run(S.token, C.bl, 'rm -f /tmp/cfssh-nope');
  denied(machine, /黑名单/);
  assert.doesNotMatch(machine.data.error, /令牌/);
  denied(await run(S.token, C.bl, 'echo forbidden'), /令牌的黑名单/);
  ok(await run(S.token, C.bl, 'echo fine'));
  // 目录参数不参与匹配，和机器名单的口径一致
  ok(await run(S.token, C.pw2, 'pwd', { directory: '/tmp' }));
  await sleep(300);
  const row = (await auditFor(C.pw2)).find((a) => a.actor === `sc-s-${RUN}` && a.detail === 'echo forbidden');
  assert.match(row?.outcome || '', /^error 403: 命令命中令牌的黑名单/);
});
await t('令牌白名单生效，并和机器白名单叠加（两边都命中才执行）', async () => {
  const idr = await run(W.token, C.pw2, 'id -un');
  ok(idr);
  assert.equal(idr.data.stdout, 'tester\n');
  denied(await run(W.token, C.pw2, 'uname -a'), /令牌的白名单/);
  // C.wl 只放行 echo：令牌放行的 id 过不了机器这一关
  ok(await run(W.token, C.wl, 'echo both'));
  const m = await run(W.token, C.wl, 'id -un');
  denied(m, /白名单/);
  assert.doesNotMatch(m.data.error, /令牌/);
  // 机器放行、令牌不放行
  ok(await patchToken(W, { commandWhitelist: ['^id\\b'] }));
  denied(await run(W.token, C.wl, 'echo both'), /令牌的白名单/);
  ok(await patchToken(W, { commandWhitelist: ['^echo\\s', '^id\\b'] }));
});
await t('令牌有白名单时上传、下载等文件接口全部被拒；只有黑名单不影响', async () => {
  for (const [name, call] of Object.entries(fileCalls(W.token, C.pw2))) denied(await call(), /令牌配置了命令白名单/, name);
  await sleep(300);
  const rows = (await auditFor(C.pw2)).filter((a) => a.actor === `sc-w-${RUN}` && /^error 403: 该令牌配置了命令白名单/.test(a.outcome));
  for (const action of ['upload.prepare', 'upload', 'download']) assert.ok(rows.some((a) => a.action === action), action);
  const calls = fileCalls(S.token, C.pw2);
  ok(await calls['fs/stat']());
  ok(await calls['fs/walk']());
  const up = await calls['upload/prepare']();
  ok(up);
  assert.equal((await calls.upload()).status, 200);
  const wrote = await run(S.token, C.pw2, `test "$(cat /tmp/cfssh-scope-${RUN})" = x && echo fine`);
  assert.equal(wrote.data.stdout, 'fine\n', JSON.stringify(wrote.data));
  ok(await api('POST', '/v1/exec', { json: { connection: C.pw2, command: `rm -f /tmp/cfssh-scope-${RUN}` } }));
});
await t('PATCH 修改范围，下一次请求立即生效；只动传了的字段', async () => {
  const a = await patchToken(S, { connections: [C.pw2] });
  ok(a);
  assert.deepEqual([a.data.connections, a.data.commandBlacklist, a.data.id, a.data.name], [[C.pw2], ['forbidden'], S.id, `sc-s-${RUN}`]);
  assert.ok(!JSON.stringify(a.data).includes(S.token) && a.data.token === undefined);
  assert.deepEqual(await visible(S.token), [C.pw2]);
  denied(await run(S.token, C.bl, 'echo x'), OUT_OF_SCOPE);
  // [] 是一台都不能访问，null 才是全部
  ok(await patchToken(S, { connections: [] }));
  assert.deepEqual((await tokenRow(S)).connections, []);
  assert.deepEqual(await visible(S.token), []);
  denied(await run(S.token, C.pw2, 'echo x'), OUT_OF_SCOPE);
  assert.deepEqual((await api('POST', '/v1/session/close', { token: S.token, json: {} })).data.closed, []);
  ok(await patchToken(S, { connections: null }));
  assert.equal((await tokenRow(S)).connections, null);
  assert.ok((await visible(S.token)).includes(C.pw));
  ok(await run(S.token, C.pw, 'echo now-allowed'));
  denied(await run(S.token, C.pw, 'echo forbidden'), /令牌的黑名单/);
  // 改名单不动机器范围
  ok(await patchToken(S, { commandBlacklist: [] }));
  ok(await run(S.token, C.pw, 'echo forbidden'));
  const w = await patchToken(S, { commandWhitelist: ['^true$'], commandBlacklist: [] });
  ok(w);
  assert.deepEqual([w.data.connections, w.data.commandWhitelist, w.data.commandBlacklist], [null, ['^true$'], []]);
  denied(await run(S.token, C.pw, 'echo x'), /令牌的白名单/);
  ok(await run(S.token, C.pw, 'true'));
  denied(await fileCalls(S.token, C.pw2)['fs/stat'](), /令牌配置了命令白名单/);
  ok(await patchToken(S, { connections: [C.pw2, C.bl], commandWhitelist: [], commandBlacklist: ['forbidden'] }));
  ok(await fileCalls(S.token, C.pw2)['fs/stat']());
  await sleep(300);
  const rows = (await api('GET', '/v1/admin/audit?limit=300')).data.filter((r) => r.action === 'token.update');
  const mine = rows.filter((r) => r.detail.startsWith(`sc-s-${RUN} `));
  assert.ok(mine.length >= 6, JSON.stringify(rows.slice(0, 3)));
  assert.ok(mine.every((r) => r.outcome === 'ok' && r.actor === 'admin' && !r.detail.includes(S.token) && !r.detail.includes(S.token.slice(8))));
  assert.ok(mine.some((r) => r.detail.includes('机器 全部 → ') && r.detail.includes(C.pw2)), '详情写明改了什么');
  assert.ok(mine.some((r) => /机器 .+ → 无/.test(r.detail)) && mine.some((r) => r.detail.includes('白名单 → ["^true$"]')));
});
await t('PATCH 校验：坏正则、不存在的机器 400；不能改名；失败时原范围不变', async () => {
  const before = await tokenRow(S);
  const bad = [
    { commandWhitelist: ['('] },
    { commandBlacklist: ['ok', '*bad'] },
    { commandBlacklist: 'x' },
    { connections: [`none-${RUN}`] },
    { connections: [C.pw2, `none-${RUN}`], commandBlacklist: [] },
    { connections: 'all' },
    { connections: {} },
    { connections: [null] },
    { connections: [' padded'] },
    { commandWhitelist: null },
    { commandBlacklist: null },
    { commandWhitelist: ['^a$\n^b$'] },
    { commandBlacklist: ['x\r'] },
    {},
    { name: 'renamed' },
    { name: 'renamed', connections: null },
    { unknown: 1 },
  ];
  for (const body of bad) {
    const r = await patchToken(S, body);
    assert.equal(r.status, 400, JSON.stringify(body) + JSON.stringify(r.data));
  }
  assert.match((await patchToken(S, { commandBlacklist: ['['] })).data.error, /commandBlacklist 含有非法正则/);
  assert.match((await patchToken(S, { connections: [`none-${RUN}`] })).data.error, /机器不存在/);
  const scopeOf = (r) => [r.connections, r.commandWhitelist, r.commandBlacklist, r.revokedAt];
  assert.deepEqual(scopeOf(await tokenRow(S)), scopeOf(before));
  assert.equal((await api('PATCH', '/v1/admin/tokens/bad id', { json: { connections: null } })).status, 400);
  assert.equal((await api('PATCH', '/v1/admin/tokens/t_doesnotexist00', { json: { connections: null } })).status, 404);
  // 令牌改不了自己或别人的范围
  for (const token of [S.token, P.token, client.token]) {
    assert.equal((await patchToken(S, { connections: null }, { token })).status, 403);
  }
  assert.deepEqual(scopeOf(await tokenRow(S)), scopeOf(before));
});
await t('已吊销的令牌不能改', async () => {
  const x = await issue('sc-x', { connections: [C.pw2] });
  ok(await api('DELETE', `/v1/admin/tokens/${x.id}`));
  const r = await patchToken(x, { connections: null });
  assert.equal(r.status, 409, JSON.stringify(r.data));
  assert.match(r.data.error, /已吊销/);
  const row = await tokenRow(x);
  assert.deepEqual(row.connections, [C.pw2]);
  assert.ok(row.revokedAt);
  assert.equal((await run(x.token, C.pw2, 'true')).status, 401);
});
await t('删除机器后范围里不再有它；重建同名机器，旧令牌仍无权', async () => {
  const tmp = `ui-scope-${RUN}`;
  const url = `/v1/admin/connections/${encodeURIComponent(tmp)}`;
  ok(await api('PUT', url, { json: { ...base, password: 'testpass123' } }));
  const both = await issue('sc-d2', { connections: [tmp, C.pw2] });
  const only = await issue('sc-d1', { connections: [tmp] });
  const gone = await issue('sc-d0', { connections: [C.bl, tmp] });
  ok(await api('DELETE', `/v1/admin/tokens/${gone.id}`));
  const r = await run(only.token, tmp, 'echo before-delete');
  ok(r);
  ok(await api('DELETE', url));
  assert.deepEqual((await tokenRow(both)).connections, [C.pw2]);
  // 删空了是 []，不是 null：不会从「只能访问这一台」变成「全部」
  assert.deepEqual((await tokenRow(only)).connections, []);
  assert.deepEqual((await tokenRow(gone)).connections, [C.bl], '已吊销的令牌也一并清理');
  assert.deepEqual((await tokenRow(S)).connections.sort(), [C.bl, C.pw2].sort(), '别的令牌不受影响');
  assert.equal((await tokenRow(P)).connections, null);
  assert.deepEqual(await visible(only.token), []);
  ok(await api('PUT', url, { json: { ...base, password: 'testpass123' } }));
  assert.deepEqual(await visible(only.token), []);
  denied(await run(only.token, tmp, 'echo after-recreate'), OUT_OF_SCOPE);
  assert.deepEqual(await visible(both.token), [C.pw2]);
  denied(await run(both.token, tmp, 'echo after-recreate'), OUT_OF_SCOPE);
  // 管理员重新勾上之后才恢复
  ok(await patchToken(only, { connections: [tmp] }));
  ok(await run(only.token, tmp, 'echo granted-again'));
  ok(await api('DELETE', url));
  assert.deepEqual((await tokenRow(only)).connections, []);
});
await t('管理 token、Worker Secret 里的静态 token、不限的令牌不受影响', async () => {
  const names = Object.values(C);
  for (const token of [admin.token, client.token, P.token]) {
    const seen = await visible(token);
    assert.ok(names.every((n) => seen.includes(n)), '能看到全部机器');
    const r = await run(token, C.pw, 'echo forbidden');
    ok(r);
    assert.equal(r.data.stdout, 'forbidden\n');
    ok(await fileCalls(token, C.pw2)['fs/stat']());
    // 机器自己的名单照旧生效
    denied(await run(token, C.wl, 'id -un'), /白名单/);
    denied(await fileCalls(token, C.wl)['fs/stat'](), /连接配置了命令白名单/);
  }
});
await t('/mcp 的 tools/call 也遵守机器范围', async () => {
  const list = await mcpCall(S.token, 'ssh_list_connections', {});
  assert.equal(list.isError, false);
  assert.deepEqual(JSON.parse(list.text).map((c) => c.name).sort(), [C.bl, C.pw2].sort());
  const adminList = JSON.parse((await mcpCall(admin.token, 'ssh_list_connections', {})).text).map((c) => c.name);
  assert.ok(adminList.includes(C.pw) && adminList.includes(C.wl));
  const calls = {
    ssh_exec: { connection: C.pw, command: 'echo mcp-out-of-scope' },
    ssh_read_file: { connection: C.pw, path: '/etc/hostname' },
    ssh_write_file: { connection: C.pw, path: `/tmp/cfssh-scope-mcp-${RUN}`, content: 'x' },
    ssh_trust_host: { connection: C.pw, fingerprint: hostFp },
  };
  for (const [tool, args] of Object.entries(calls)) {
    const r = await mcpCall(S.token, tool, args);
    assert.equal(r.isError, true, tool);
    assert.match(r.text, /^错误 403: 令牌不能访问这台机器/, tool);
  }
  for (const forged of [{ scope: null }, { connections: null }, { scope: { connections: null, commandWhitelist: [], commandBlacklist: [] } }]) {
    const r = await mcpCall(S.token, 'ssh_exec', { connection: C.pw, command: 'echo mcp-forged', ...forged });
    assert.equal(r.isError, true, JSON.stringify(forged));
    assert.match(r.text, /令牌不能访问这台机器/, JSON.stringify(forged));
  }
  const ok1 = await mcpCall(S.token, 'ssh_exec', { connection: C.pw2, command: 'echo mcp-in-scope' });
  assert.equal(ok1.isError, false, ok1.text);
  assert.equal(JSON.parse(ok1.text).stdout, 'mcp-in-scope\n');
  const rd = await mcpCall(S.token, 'ssh_read_file', { connection: C.pw2, path: '/etc/hostname' });
  assert.equal(rd.isError, false, rd.text);
  await sleep(300);
  const rows = (await auditFor(C.pw)).filter((a) => a.actor === `sc-s-${RUN}/mcp` && /^error 403: 令牌不能访问/.test(a.outcome));
  for (const action of ['exec', 'read-file', 'write-file', 'trust-host']) assert.ok(rows.some((a) => a.action === action), action);
});
await t('/mcp 的 tools/call 也遵守令牌的命令名单，并和机器名单叠加', async () => {
  const bl = await mcpCall(S.token, 'ssh_exec', { connection: C.pw2, command: 'echo forbidden' });
  assert.equal(bl.isError, true);
  assert.match(bl.text, /^错误 403: 命令命中令牌的黑名单/);
  const mbl = await mcpCall(S.token, 'ssh_exec', { connection: C.bl, command: 'rm -f /tmp/cfssh-nope' });
  assert.match(mbl.text, /^错误 403: 命令命中黑名单/);
  const wl = await mcpCall(W.token, 'ssh_exec', { connection: C.pw2, command: 'uname -a' });
  assert.match(wl.text, /^错误 403: 命令未命中令牌的白名单/);
  const pass = await mcpCall(W.token, 'ssh_exec', { connection: C.pw2, command: 'echo mcp-wl' });
  assert.equal(pass.isError, false, pass.text);
  const mwl = await mcpCall(W.token, 'ssh_exec', { connection: C.wl, command: 'id -un' });
  assert.match(mwl.text, /^错误 403: 命令未命中白名单/);
  for (const [tool, args] of [
    ['ssh_read_file', { connection: C.pw2, path: '/etc/hostname' }],
    ['ssh_write_file', { connection: C.pw2, path: `/tmp/cfssh-scope-mcp-${RUN}`, content: 'x' }],
  ]) {
    const r = await mcpCall(W.token, tool, args);
    assert.equal(r.isError, true, tool);
    assert.match(r.text, /^错误 403: 该令牌配置了命令白名单/, tool);
  }
  // 修改后 MCP 也立即生效
  ok(await patchToken(W, { commandWhitelist: [] }));
  const after = await mcpCall(W.token, 'ssh_exec', { connection: C.pw2, command: 'uname -s' });
  assert.equal(after.isError, false, after.text);
});
for (const tok of scopeTokens) await api('DELETE', `/v1/admin/tokens/${tok.id}`);

console.log('\n跳板');
await t('终端经跳板打开；跳板凭据一改，经它的终端就断开', async () => {
  const jt = `ui-jt-${RUN}`;
  ok(await api('PUT', `/v1/admin/connections/${jt}`, {
    json: { host: 'cfssh-target', port: 22, username: 'tester', password: 'testpass123', jumpHosts: [C.pw] },
  }));
  try {
    // cfssh-target:22 可能已被别的测试登记过，登记接口对相同指纹返回 exists
    ok(await api('POST', '/v1/trust-host', { json: { connection: jt, fingerprint: hostFp } }));
    const s = openShell(await ticketFor(jt));
    await until(() => s.has('ready') || s.closed, 15_000, 'ready');
    assert.ok(s.has('ready'), JSON.stringify(s.msgs));
    // 经跳板时目标机看到的来源地址就是容器自己
    s.send({ t: 'i', d: 'set -- $SSH_CONNECTION; [ "$1" = "$3" ] && echo via-jump-$((6*7))\r' });
    await until(() => s.out.includes('via-jump-42'), 10_000, '经跳板的终端');
    ok(await api('PUT', `/v1/admin/connections/${C.pw}`, { json: { ...base, password: 'testpass123' } }));
    await until(() => s.closed, 10_000, '跳板改动后终端断开');
    const del = await api('DELETE', `/v1/admin/connections/${C.pw}`);
    assert.equal(del.status, 409, JSON.stringify(del.data));
    assert.deepEqual(del.data.usedBy, [jt]);
  } finally {
    await api('DELETE', `/v1/admin/connections/${jt}`);
  }
});
await t('静态资源包含新表单功能', async () => {
  const r = await fetch(`${U}/app/views/machine-form.js`);
  assert.equal(r.status, 200);
  const js = await r.text();
  for (const s of ['testDraft', 'trustDraft', 'expectedUpdatedAt', 'jumpHosts', 'privilegeEnabled']) assert.ok(js.includes(s), s);
});

console.log('\n令牌有效期和次数（网页）');
await t('签发带有效期和上限的令牌：列表返回到期时间和用量，状态随用量、过期、吊销变化', async () => {
  const expiresAt = Date.now() + 7 * DAY;
  const r = await api('POST', '/v1/admin/tokens', { json: { name: `lim-ui-${RUN}`, expiresAt, maxUses: 1 } });
  ok(r, 201);
  const tok = r.data;
  assert.deepEqual([tok.expiresAt, tok.maxUses, tok.useCount], [expiresAt, 1, 0]);
  const row = async () => (await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === tok.id);
  // 有效：没用过
  assert.deepEqual([(await row()).expiresAt, (await row()).maxUses, (await row()).useCount], [expiresAt, 1, 0]);
  ok(await api('POST', '/v1/exec', { token: tok.token, json: { connection: C.pw, command: 'true' } }));
  // 次数已用完：useCount >= maxUses
  assert.equal((await row()).useCount, 1);
  assert.equal((await api('POST', '/v1/exec', { token: tok.token, json: { connection: C.pw, command: 'true' } })).status, 403);
  // 已过期：expiresAt 在过去
  d1(`UPDATE api_tokens SET expires_at = ${Date.now() - 1000} WHERE id = '${tok.id}'`);
  assert.ok((await row()).expiresAt <= Date.now());
  // 编辑对话框能延长、改上限
  const p = await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { expiresAt: Date.now() + DAY, maxUses: 5 } });
  ok(p);
  assert.deepEqual([p.data.maxUses, p.data.useCount], [5, 1]);
  ok(await api('POST', '/v1/exec', { token: tok.token, json: { connection: C.pw, command: 'true' } }));
  ok(await api('DELETE', `/v1/admin/tokens/${tok.id}`));
  assert.ok((await row()).revokedAt);
  // 页面脚本带上了这些字段和状态
  const js = await (await fetch(`${U}/app/views/tokens.js`)).text();
  for (const s of ['expiresAt', 'maxUses', 'useCount', '次数已用完', '已过期', 'datetime-local']) assert.ok(js.includes(s), s);
});

console.log('\n审计页搜索、筛选和导出');
const AE = await import(new URL('../public/app/audit-export.js', import.meta.url).href);
const ax = `ax-${RUN}`;
// 对齐到整分钟：自定义时间范围精确到分钟。放在几分钟前：时间范围换算成 id 边界时
// 假定顶层记录的 ts 接近写入时（见 src/db.ts 的 AUDIT_TS_SLACK），补写太早的 ts 会被边界漏掉
const AX_T0 = Math.floor((Date.now() - 5 * 60_000) / 60_000) * 60_000;
const AX_CMDS = 250;
d1(
  `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES
     (${AX_T0}, 'ax-cli', 'exec', '${ax}', '=HYPERLINK("http://evil")', 'exit=0'),
     (${AX_T0 + 1000}, 'ax-cli', 'exec', '${ax}', 'echo "quoted", with comma', 'timeout'),
     (${AX_T0 + 2000}, 'ax-cli/mcp', 'write-file', '${ax}', '/tmp/x (1 bytes)', 'created'),
     (${AX_T0 + 3000}, 'admin', 'shell', '${ax}', '交互式终端 80x24', 'exit=0 in=1 out=1 cmds=${AX_CMDS}'),
     (${AX_T0 + 64_000}, 'admin', 'token.revoke', '${ax}', 'line1
line2', 'ok');
   WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ${AX_CMDS})
   INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
     SELECT ${AX_T0 + 3000} + i, 'admin', 'shell.cmd', '${ax}', 'cmd-' || i, 'cmd', (SELECT id FROM audit WHERE connection = '${ax}' AND action = 'shell') FROM n;`,
);
/** 和网页一样：把筛选条件写进 hash，再从 hash 读回来换成接口参数 */
const viaHash = (f) => {
  const qs = AE.filtersToQuery({ ...AE.emptyFilters(), ...f });
  const back = AE.filtersFromQuery(new URLSearchParams(qs));
  return { hash: qs ? `#/audit?${qs}` : '#/audit', api: AE.filtersToApi(back) };
};
const auditBy = async (params, extra = {}) => {
  const qs = new URLSearchParams({ limit: '100', ...Object.fromEntries(Object.entries(params).map(([k, v]) => [k, String(v)])), ...extra });
  const r = await api('GET', `/v1/admin/audit?${qs}`);
  ok(r);
  return r.data;
};
await t('筛选条件写进 hash，刷新后读回来查到同样的记录', async () => {
  const a = viaHash({ connection: ax, actor: 'ax-cli', action: 'exec', outcome: 'failure', range: '7d' });
  assert.equal(a.hash, `#/audit?connection=${ax}&actor=ax-cli&action=exec&range=7d&outcome=failure`);
  assert.deepEqual((await auditBy(a.api)).map((x) => x.detail), ['echo "quoted", with comma']);
  const b = viaHash({ connection: ax, q: 'cmd-137' });
  assert.equal(b.hash, `#/audit?q=cmd-137&connection=${ax}`);
  const hit = await auditBy(b.api);
  assert.equal(hit.length, 1);
  assert.equal(hit[0].action, 'shell');
  const from = AE.msToLocal(AX_T0 + 60_000);
  const c = viaHash({ connection: ax, range: 'custom', from });
  assert.equal(c.hash, `#/audit?connection=${ax}&range=custom&from=${encodeURIComponent(from)}`);
  assert.deepEqual((await auditBy(c.api)).map((x) => x.action), ['token.revoke']);
  // 结束时间包含那一分钟
  const d = viaHash({ connection: ax, range: 'custom', to: AE.msToLocal(AX_T0) });
  assert.deepEqual((await auditBy(d.api)).map((x) => x.action), ['shell', 'write-file', 'exec', 'exec']);
  assert.equal((await auditBy(viaHash({ connection: ax, action: 'token.' }).api)).length, 1);
  assert.equal((await auditBy(viaHash({ connection: ax, actor: 'ax-cli/mcp' }).api)).length, 1);
  // 页面脚本把筛选写进地址栏，后退能回到上一组条件
  const js = await (await fetch(`${U}/app/views/audit.js`)).text();
  for (const s of ['pushState', 'filtersFromQuery', 'startAuditExport', '没有符合条件的记录']) assert.ok(js.includes(s), s);
});
/** 跑一遍网页的导出流程：登记、分页拉取（拿原文）、生成文件、补行数 */
const runExport = async (format, filters, opts = {}) => {
  const st = await api('POST', '/v1/admin/audit/export', { json: { format, ...filters } });
  ok(st, 201);
  const get = async (p) => {
    const r = await fetch(U + p, { headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'zh' } });
    assert.equal(r.status, 200, p);
    return r.json();
  };
  const res = await AE.collectAuditRows({
    before: st.data.before,
    fetchPage: ({ before, limit }) => get(`/v1/admin/audit?${new URLSearchParams({ limit, before, ...filters })}`),
    fetchChildren: ({ parent, after, limit }) => get(`/v1/admin/audit?${new URLSearchParams({ parent, after, limit })}`),
    ...opts,
  });
  const text = format === 'csv' ? AE.toCsv(res.rows) : AE.toJsonl(res.rows);
  const status = res.cancelled ? 'cancelled' : res.truncated ? 'truncated' : 'done';
  ok(await api('POST', '/v1/admin/audit/export/finish', { json: { id: st.data.id, rows: res.rows.length, status } }));
  const logRow = (await api('GET', '/v1/admin/audit?limit=20&action=audit.export')).data.find((x) => x.id === st.data.id);
  return { ...res, text, logRow };
};
await t('导出 CSV：终端会话带全部命令（超过 200 条），防公式注入，引号和换行转义，导出本身记审计', async () => {
  const filters = AE.filtersToApi({ ...AE.emptyFilters(), connection: ax });
  const r = await runExport('csv', filters, { pageSize: 2, childPageSize: 100 });
  assert.equal(r.rows.length, 5 + AX_CMDS);
  assert.ok(r.text.startsWith('\uFEFFid,time,ts,actor,action,connection,detail,outcome,duration_ms,parent_id\r\n'));
  const lines = r.text.slice(1).split('\r\n');
  assert.ok(lines.some((l) => l.includes(`,"'=HYPERLINK(""http://evil"")",`)), '公式前加单引号，引号写两遍');
  assert.ok(lines.some((l) => l.includes(',"echo ""quoted"", with comma",')));
  assert.ok(r.text.includes('"line1\nline2"'), '换行包在引号里');
  const shellAt = r.rows.findIndex((x) => x.action === 'shell');
  const kids = r.rows.slice(shellAt + 1, shellAt + 1 + AX_CMDS);
  assert.deepEqual(kids.map((x) => x.detail), Array.from({ length: AX_CMDS }, (_, i) => `cmd-${i + 1}`));
  assert.ok(kids.every((x) => x.parent_id === r.rows[shellAt].id));
  // 拿的是库里存的原文（不翻译）
  assert.ok(r.text.includes('交互式终端 80x24'));
  assert.equal(r.logRow.outcome, `rows=${5 + AX_CMDS}`);
  assert.equal(r.logRow.detail, `csv connection="${ax}"`);
});
await t('导出 JSON Lines；超过上限截断并记下来；取消后不生成文件', async () => {
  const filters = AE.filtersToApi({ ...AE.emptyFilters(), connection: ax, actor: 'ax-cli' });
  const j = await runExport('jsonl', filters);
  const recs = j.text.trim().split('\n').map((l) => JSON.parse(l));
  // 按身份筛选时连同它的 MCP 调用（ax-cli/mcp 的 write-file）一起算
  assert.deepEqual(recs.map((x) => x.detail), ['/tmp/x (1 bytes)', 'echo "quoted", with comma', '=HYPERLINK("http://evil")']);
  assert.deepEqual(Object.keys(recs[0]), AE.EXPORT_COLUMNS);
  assert.equal(j.logRow.detail, `jsonl connection="${ax}" actor="ax-cli"`);
  const cut = await runExport('csv', AE.filtersToApi({ ...AE.emptyFilters(), connection: ax }), { max: 10 });
  assert.equal(cut.truncated, true);
  assert.equal(cut.rows.length, 10);
  assert.equal(cut.logRow.outcome, 'rows=10 truncated');
  const ac = new AbortController();
  ac.abort();
  const cancelled = await runExport('csv', filters, { signal: ac.signal });
  assert.equal(cancelled.cancelled, true);
  assert.equal(cancelled.logRow.outcome, 'cancelled rows=0');
});
d1(`DELETE FROM audit WHERE connection = '${ax}'`);

console.log('\n命令输出留存和归档开关');
const { execOutputKey } = await import(new URL('../src/execout.ts', import.meta.url).href);
const BUCKET = 'cf-ssh-gateway-audit';
/** 直接读写本地模拟的 R2（和 npm run dev 用的是同一份状态） */
const r2 = (args) => execFileSync('npx', ['wrangler', 'r2', 'object', ...args, '--local'], { cwd: ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
const r2get = (key) => {
  const f = path.join(TMP, `r2-${crypto.randomUUID()}.bin`);
  try {
    r2(['get', `${BUCKET}/${key}`, '--file', f]);
    return fs.readFileSync(f);
  } catch {
    return null;
  }
};
const r2put = (key, buf) => {
  const f = path.join(TMP, `r2-${crypto.randomUUID()}.bin`);
  fs.writeFileSync(f, buf);
  r2(['put', `${BUCKET}/${key}`, '--file', f]);
};
const r2del = (key) => {
  try {
    r2(['delete', `${BUCKET}/${key}`]);
  } catch {}
};
const outSettings = (await api('GET', '/v1/admin/settings')).data;
const patchSettings = async (json) => ok(await api('PATCH', '/v1/admin/settings', { json }));
/** 按命令里的唯一标记找那条 exec 记录 */
const execRow = async (mark) => (await api('GET', `/v1/admin/audit?limit=5&action=exec&q=${encodeURIComponent(mark)}`)).data[0];
/** 等输出留存的标记写上（留存在命令返回之后才做） */
const waitMark = async (mark, want) => {
  const t0 = Date.now();
  let row;
  while (Date.now() - t0 < 10_000) {
    row = await execRow(mark);
    if (row && row.exec_output === want) return row;
    await sleep(100);
  }
  assert.fail(`等 exec_output=${want} 超时，现在是 ${JSON.stringify(row && { outcome: row.outcome, exec_output: row.exec_output })}`);
};
const viewOutput = (id, opts) => api('GET', `/v1/admin/audit/exec-output?id=${id}`, opts);
const viewLogs = async () => (await api('GET', '/v1/admin/audit?limit=100&action=exec.output.view')).data;
/** 某个动作最新一条审计的 id：前后对比，看有没有新写入 */
const lastId = async (action) => (await api('GET', `/v1/admin/audit?limit=1&action=${action}`)).data[0]?.id ?? 0;
const runExec = (command, opts = {}) => api('POST', '/v1/exec', { json: { connection: C.pw, command }, ...opts });

await t('设置：用户名映射整份替换，身份转小写、按身份排序；校验不过和令牌来改都不存；增、删、改名各记一条审计（中英文），没变的不记；whoami 只给管理网页带上映射', async () => {
  const before = (await api('GET', '/v1/admin/settings')).data.actorAliases;
  assert.ok(Array.isArray(before), JSON.stringify(before));
  const who = `alias-${RUN}@example.com`;
  const svc = `svc${RUN}.access`;
  const put = (list, opts = {}) => api('PATCH', '/v1/admin/settings', { json: { actorAliases: list }, ...opts });
  const mine = (list) => list.filter((x) => x.identity === who || x.identity === svc);
  try {
    const bads = [
      { [who]: '甲' },
      [{ identity: 'admin', name: '甲' }],
      [{ identity: `mac(${who})`, name: '甲' }],
      [{ identity: who, name: '甲(乙)' }],
      [{ identity: who, name: '甲/mcp' }],
      [{ identity: who, name: ' ' }],
      [{ identity: who, name: '字'.repeat(33) }],
      [{ identity: who }],
      [{ identity: who, name: '甲' }, { identity: who.toUpperCase(), name: '乙' }],
    ];
    for (const bad of bads) assert.equal((await put(bad)).status, 400, JSON.stringify(bad));
    assert.equal((await put([{ identity: who, name: '甲' }], { token: client.token })).status, 403);
    assert.deepEqual((await api('GET', '/v1/admin/settings')).data.actorAliases, before, '被拒绝的都没存下');

    const start = await lastId('settings.update');
    const r1 = await put([...before, { identity: svc, name: 'CI' }, { identity: who.toUpperCase(), name: ' 甲 ' }]);
    ok(r1);
    assert.deepEqual(mine(r1.data.actorAliases), [{ identity: who, name: '甲' }, { identity: svc, name: 'CI' }]);
    const ids = r1.data.actorAliases.map((x) => x.identity);
    assert.deepEqual(ids, [...ids].sort(), '按身份排序');
    // 原样再存一次、只调个顺序：都不算改动
    ok(await put(r1.data.actorAliases));
    ok(await put([...r1.data.actorAliases].reverse()));
    const r2 = await put([...before, { identity: who, name: '乙' }]);
    ok(r2);
    assert.deepEqual(mine(r2.data.actorAliases), [{ identity: who, name: '乙' }]);
    await sleep(300);
    const logs = (await api('GET', '/v1/admin/audit?limit=20&action=settings.update')).data.filter((e) => e.id > start);
    assert.deepEqual(
      logs.map((e) => e.detail).sort(),
      [
        `身份别名：新增 ${who} → 甲`,
        `身份别名：新增 ${svc} → CI`,
        `身份别名：${who}：甲 → 乙`,
        `身份别名：删除 ${svc}（原：CI）`,
      ].sort(),
    );
    const en = await fetch(`${U}/v1/admin/audit?limit=20&action=settings.update`, {
      headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
    });
    const enLogs = (await en.json()).filter((e) => e.id > start).map((e) => e.detail);
    assert.ok(enLogs.includes(`Identity alias: added ${who} → 甲`), JSON.stringify(enLogs));
    assert.ok(enLogs.includes(`Identity alias: ${who}: 甲 → 乙`), JSON.stringify(enLogs));
    assert.ok(enLogs.includes(`Identity alias: removed ${svc} (was CI)`), JSON.stringify(enLogs));

    // 管理网页的请求带 X-CFSSH-Web：whoami 里有映射；命令行的 whoami 不变；令牌带着这个头也拿不到
    const whoami = async (token, headers = {}) => (await fetch(`${U}/v1/whoami`, { headers: { Authorization: `Bearer ${token}`, ...headers } })).json();
    assert.deepEqual(mine((await whoami(admin.token, { 'X-CFSSH-Web': '1' })).actorAliases), [{ identity: who, name: '乙' }]);
    assert.equal('actorAliases' in (await whoami(admin.token)), false);
    assert.equal('actorAliases' in (await whoami(client.token, { 'X-CFSSH-Web': '1' })), false);
  } finally {
    await put(before);
  }
});
await t('设置：归档开关和输出留存的字段、校验；令牌不能改；改动记审计，没变的不记', async () => {
  const cur = outSettings;
  for (const k of ['archiveBucket', 'auditArchive', 'auditArchiveEnabled', 'execOutput', 'execOutputEnabled']) {
    assert.equal(typeof cur[k], 'boolean', k);
  }
  assert.equal(cur.auditArchiveEnabled, cur.archiveBucket && cur.auditArchive);
  assert.equal(cur.execOutputEnabled, cur.archiveBucket && cur.execOutput);
  assert.ok(Number.isInteger(cur.execOutputRetentionDays) && cur.execOutputRetentionDays >= 1);
  assert.equal(cur.execOutputMaxBytes, 256 * 1024);
  for (const bad of [
    { execOutput: 'yes' },
    { execOutput: 1 },
    { execOutput: null },
    { auditArchive: 'on' },
    { auditArchive: 0 },
    { execOutputRetentionDays: 0 },
    { execOutputRetentionDays: 3651 },
    { execOutputRetentionDays: null },
    { execOutputRetentionDays: 1.5 },
    { execOutputRetentionDays: '7' },
    { execOutput: true, nope: 1 },
  ]) {
    assert.equal((await api('PATCH', '/v1/admin/settings', { json: bad })).status, 400, JSON.stringify(bad));
  }
  assert.equal((await api('PATCH', '/v1/admin/settings', { token: client.token, json: { execOutput: true } })).status, 403);
  assert.equal((await api('PATCH', '/v1/admin/settings', { token: client.token, json: { auditArchive: false } })).status, 403);
  assert.equal((await api('GET', '/v1/admin/settings')).data.execOutput, cur.execOutput, '被拒的请求没有改动设置');
  try {
    // 先落到一个确定的状态，再改：两项各记一条审计
    await patchSettings({ execOutput: false, execOutputRetentionDays: 30 });
    const before = await lastId('settings.update');
    await patchSettings({ execOutput: false, execOutputRetentionDays: 30 });
    await sleep(300);
    assert.equal(await lastId('settings.update'), before, '值没变不记审计');
    if (!cur.archiveBucket) {
      const r = await api('PATCH', '/v1/admin/settings', { json: { execOutput: true } });
      assert.equal(r.status, 400, '没配存储桶时开不了');
      assert.match(r.data.error, /R2 存储桶/);
      return;
    }
    const r = await api('PATCH', '/v1/admin/settings', { json: { execOutput: true, execOutputRetentionDays: 7 } });
    ok(r);
    assert.equal(r.data.execOutput, true);
    assert.equal(r.data.execOutputEnabled, true);
    assert.equal(r.data.execOutputRetentionDays, 7);
    const logs = (await api('GET', '/v1/admin/audit?limit=20&action=settings.update')).data.map((e) => e.detail);
    assert.ok(logs.includes('命令输出留存：关闭 → 开启'), JSON.stringify(logs.slice(0, 4)));
    assert.ok(logs.includes('命令输出保留期限：30 天 → 7 天'), JSON.stringify(logs.slice(0, 4)));
    const en = await fetch(`${U}/v1/admin/audit?limit=20&action=settings.update`, {
      headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
    });
    const enLogs = (await en.json()).map((e) => e.detail);
    assert.ok(enLogs.includes('Command output retention: off → on'), JSON.stringify(enLogs.slice(0, 4)));
    assert.ok(enLogs.includes('Command output retention period: 30 days → 7 days'), JSON.stringify(enLogs.slice(0, 4)));
    // 输出不比审计记录留得更久：两个期限取短的
    assert.equal((await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: 3 } })).data.execOutputEffectiveDays, 3);
    assert.equal((await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: 90 } })).data.execOutputEffectiveDays, 7);
    assert.equal((await api('PATCH', '/v1/admin/settings', { json: { auditRetentionDays: null } })).data.execOutputEffectiveDays, 7);
  } finally {
    await patchSettings({ auditRetentionDays: origSettings.auditRetentionDays, execOutputRetentionDays: 30 });
  }
});

if (!outSettings.archiveBucket) {
  console.log('  - 没配 ARCHIVE 存储桶，跳过输出留存和归档开关的用例');
} else {
  const M = {
    off: `out-off-${RUN}`,
    denied: `out-denied-${RUN}`,
    http: `out-http-${RUN}`,
    mcp: `out-mcp-${RUN}`,
    empty: `out-empty-${RUN}`,
    big: `out-big-${RUN}`,
    victim: `out-victim-${RUN}`,
    purge: `out-purge-${RUN}`,
  };
  let httpRow;
  let httpOut;

  await t('留存关着：命令照常执行，审计行不带标记，R2 里没有对象，也看不了', async () => {
    await patchSettings({ execOutput: false });
    const r = await runExec(`echo ${M.off}`);
    ok(r);
    assert.equal(r.data.stdout, `${M.off}\n`);
    await sleep(800);
    const row = await execRow(M.off);
    assert.equal(row.outcome, 'exit=0');
    assert.equal(row.exec_output, null);
    assert.equal(r2get(execOutputKey(row.ts, row.id)), null);
    const v = await viewOutput(row.id);
    assert.equal(v.status, 404);
    assert.match(v.data.error, /没有保存输出/);
  });

  await t('留存开着：令牌执行的命令，返回内容和以前一样；管理员能把 stdout、stderr 原样看回来', async () => {
    await patchSettings({ execOutput: true });
    const r = await runExec(`printf 'out %s\\n第二行\\n' ${M.http}; printf 'err 密码 %s\\n' ${M.http} >&2; exit 7`, { token: client.token });
    ok(r);
    assert.deepEqual(Object.keys(r.data).sort(), ['abnormal', 'exitCode', 'ok', 'stderr', 'stdout', 'timedOut', 'truncated'], '返回给调用方的字段没有多出来');
    assert.equal(r.data.stdout, `out ${M.http}\n第二行\n`);
    assert.equal(r.data.stderr, `err 密码 ${M.http}\n`);
    httpOut = r.data;
    httpRow = await waitMark(M.http, 'saved');
    assert.equal(httpRow.outcome, 'exit=7', '结果照常是 exit=N，标记不写进 outcome');
    const res = await fetch(`${U}/v1/admin/audit/exec-output?id=${httpRow.id}`, { headers: { Authorization: `Bearer ${admin.token}` } });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const out = await res.json();
    assert.deepEqual(out, {
      id: httpRow.id,
      exitCode: 7,
      signal: null,
      timedOut: false,
      abnormal: false,
      captureTruncated: false,
      truncated: false,
      stdout: { text: r.data.stdout, tail: '', bytes: Buffer.byteLength(r.data.stdout), omitted: 0 },
      stderr: { text: r.data.stderr, tail: '', bytes: Buffer.byteLength(r.data.stderr), omitted: 0 },
    });
  });

  await t('查看输出不记审计：看几次都不多出记录', async () => {
    const before = await lastId('');
    ok(await viewOutput(httpRow.id));
    ok(await viewOutput(httpRow.id));
    await sleep(300);
    assert.equal(await lastId(''), before, '没有新的审计记录');
    assert.ok(!(await viewLogs()).some((e) => e.detail.startsWith(`#${httpRow.id} `)), '没有这条命令的查看记录');
  });

  await t('审计列表、搜索、结果筛选不受标记影响；子记录查询照常', async () => {
    const failed = (await api('GET', `/v1/admin/audit?limit=5&outcome=failure&q=${M.http}&action=exec`)).data;
    assert.equal(failed.length, 0, 'exit=7 是命令跑完了，不算失败');
    const success = (await api('GET', `/v1/admin/audit?limit=5&outcome=success&q=${M.http}&action=exec`)).data;
    assert.deepEqual(success.map((e) => e.id), [httpRow.id]);
    const off = await execRow(M.off);
    assert.ok((await api('GET', `/v1/admin/audit?limit=5&outcome=success&q=${M.off}&action=exec`)).data.some((e) => e.id === off.id));
    ok(await api('GET', `/v1/admin/audit?parent=${httpRow.id}&limit=10`));
  });

  await t('令牌看不了输出（静态令牌、网页签发的令牌都是 403），也不留查看记录', async () => {
    const before = await lastId('exec.output.view');
    const denied = await viewOutput(httpRow.id, { token: client.token });
    assert.equal(denied.status, 403);
    assert.ok(!JSON.stringify(denied.data).includes(M.http));
    const tok = (await api('POST', '/v1/admin/tokens', { json: { name: `outview-${RUN}` } })).data;
    try {
      assert.equal((await viewOutput(httpRow.id, { token: tok.token })).status, 403);
    } finally {
      await api('DELETE', `/v1/admin/tokens/${tok.id}`);
    }
    assert.equal((await fetch(`${U}/v1/admin/audit/exec-output?id=${httpRow.id}`)).status, 401);
    await sleep(300);
    assert.equal(await lastId('exec.output.view'), before);
  });

  await t('查看接口：id 不合法 400；不存在、不是命令记录、没存输出都是 404，不留查看记录', async () => {
    const before = await lastId('exec.output.view');
    for (const id of ['abc', '0', '-1', '1.5', '']) assert.equal((await viewOutput(id)).status, 400, id);
    const none = await viewOutput(999_999_999_999);
    assert.equal(none.status, 404);
    assert.match(none.data.error, /没有这条命令记录/);
    const other = (await api('GET', '/v1/admin/audit?limit=1&action=settings.update')).data[0];
    assert.equal((await viewOutput(other.id)).status, 404);
    const viewRow = (await viewLogs())[0];
    assert.equal((await viewOutput(viewRow.id)).status, 404, '查看记录本身不是命令记录');
    const en = await fetch(`${U}/v1/admin/audit/exec-output?id=${(await execRow(M.off)).id}`, {
      headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
    });
    assert.equal(en.status, 404);
    assert.equal((await en.json()).error, 'No output was saved for this record');
    await sleep(300);
    assert.equal(await lastId('exec.output.view'), before);
  });

  await t('MCP 的 ssh_exec 同样留存；没有输出的命令标 empty，不占对象', async () => {
    const res = await fetch(`${U}/mcp`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${client.token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'ssh_exec', arguments: { connection: C.pw, command: `echo ${M.mcp}` } },
      }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(body.result.content[0].text.includes(M.mcp), JSON.stringify(body).slice(0, 200));
    const row = await waitMark(M.mcp, 'saved');
    assert.match(row.actor, /\/mcp$/);
    const out = await viewOutput(row.id);
    ok(out);
    assert.equal(out.data.stdout.text, `${M.mcp}\n`);

    ok(await runExec(`true # ${M.empty}`));
    const empty = await waitMark(M.empty, 'empty');
    assert.equal(r2get(execOutputKey(empty.ts, empty.id)), null);
    assert.equal((await viewOutput(empty.id)).status, 404);
  });

  await t('被拒绝、连不上的命令没有输出可存：不带标记', async () => {
    const r = await api('POST', '/v1/exec', { json: { connection: C.wl, command: `ls ${M.denied}` } });
    assert.equal(r.status, 403);
    await sleep(500);
    const row = await execRow(M.denied);
    assert.match(row.outcome, /^error 403/);
    assert.equal(row.exec_output, null);
  });

  await t('输出压缩后超过上限：只存开头和结尾并标 truncated，调用方拿到的仍是完整输出', async () => {
    const r = await runExec(`head -c 600000 /dev/urandom | base64 -w 76 # ${M.big}`);
    ok(r);
    const full = r.data.stdout;
    assert.ok(full.length > 800_000, `输出 ${full.length} 字节`);
    assert.equal(r.data.truncated, false);
    const row = await waitMark(M.big, 'truncated');
    assert.equal(row.outcome, 'exit=0');
    const out = (await viewOutput(row.id)).data;
    assert.equal(out.truncated, true);
    assert.equal(out.captureTruncated, false);
    const s = out.stdout;
    assert.equal(s.bytes, full.length);
    assert.ok(s.omitted > 100_000, `省略 ${s.omitted}`);
    assert.equal(s.text.length + s.tail.length + s.omitted, s.bytes);
    assert.ok(s.text.length > 50_000 && s.tail.length > 50_000);
    assert.ok(full.startsWith(s.text), '开头对得上');
    assert.ok(full.endsWith(s.tail), '结尾对得上');
    const obj = r2get(execOutputKey(row.ts, row.id));
    assert.ok(obj && obj.length <= 256 * 1024 + 64, `对象 ${obj && obj.length} 字节`);
  });

  await t('R2 里是密文：开头 CFX1，找不到明文；挪给别的记录解不开，查看报 500', async () => {
    const key = execOutputKey(httpRow.ts, httpRow.id);
    const obj = r2get(key);
    assert.ok(obj, `R2 里有 ${key}`);
    assert.equal(obj.subarray(0, 4).toString('latin1'), 'CFX1');
    assert.ok(!obj.includes(Buffer.from(M.http)), '对象里没有明文');
    // 另跑一条命令，把上面那个对象原样放到它的 key 下：密文绑定了审计 id，解不开
    ok(await runExec(`echo ${M.victim}`));
    const victim = await waitMark(M.victim, 'saved');
    r2put(execOutputKey(victim.ts, victim.id), obj);
    const v = await viewOutput(victim.id);
    assert.equal(v.status, 500);
    assert.match(v.data.error, /输出解不开/);
    assert.ok(!JSON.stringify(v.data).includes(M.http));
    // 原来那条不受影响
    assert.equal((await viewOutput(httpRow.id)).data.stdout.text, httpOut.stdout);
  });

  await t('定时清理：过期的输出从 R2 删掉，记录显示 expired，记一条 exec.output.prune；没过期的和别的对象不动', async () => {
    const conn = `outprune-${RUN}`;
    const now = Date.now();
    const oldTs = now - 40 * DAY;
    // 前面的用例跑过定时清理，已经记下「这个时间之前的输出都删了」；清掉它，从没清理过的状态开始
    d1(`DELETE FROM settings WHERE key = 'execOutput.lastPrune'`);
    const oldId = d1(
      `INSERT INTO audit (ts, actor, action, connection, detail, outcome, exec_output)
       VALUES (${oldTs}, 'e2e', 'exec', '${conn}', 'echo old', 'exit=0', 'saved') RETURNING id`,
    )[0].id;
    const oldKey = execOutputKey(oldTs, oldId);
    const stranger = `exec/keep-${RUN}.txt`;
    const freshKey = execOutputKey(httpRow.ts, httpRow.id);
    r2put(oldKey, Buffer.from('CFX1 planted by e2e'));
    r2put(stranger, Buffer.from('not ours'));
    const archivesBefore = (await api('GET', '/v1/admin/audit/archives?limit=1000')).data.items.map((i) => i.key);
    try {
      assert.ok(r2get(oldKey), '过期对象放进去了');
      assert.equal((await api('GET', '/v1/admin/settings')).data.execOutputLastPrune, null);
      // 审计永久保留（这一轮不清审计）。期限够长时 40 天前的输出照常能看
      await patchSettings({ auditRetentionDays: null, execOutput: true, execOutputRetentionDays: 3650 });
      assert.equal((await api('GET', `/v1/admin/audit?limit=5&connection=${conn}`)).data[0].exec_output, 'saved');
      // 改成保留 30 天：还没清理，40 天前的输出也立刻算过期，看不了、不留查看记录
      await patchSettings({ execOutputRetentionDays: 30 });
      assert.equal((await api('GET', `/v1/admin/audit?limit=5&connection=${conn}`)).data[0].exec_output, 'expired');
      const viewsBefore = await lastId('exec.output.view');
      const early = await viewOutput(oldId);
      assert.equal(early.status, 404);
      assert.match(early.data.error, /过了保留期限/);
      assert.equal(await lastId('exec.output.view'), viewsBefore);
      assert.ok(r2get(oldKey), '清理之前对象还在');
      assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
      const t0 = Date.now();
      while (r2get(oldKey) && Date.now() - t0 < 15_000) await sleep(300);
      assert.equal(r2get(oldKey), null, '过期的输出删掉了');
      const s = (await api('GET', '/v1/admin/settings')).data;
      const p = s.execOutputLastPrune;
      assert.ok(p && p.deleted >= 1 && p.more === false && !p.error, JSON.stringify(p));
      assert.ok(Date.now() - p.at < 60_000);
      assert.ok(Math.abs(p.cutoff - (p.at - 30 * DAY)) < 1000);
      assert.equal(p.through, p.cutoff);
      // 审计行还在，列表里标成 expired；看不了，也不留查看记录
      const views = await lastId('exec.output.view');
      const row = (await api('GET', `/v1/admin/audit?limit=5&connection=${conn}`)).data[0];
      assert.equal(row.id, oldId);
      assert.equal(row.exec_output, 'expired');
      const gone = await viewOutput(oldId);
      assert.equal(gone.status, 404);
      assert.match(gone.data.error, /过了保留期限/);
      assert.equal(await lastId('exec.output.view'), views);
      // 没过期的输出、exec/ 下不是网关写的对象、audit/ 下的归档都还在
      assert.ok(r2get(freshKey), '没过期的输出还在');
      assert.equal((await execRow(M.http)).exec_output, 'saved');
      assert.equal((await viewOutput(httpRow.id)).data.stdout.text, httpOut.stdout);
      assert.ok(r2get(stranger), '认不出的对象不动');
      const archivesAfter = (await api('GET', '/v1/admin/audit/archives?limit=1000')).data.items.map((i) => i.key);
      assert.deepEqual(archivesAfter, archivesBefore, '审计归档没被碰');
      const log = (await api('GET', '/v1/admin/audit?limit=5&action=exec.output.prune')).data[0];
      assert.ok(log, '清理本身记一条审计');
      assert.equal(log.actor, 'system');
      assert.equal(log.outcome, 'ok');
      assert.match(log.detail, /^删除 .+ 之前的命令输出 \d+ 份（保留 30 天）$/);
      const en = await fetch(`${U}/v1/admin/audit?limit=5&action=exec.output.prune`, {
        headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
      });
      assert.match((await en.json())[0].detail, /^Deleted \d+ saved command outputs before .+ \(retention: 30 days\)$/);
      // 留存关掉以后照样清理：再放一个过期的，关掉留存再跑一次
      r2put(oldKey, Buffer.from('CFX1 planted again'));
      await patchSettings({ execOutput: false });
      assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
      const t1 = Date.now();
      while (r2get(oldKey) && Date.now() - t1 < 15_000) await sleep(300);
      assert.equal(r2get(oldKey), null, '留存关着时过期的输出也会删');
    } finally {
      r2del(oldKey);
      r2del(stranger);
      d1(`DELETE FROM audit WHERE connection = '${conn}'`);
      await patchSettings({ auditRetentionDays: origSettings.auditRetentionDays });
    }
  });

  await t('删除全部已存的输出：管理员才能删，先记审计；删完都看不了，别的对象不动', async () => {
    await patchSettings({ execOutput: true });
    ok(await runExec(`echo ${M.purge}`));
    const row = await waitMark(M.purge, 'saved');
    const key = execOutputKey(row.ts, row.id);
    const stranger = `exec/keep-purge-${RUN}.txt`;
    r2put(stranger, Buffer.from('not ours'));
    const archivesBefore = (await api('GET', '/v1/admin/audit/archives?limit=1000')).data.items.map((i) => i.key);
    try {
      assert.ok(r2get(key), '输出存进去了');
      // 令牌不能删
      assert.equal((await api('POST', '/v1/admin/exec-output/purge', { token: client.token })).status, 403);
      assert.ok(r2get(key), '令牌删不了');

      const before = await lastId('exec.output.purge');
      const r = await api('POST', '/v1/admin/exec-output/purge');
      ok(r);
      assert.ok(r.data.deleted >= 1, JSON.stringify(r.data));
      assert.equal(r.data.more, false);
      assert.ok(Number.isInteger(r.data.recordingsDeleted) && r.data.recordingsDeleted >= 0, '录像一并删，返回里带上删了几段');
      assert.equal(r.data.recordingsMore, false);
      assert.equal(r2get(key), null, '输出删掉了');
      assert.ok(r2get(stranger), '认不出的对象不动');
      const archivesAfter = (await api('GET', '/v1/admin/audit/archives?limit=1000')).data.items.map((i) => i.key);
      assert.deepEqual(archivesAfter, archivesBefore, '审计归档没被碰');
      const p = r.data.settings.execOutputLastPrune;
      assert.ok(p && p.deleted === r.data.deleted && !p.error, JSON.stringify(p));
      assert.ok(p.through >= row.ts, '删到的时间点盖过这条');
      const log = (await api('GET', '/v1/admin/audit?limit=5&action=exec.output.purge')).data[0];
      assert.ok(log && log.id > before, '删除本身记一条审计');
      assert.equal(log.actor, 'admin');
      assert.equal(log.outcome, 'ok');
      assert.equal(log.detail, '删除全部留存的命令输出和终端录像');
      const en = await fetch(`${U}/v1/admin/audit?limit=5&action=exec.output.purge`, {
        headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
      });
      assert.equal((await en.json())[0].detail, 'Deleted all saved command output and terminal recordings');
      // 删过的记录显示 expired，看不了
      assert.equal((await execRow(M.purge)).exec_output, 'expired');
      const gone = await viewOutput(row.id);
      assert.equal(gone.status, 404);
      // 删完以后新执行的命令照常保存、能看
      ok(await runExec(`echo ${M.purge}-after`));
      const after = await waitMark(`${M.purge}-after`, 'saved');
      assert.equal((await viewOutput(after.id)).status, 200);
    } finally {
      r2del(stranger);
    }
  });

  await t('审计归档开关：停用后定时清理直接删除、不写 R2，改动记审计；重新启用后照常归档', async () => {
    const conn = `noarch-${RUN}`;
    const now = Date.now();
    const seed = () =>
      d1(
        `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES
           (${now - 100 * DAY}, 'e2e', 'test.old', '${conn}', 'old-1', 'ok'),
           (${now - 100 * DAY}, 'e2e', 'test.old', '${conn}', 'old-2', 'ok'),
           (${now - 10 * DAY}, 'e2e', 'test.new', '${conn}', 'new', 'ok')`,
      );
    const left = () => d1(`SELECT detail FROM audit WHERE connection = '${conn}' ORDER BY id`).map((r) => r.detail);
    const archiveKeys = async () => (await api('GET', '/v1/admin/audit/archives?limit=1000')).data.items.map((i) => i.key);
    const runPrune = async () => {
      assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
      const t0 = Date.now();
      while (left().length !== 1 && Date.now() - t0 < 15_000) await sleep(300);
      assert.deepEqual(left(), ['new']);
    };
    try {
      await patchSettings({ auditArchive: true });
      seed();
      const off = await api('PATCH', '/v1/admin/settings', { json: { auditArchive: false, auditRetentionDays: 90 } });
      ok(off);
      assert.equal(off.data.auditArchive, false);
      assert.equal(off.data.auditArchiveEnabled, false, '配了桶但开关关着：不归档');
      assert.equal(off.data.archiveBucket, true);
      const logs = (await api('GET', '/v1/admin/audit?limit=20&action=settings.update')).data.map((e) => e.detail);
      assert.ok(logs.includes('审计归档：开启 → 关闭'), JSON.stringify(logs.slice(0, 4)));
      const keysBefore = await archiveKeys();
      await runPrune();
      const s = (await api('GET', '/v1/admin/settings')).data;
      assert.ok(s.auditLastPrune.deleted >= 2, JSON.stringify(s.auditLastPrune));
      assert.equal(s.auditLastPrune.archived, undefined, '直接删除的清理结果里没有归档信息');
      assert.equal(s.auditLastPrune.objects, undefined);
      assert.deepEqual(await archiveKeys(), keysBefore, 'R2 里没有多出归档文件');
      const pruneLog = (await api('GET', '/v1/admin/audit?limit=5&action=audit.prune')).data[0];
      assert.match(pruneLog.detail, /^删除 .+ 之前的审计记录 \d+ 条/);
      assert.ok(!/R2/.test(pruneLog.detail), pruneLog.detail);
      // 归档文件的列表和下载在停用时照常能用
      assert.equal((await api('GET', '/v1/admin/audit/archives?limit=5')).data.enabled, true);

      // 重新启用：同样的记录这回先进 R2
      d1(`DELETE FROM audit WHERE connection = '${conn}'`);
      seed();
      const on = await api('PATCH', '/v1/admin/settings', { json: { auditArchive: true } });
      assert.equal(on.data.auditArchiveEnabled, true);
      await runPrune();
      const s2 = (await api('GET', '/v1/admin/settings')).data;
      assert.ok(s2.auditLastPrune.archived >= 2 && s2.auditLastPrune.objects >= 1, JSON.stringify(s2.auditLastPrune));
      assert.ok((await archiveKeys()).some((k) => !keysBefore.includes(k)), 'R2 里多了归档文件');
    } finally {
      d1(`DELETE FROM audit WHERE connection = '${conn}'`);
      await patchSettings({ auditArchive: outSettings.auditArchive, auditRetentionDays: origSettings.auditRetentionDays });
    }
  });

  // 这一段留下的输出对象和审计行
  for (const mark of Object.values(M)) {
    const row = await execRow(mark);
    if (row) r2del(execOutputKey(row.ts, row.id));
  }
}
await patchSettings({ execOutput: outSettings.execOutput, execOutputRetentionDays: outSettings.execOutputRetentionDays });

console.log('\n终端录像');
const { recordingKey } = await import(new URL('../src/recording.ts', import.meta.url).href);
const recSettings = (await api('GET', '/v1/admin/settings')).data;
const REC_CONN = C.pw2;
const REC_MAX = 8 * 1024 * 1024;
/** 加密后比 gzip 多出来的字节：4 字节标识、12 字节 IV、16 字节校验 */
const REC_OVERHEAD = 32;
const recMeta = (id, opts) => api('GET', `/v1/admin/audit/recording?id=${id}`, opts);
const recChunk = (id, seq, ticket, { token = admin.token, lang } = {}) =>
  fetch(`${U}/v1/admin/audit/recording/chunk?id=${id}&seq=${seq}${ticket === undefined ? '' : `&ticket=${encodeURIComponent(ticket)}`}`, {
    headers: { Authorization: `Bearer ${token}`, ...(lang ? { 'X-CFSSH-Lang': lang } : {}) },
  });
const recRow = async (id) =>
  (await api('GET', `/v1/admin/audit?limit=50&action=shell&connection=${encodeURIComponent(REC_CONN)}`)).data.find((r) => r.id === id);
/** 等录像的标记写上（最后一块在终端关掉之后才写完） */
const waitRec = async (id, want, ms = 15_000) => {
  const t0 = Date.now();
  let row;
  while (Date.now() - t0 < ms) {
    row = await recRow(id);
    if (row && row.recording === want) return row;
    await sleep(150);
  }
  assert.fail(`等 recording=${want} 超时，现在是 ${JSON.stringify(row && { outcome: row.outcome, recording: row.recording })}`);
};
/** 开一个终端；返回它和这次会话的 shell 审计行 id */
const recOpen = async ({ cols = 100, rows = 30 } = {}) => {
  const before = await lastId('shell');
  const s = openShell(await ticketFor(REC_CONN), { cols, rows });
  await until(() => s.has('ready') || s.closed, 15_000, 'ready');
  assert.ok(s.has('ready'), JSON.stringify(s.msgs));
  const row = (await api('GET', `/v1/admin/audit?limit=5&action=shell&connection=${encodeURIComponent(REC_CONN)}`)).data.find((r) => r.id > before);
  assert.ok(row, '找到这次会话的审计行');
  s.id = row.id;
  s.ts = row.ts;
  s.line = async (text, marker) => {
    s.send({ t: 'i', d: text + '\r' });
    await until(() => s.out.includes(marker), 15_000, marker);
  };
  s.exit = async (cmd = 'exit') => {
    s.send({ t: 'i', d: cmd + '\r' });
    await until(() => s.closed, 10_000, '关闭');
  };
  return s;
};
/** 把一段录像整个读回来：元数据、头、全部事件 */
const recPlay = async (id) => {
  const meta = await recMeta(id);
  ok(meta);
  const lines = [];
  let gzBytes = 0;
  for (let seq = 0; seq < meta.data.chunks; seq++) {
    const res = await recChunk(id, seq, meta.data.ticket);
    assert.equal(res.status, 200, `第 ${seq} 块`);
    const gz = Buffer.from(await res.arrayBuffer());
    gzBytes += gz.length;
    const text = zlib.gunzipSync(gz).toString('utf8');
    assert.ok(text.endsWith('\n'));
    lines.push(...text.slice(0, -1).split('\n').map((l) => JSON.parse(l)));
  }
  const events = lines.slice(1);
  return { meta: meta.data, header: lines[0], events, gzBytes, text: events.filter((e) => e[1] === 'o').map((e) => e[2]).join('') };
};
const recViews = async (id) => (await api('GET', '/v1/admin/audit?limit=200&action=recording.view')).data.filter((e) => e.detail === `#${id}`);

await t('设置：录像开关的字段和校验；令牌不能改', async () => {
  const cur = recSettings;
  assert.equal(typeof cur.recording, 'boolean');
  assert.equal(cur.recordingEnabled, cur.archiveBucket && cur.recording);
  assert.equal(cur.recordingMaxBytes, REC_MAX);
  assert.ok(cur.recordingLastPrune === null || typeof cur.recordingLastPrune.deleted === 'number', JSON.stringify(cur.recordingLastPrune));
  for (const bad of [{ recording: 'yes' }, { recording: 1 }, { recording: null }, { recording: true, nope: 1 }]) {
    assert.equal((await api('PATCH', '/v1/admin/settings', { json: bad })).status, 400, JSON.stringify(bad));
  }
  assert.equal((await api('PATCH', '/v1/admin/settings', { token: client.token, json: { recording: true } })).status, 403);
  assert.equal((await api('GET', '/v1/admin/settings')).data.recording, cur.recording, '被拒的请求没有改动设置');
});

if (!recSettings.archiveBucket) {
  await t('没配存储桶：录像开不了，关掉可以；终端照常，不带录像', async () => {
    const on = await api('PATCH', '/v1/admin/settings', { json: { recording: true } });
    assert.equal(on.status, 400);
    assert.match(on.data.error, /没有配置 R2 存储桶/);
    ok(await api('PATCH', '/v1/admin/settings', { json: { recording: false } }));
    const s = await recOpen();
    assert.equal(s.has('rec'), undefined);
    await s.exit();
    await sleep(800);
    assert.ok(!('recording' in (await recRow(s.id))));
    assert.equal((await recMeta(s.id)).status, 404);
  });
} else {
  /** 两段录好的会话，后面的用例拿它们读、挪、删；OFF 是录像关着时开的那次 */
  let A;
  let B;
  let OFF;

  await t('设置：开关的改动记审计（中英文），没变的不记', async () => {
    await patchSettings({ recording: false });
    const before = await lastId('settings.update');
    const on = await api('PATCH', '/v1/admin/settings', { json: { recording: true } });
    ok(on);
    assert.equal(on.data.recording, true);
    assert.equal(on.data.recordingEnabled, true);
    ok(await api('PATCH', '/v1/admin/settings', { json: { recording: true } }));
    await sleep(300);
    const logs = (await api('GET', '/v1/admin/audit?limit=10&action=settings.update')).data.filter((e) => e.id > before);
    assert.deepEqual(logs.map((e) => e.detail), ['终端录像：关闭 → 开启'], '只记一条');
    const en = await fetch(`${U}/v1/admin/audit?limit=1&action=settings.update`, {
      headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
    });
    assert.equal((await en.json())[0].detail, 'Terminal recording: off → on');
    const off = await api('PATCH', '/v1/admin/settings', { json: { recording: false } });
    assert.equal(off.data.recording, false);
    assert.equal(off.data.recordingEnabled, false);
  });

  await t('录像关着：终端照常，没有 rec 消息，审计行不带 recording，R2 里没有对象，回放 404 不留查看记录', async () => {
    await patchSettings({ recording: false });
    const s = await recOpen();
    OFF = s;
    assert.equal(s.has('rec'), undefined, JSON.stringify(s.msgs));
    await s.line('echo recoff-$((1+1))', 'recoff-2');
    await s.exit();
    await sleep(1000);
    const row = await recRow(s.id);
    assert.match(row.outcome, /^exit=0 /);
    assert.ok(!('recording' in row), '没有录像时不带这个字段');
    assert.equal(r2get(recordingKey(row.ts, row.id, 0)), null);
    const views = await lastId('recording.view');
    const v = await recMeta(s.id);
    assert.equal(v.status, 404);
    assert.match(v.data.error, /这条记录没有录像/);
    await sleep(300);
    assert.equal(await lastId('recording.view'), views);
  });

  await t('录像开着：先收到 rec 再收到 ready；录下输出、窗口变化和退出码，不录输入；标记 saved，能原样读回来', async () => {
    await patchSettings({ recording: true });
    const s = await recOpen({ cols: 100, rows: 30 });
    A = s;
    const types = s.msgs.map((m) => m.t);
    assert.deepEqual(s.has('rec'), { t: 'rec', on: true });
    assert.ok(types.indexOf('rec') < types.indexOf('ready'), JSON.stringify(types));
    await s.line(`echo rec-$((40+2)); printf '你好 %s\\n' "$TERM"`, 'rec-42');
    // 不回显的输入：远端没有输出它，录像里也就没有
    await s.line("read -s -p 'pw: ' x; echo; echo got-${#x}", 'pw: ');
    await s.line('s3cretREC9', 'got-10');
    s.send({ t: 'r', c: 120, r: 40 });
    await s.line('stty size', '40 120');
    await s.exit('exit 3');
    assert.deepEqual(s.has('exit'), { t: 'exit', code: 3, signal: null });
    const row = await waitRec(s.id, 'saved');
    assert.match(row.outcome, /^exit=3 in=\d+ out=\d+ cmds=\d+$/, '结果照常，标记不写进 outcome');
    // 别的记录不带这个字段；终端命令子记录也不带
    const others = (await api('GET', `/v1/admin/audit?limit=20&connection=${encodeURIComponent(REC_CONN)}`)).data.filter((r) => r.action !== 'shell');
    assert.ok(others.every((r) => !('recording' in r)));
    const kids = (await api('GET', `/v1/admin/audit?parent=${s.id}&limit=10`)).data;
    assert.ok(kids.length >= 3 && kids.every((r) => !('recording' in r)));

    const res = await fetch(`${U}/v1/admin/audit/recording?id=${s.id}`, { headers: { Authorization: `Bearer ${admin.token}` } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const meta = await res.json();
    assert.deepEqual(Object.keys(meta).sort(), ['bytes', 'chunks', 'connection', 'id', 'status', 'ticket', 'ticketExpiresAt', 'ts']);
    assert.deepEqual(
      { id: meta.id, connection: meta.connection, ts: meta.ts, status: meta.status },
      { id: s.id, connection: REC_CONN, ts: row.ts, status: 'saved' },
    );
    assert.ok(meta.chunks >= 1 && meta.bytes > 100, JSON.stringify(meta));
    assert.ok(Math.abs(meta.ticketExpiresAt - (Date.now() + 600_000)) < 10_000, '票据 10 分钟有效');

    const c0 = await recChunk(s.id, 0, meta.ticket);
    assert.equal(c0.status, 200);
    assert.equal(c0.headers.get('content-type'), 'application/gzip');
    assert.equal(c0.headers.get('cache-control'), 'no-store');
    assert.equal(c0.headers.get('content-encoding'), null, '原样返回 gzip，不当传输编码');
    const gz0 = Buffer.from(await c0.arrayBuffer());
    assert.equal(gz0.readUInt16BE(0), 0x1f8b, '是 gzip');

    const p = await recPlay(s.id);
    assert.equal(p.gzBytes + p.meta.chunks * REC_OVERHEAD, p.meta.bytes, 'bytes 是 R2 里对象大小之和');
    assert.deepEqual(p.header, { version: 3, term: { cols: 100, rows: 30, type: 'xterm-256color' }, timestamp: Math.floor(row.ts / 1000) });
    assert.ok(p.events.every((e) => Array.isArray(e) && e.length === 3 && typeof e[0] === 'number' && e[0] >= 0 && typeof e[2] === 'string'));
    assert.ok(p.events.every((e) => Number.isInteger(Math.round(e[0] * 1e6) / 1000)), '间隔保留到毫秒');
    for (const want of ['rec-42', '你好 xterm-256color', 'pw: ', 'got-10', '40 120']) assert.ok(p.text.includes(want), want);
    assert.ok(!p.text.includes('s3cretREC9'), '不回显的输入没有进录像');
    assert.ok(!JSON.stringify(p.events).includes('s3cretREC9'));
    const resize = p.events.filter((e) => e[1] === 'r');
    assert.deepEqual(resize.map((e) => e[2]), ['120x40']);
    assert.ok(p.events.indexOf(resize[0]) < p.events.findIndex((e) => e[1] === 'o' && e[2].includes('40 120')), '窗口变化排在它后面的输出之前');
    assert.deepEqual(p.events.at(-1).slice(1), ['x', '3']);
    assert.equal(p.events.filter((e) => e[1] === 'x').length, 1);
    assert.equal(p.events.filter((e) => e[1] === 'm').length, 0);
    // 时间轴：全部间隔加起来不超过这次会话的时长
    const total = p.events.reduce((n, e) => n + e[0], 0);
    assert.ok(total > 0 && total * 1000 <= row.duration_ms + 5000, `${total}s / ${row.duration_ms}ms`);
  });

  await t('R2 里是密文：开头 CFR1，不是 gzip，找不到明文；对象带元数据', async () => {
    const obj = r2get(recordingKey(A.ts, A.id, 0));
    assert.ok(obj, 'R2 里有第 0 块');
    assert.equal(obj.subarray(0, 4).toString('latin1'), 'CFR1');
    for (const plain of ['rec-42', 'got-10', 'xterm-256color', '"version"']) assert.ok(!obj.includes(Buffer.from(plain)), plain);
    assert.equal(r2get(recordingKey(A.ts, A.id, 999)), null);
  });

  await t('每拿一次元数据记一条 recording.view（机器、谁看的、看的哪条）；取块不再记', async () => {
    const before = await recViews(A.id);
    assert.ok(before.length >= 2, '上一个用例看过');
    const meta = await recMeta(A.id);
    ok(meta);
    const after = await recViews(A.id);
    assert.equal(after.length, before.length + 1);
    assert.deepEqual(
      { actor: after[0].actor, connection: after[0].connection, detail: after[0].detail, outcome: after[0].outcome },
      { actor: 'admin', connection: REC_CONN, detail: `#${A.id}`, outcome: 'ok' },
    );
    const last = await lastId('recording.view');
    for (let i = 0; i < 3; i++) assert.equal((await recChunk(A.id, 0, meta.data.ticket)).status, 200);
    await sleep(300);
    assert.equal(await lastId('recording.view'), last, '取块不写审计');
    // 按结果筛选时算成功
    const byOutcome = (await api('GET', '/v1/admin/audit?limit=5&action=recording.view&outcome=success')).data;
    assert.ok(byOutcome.some((e) => e.id === after[0].id));
  });

  await t('正在录的会话：第一块写上就标 recording，已录的部分当场能看；结束后改成 saved，块接得上', async () => {
    const s = await recOpen();
    B = s;
    // 输出够多（估计压缩后超过 64 KiB），不等 60 秒就会打出第一块
    await s.line('head -c 400000 /dev/urandom | base64 -w 100; echo live-$((6*7))', 'live-42');
    const row = await waitRec(s.id, 'recording');
    assert.equal(row.outcome, 'started');
    const live = await recPlay(s.id);
    assert.equal(live.meta.status, 'recording');
    assert.ok(live.meta.chunks >= 1);
    assert.equal(live.header.version, 3);
    assert.ok(live.text.length > 100_000, `已录 ${live.text.length} 字符`);
    await s.line('echo after-$((2+3))', 'after-5');
    await s.exit();
    await waitRec(s.id, 'saved');
    const done = await recPlay(s.id);
    assert.equal(done.meta.status, 'saved');
    assert.ok(done.meta.chunks >= 2, `共 ${done.meta.chunks} 块`);
    assert.ok(done.text.startsWith(live.text), '前面的块没有变');
    assert.ok(done.text.includes('live-42') && done.text.includes('after-5'));
    assert.deepEqual(done.events.at(-1).slice(1), ['x', '0']);
    // 终端收到的输出和录下来的一样
    const sent = s.out.slice(s.out.indexOf('live-42'));
    assert.ok(done.text.endsWith(sent), '录像的结尾和终端看到的一致');
  });

  await t('查看票据：错的、改过的、别的记录的、终端票据冒充的都是 403；查看票据也开不了终端', async () => {
    const a = (await recMeta(A.id)).data;
    const b = (await recMeta(B.id)).data;
    assert.equal((await recChunk(A.id, 0, a.ticket)).status, 200);
    const denied = async (id, ticket, what) => {
      const res = await recChunk(id, 0, ticket);
      assert.equal(res.status, 403, what);
      const body = await res.text();
      assert.match(body, /查看票据无效或已过期/, what);
      assert.ok(body.length < 200, '被拒的响应里没有录像内容');
    };
    await denied(A.id, undefined, '没带票据');
    await denied(A.id, '', '空票据');
    await denied(A.id, 'abc', '不是票据');
    await denied(A.id, 'a'.repeat(5000), '超长');
    const [payload, sig] = a.ticket.split('.');
    await denied(A.id, `${payload}.${crypto.randomBytes(32).toString('base64url')}`, '签名不对');
    const p = JSON.parse(Buffer.from(payload, 'base64url').toString());
    for (const forged of [{ ...p, i: B.id }, { ...p, e: p.e + DAY }, { ...p, a: 'root' }]) {
      await denied(forged.i, `${Buffer.from(JSON.stringify(forged)).toString('base64url')}.${sig}`, `改过的 ${JSON.stringify(Object.keys(forged))}`);
    }
    await denied(B.id, a.ticket, 'A 的票据取 B');
    await denied(A.id, b.ticket, 'B 的票据取 A');
    assert.equal((await recChunk(B.id, 0, b.ticket)).status, 200, '各自的票据各自能用');
    // 终端票据冒充查看票据；反过来查看票据也开不了终端
    await denied(A.id, await ticketFor(REC_CONN), '终端票据');
    assert.equal((await rawUpgrade(`ticket=${encodeURIComponent(a.ticket)}`)).status, 401);
    // 过期的、别的身份申请的票据接口发不出来，由 unit-recording.mjs 覆盖
    const en = await recChunk(A.id, 0, 'abc', { lang: 'en' });
    assert.equal(en.status, 403);
    assert.equal((await en.json()).error, 'Invalid or expired viewing ticket');
  });

  await t('令牌看不了录像（静态令牌、网页签发的令牌都是 403），拿着管理员的票据也不行；不留查看记录', async () => {
    const ticket = (await recMeta(A.id)).data.ticket;
    const before = await lastId('recording.view');
    const tok = (await api('POST', '/v1/admin/tokens', { json: { name: `recview-${RUN}` } })).data;
    try {
      for (const token of [client.token, tok.token]) {
        const meta = await recMeta(A.id, { token });
        assert.equal(meta.status, 403);
        assert.ok(!JSON.stringify(meta.data).includes('ticket'));
        const chunk = await recChunk(A.id, 0, ticket, { token });
        assert.equal(chunk.status, 403);
        assert.ok((await chunk.text()).length < 200);
      }
    } finally {
      await api('DELETE', `/v1/admin/tokens/${tok.id}`);
    }
    assert.equal((await fetch(`${U}/v1/admin/audit/recording?id=${A.id}`)).status, 401);
    assert.equal((await fetch(`${U}/v1/admin/audit/recording/chunk?id=${A.id}&seq=0&ticket=${encodeURIComponent(ticket)}`)).status, 401);
    await sleep(300);
    assert.equal(await lastId('recording.view'), before);
  });

  await t('读取接口：参数不合法 400；不存在、不是终端记录、没有录像都是 404，不留查看记录；不存在的块 404', async () => {
    const before = await lastId('recording.view');
    for (const id of ['abc', '0', '-1', '1.5', '']) assert.equal((await recMeta(id)).status, 400, id);
    const none = await recMeta(999_999_999_999);
    assert.equal(none.status, 404);
    assert.match(none.data.error, /没有这条终端记录/);
    const other = (await api('GET', '/v1/admin/audit?limit=1&action=settings.update')).data[0];
    assert.equal((await recMeta(other.id)).status, 404);
    const kid = (await api('GET', `/v1/admin/audit?parent=${A.id}&limit=1`)).data[0];
    assert.equal((await recMeta(kid.id)).status, 404, '终端命令子记录不是终端记录');
    const view = (await api('GET', '/v1/admin/audit?limit=1&action=recording.view')).data[0];
    assert.equal((await recMeta(view.id)).status, 404, '查看记录本身也不是');
    await sleep(300);
    assert.equal(await lastId('recording.view'), before);
    const en = await fetch(`${U}/v1/admin/audit/recording?id=${other.id}`, {
      headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
    });
    assert.equal(en.status, 404);
    assert.equal((await en.json()).error, `Terminal record not found: ${other.id}`);
    const meta = (await recMeta(A.id)).data;
    for (const seq of ['-1', 'abc', '1000000', '0.5']) assert.equal((await recChunk(A.id, seq, meta.ticket)).status, 400, seq);
    const missing = await recChunk(A.id, meta.chunks, meta.ticket);
    assert.equal(missing.status, 404);
    assert.match((await missing.json()).error, /这一块录像已经不在了/);
  });

  await t('标成 failed 的记录：有块的照样能看前面的部分；一块都没有的和没有录像一样，不留查看记录', async () => {
    // 写 R2 失败在本地造不出来，直接改标记
    d1(`UPDATE audit SET recording = 'failed' WHERE id IN (${A.id}, ${OFF.id})`);
    try {
      assert.equal((await recRow(A.id)).recording, 'failed');
      const p = await recPlay(A.id);
      assert.equal(p.meta.status, 'failed');
      assert.ok(p.text.includes('rec-42'));
      await sleep(300);
      assert.equal((await recViews(A.id))[0].outcome, 'ok');
      const views = await lastId('recording.view');
      const none = await recMeta(OFF.id);
      assert.equal(none.status, 404);
      assert.match(none.data.error, /这条记录没有录像/);
      await sleep(300);
      assert.equal(await lastId('recording.view'), views);
    } finally {
      d1(`UPDATE audit SET recording = 'saved' WHERE id = ${A.id}`);
      d1(`UPDATE audit SET recording = NULL WHERE id = ${OFF.id}`);
    }
  });

  await t('R2 里的对象被挪动或改动：取块报 500，不带内容；别的块和别的录像不受影响', async () => {
    const a0 = recordingKey(A.ts, A.id, 0);
    const b0 = recordingKey(B.ts, B.id, 0);
    const objA = r2get(a0);
    const objB = r2get(b0);
    assert.ok(objA && objB);
    const expectBroken = async (id, seq, what) => {
      const meta = (await recMeta(id)).data;
      const res = await recChunk(id, seq, meta.ticket);
      assert.equal(res.status, 500, what);
      const body = await res.text();
      assert.match(body, /录像解不开/, what);
      assert.ok(!body.includes('rec-42') && body.length < 300, what);
    };
    const extra = recordingKey(A.ts, A.id, (await recMeta(A.id)).data.chunks);
    try {
      // A 的第 0 块放到 B 的第 0 块：绑定了记录 id 和时间，解不开
      r2put(b0, objA);
      await expectBroken(B.id, 0, '挪到别的记录');
      r2put(b0, objB);
      // A 的第 0 块原样接在 A 的后面当下一块：绑定了序号，解不开
      r2put(extra, objA);
      await expectBroken(A.id, (await recMeta(A.id)).data.chunks - 1, '挪到别的序号');
      r2del(extra);
      // 改一个字节
      const bad = Buffer.from(objB);
      bad[bad.length - 5] ^= 1;
      r2put(b0, bad);
      await expectBroken(B.id, 0, '内容被改');
      // B 的其余块、A 都照常
      const metaB = (await recMeta(B.id)).data;
      assert.equal((await recChunk(B.id, 1, metaB.ticket)).status, 200);
      assert.ok((await recPlay(A.id)).text.includes('rec-42'));
    } finally {
      r2del(extra);
      r2put(b0, objB);
    }
    assert.ok((await recPlay(B.id)).text.includes('live-42'), '放回去以后又能看了');
  });

  await t('超过上限：录到 8 MiB 为止，以 m truncated 结尾，终端收到 rec off，照常能用；标记 truncated', async () => {
    const s = await recOpen();
    assert.deepEqual(s.has('rec'), { t: 'rec', on: true });
    // 压不动的输出，压缩后超过 8 MiB
    s.send({ t: 'i', d: 'head -c 10000000 /dev/urandom | base64 -w 120; echo big-$((5*5))\r' });
    await until(() => s.out.includes('big-25'), 60_000, '大输出跑完');
    assert.ok(s.out.length > 13_000_000, `终端收到 ${s.out.length} 字节，一点没少`);
    await until(() => s.msgs.some((m) => m.t === 'rec' && m.on === false), 15_000, 'rec off');
    assert.deepEqual(s.msgs.filter((m) => m.t === 'rec'), [{ t: 'rec', on: true }, { t: 'rec', on: false, reason: 'truncated' }]);
    // 停止录像以后终端照常
    await s.line('echo still-$((7*7))', 'still-49');
    const row = await waitRec(s.id, 'truncated');
    assert.equal(row.outcome, 'started', '终端还开着，标记已经改成 truncated');
    await s.exit();
    await sleep(1000);
    assert.equal((await recRow(s.id)).recording, 'truncated');
    const p = await recPlay(s.id);
    assert.equal(p.meta.status, 'truncated');
    assert.ok(p.meta.bytes <= REC_MAX, `存了 ${p.meta.bytes} 字节`);
    assert.ok(p.meta.bytes > 2 * 1024 * 1024, `存了 ${p.meta.bytes} 字节`);
    assert.deepEqual(p.events.at(-1).slice(1), ['m', 'truncated']);
    assert.equal(p.events.filter((e) => e[1] === 'x').length, 0);
    assert.ok(!p.text.includes('still-49'), '停了以后的输出没有录');
    // 录下来的是终端输出的前一段
    const from = s.out.indexOf('head -c 10000000');
    const recFrom = p.text.indexOf('head -c 10000000');
    assert.ok(from >= 0 && recFrom >= 0);
    const recorded = p.text.slice(recFrom);
    assert.ok(recorded.length > 2_000_000 && s.out.slice(from).startsWith(recorded), '和终端看到的开头一致');
  });

  await t('过期和定时清理：缩短期限立刻看不了；清理把过期的从 R2 删掉，记一条 recording.prune；没过期的和别的对象不动', async () => {
    const conn = `recprune-${RUN}`;
    const now = Date.now();
    const oldTs = now - 40 * DAY;
    d1(`DELETE FROM settings WHERE key = 'recording.lastPrune'`);
    const oldId = d1(
      `INSERT INTO audit (ts, actor, action, connection, detail, outcome, recording)
       VALUES (${oldTs}, 'e2e', 'shell', '${conn}', '交互式终端 80x24', 'exit=0 in=1 out=1 cmds=0', 'saved') RETURNING id`,
    )[0].id;
    const oldKeys = [recordingKey(oldTs, oldId, 0), recordingKey(oldTs, oldId, 1)];
    const stranger = `rec/keep-${RUN}.txt`;
    const execStranger = `exec/keep-rec-${RUN}.txt`;
    const freshKey = recordingKey(A.ts, A.id, 0);
    for (const k of oldKeys) r2put(k, Buffer.from('CFR1 planted by e2e'));
    r2put(stranger, Buffer.from('not ours'));
    r2put(execStranger, Buffer.from('not ours either'));
    const listRow = async () => (await api('GET', `/v1/admin/audit?limit=5&connection=${conn}`)).data[0];
    try {
      assert.equal((await api('GET', '/v1/admin/settings')).data.recordingLastPrune, null);
      // 审计永久保留（这一轮不清审计）。期限够长时 40 天前的录像照常算有
      await patchSettings({ auditRetentionDays: null, recording: true, execOutputRetentionDays: 3650 });
      assert.equal((await listRow()).recording, 'saved');
      // 和命令输出共用一个期限。改成 30 天：还没清理，40 天前的录像也立刻算过期，看不了、不留查看记录
      await patchSettings({ execOutputRetentionDays: 30 });
      assert.equal((await listRow()).recording, 'expired');
      const viewsBefore = await lastId('recording.view');
      const early = await recMeta(oldId);
      assert.equal(early.status, 404);
      assert.match(early.data.error, /录像已经过了保留期限/);
      assert.equal(await lastId('recording.view'), viewsBefore);
      assert.ok(r2get(oldKeys[0]), '清理之前对象还在');
      assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
      const t0 = Date.now();
      while (r2get(oldKeys[1]) && Date.now() - t0 < 15_000) await sleep(300);
      for (const k of oldKeys) assert.equal(r2get(k), null, '过期的录像删掉了');
      const p = (await api('GET', '/v1/admin/settings')).data.recordingLastPrune;
      assert.ok(p && p.deleted >= 1 && p.objects >= 2 && p.more === false && !p.error, JSON.stringify(p));
      assert.ok(Date.now() - p.at < 60_000);
      assert.ok(Math.abs(p.cutoff - (p.at - 30 * DAY)) < 1000);
      assert.equal(p.through, p.cutoff);
      // 审计行还在，列表里标成 expired
      const row = await listRow();
      assert.equal(row.id, oldId);
      assert.equal(row.recording, 'expired');
      assert.equal((await recMeta(oldId)).status, 404);
      assert.equal(await lastId('recording.view'), viewsBefore);
      // 没过期的录像、rec/ 和 exec/ 下不是网关写的对象都还在
      assert.ok(r2get(freshKey), '没过期的录像还在');
      assert.equal((await recRow(A.id)).recording, 'saved');
      assert.ok(r2get(stranger), 'rec/ 下认不出的对象不动');
      assert.ok(r2get(execStranger), 'exec/ 下的对象不归它管');
      const log = (await api('GET', '/v1/admin/audit?limit=5&action=recording.prune')).data[0];
      assert.ok(log, '清理本身记一条审计');
      assert.equal(log.actor, 'system');
      assert.equal(log.outcome, 'ok');
      assert.match(log.detail, /^删除 .+ 之前的终端录像 \d+ 段（保留 30 天）$/);
      const en = await fetch(`${U}/v1/admin/audit?limit=5&action=recording.prune`, {
        headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
      });
      assert.match((await en.json())[0].detail, /^Deleted \d+ terminal recordings before .+ \(retention: 30 days\)$/);
      // 录像关掉以后照样清理：再放一个过期的，关掉再跑一次
      r2put(oldKeys[0], Buffer.from('CFR1 planted again'));
      await patchSettings({ recording: false });
      assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
      const t1 = Date.now();
      while (r2get(oldKeys[0]) && Date.now() - t1 < 15_000) await sleep(300);
      assert.equal(r2get(oldKeys[0]), null, '录像关着时过期的也会删');
    } finally {
      for (const k of oldKeys) r2del(k);
      r2del(stranger);
      r2del(execStranger);
      d1(`DELETE FROM audit WHERE connection = '${conn}'`);
      await patchSettings({
        auditRetentionDays: origSettings.auditRetentionDays,
        execOutputRetentionDays: outSettings.execOutputRetentionDays,
        recording: true,
      });
    }
  });

  await t('删除全部：录像和输出一起删，先记审计；删完都看不了，别的对象不动；之后新开的终端照常录', async () => {
    const key = recordingKey(A.ts, A.id, 0);
    const stranger = `rec/keep-purge-${RUN}.txt`;
    r2put(stranger, Buffer.from('not ours'));
    try {
      assert.ok(r2get(key), '录像还在');
      assert.equal((await api('POST', '/v1/admin/exec-output/purge', { token: client.token })).status, 403);
      assert.ok(r2get(key), '令牌删不了');
      const before = await lastId('exec.output.purge');
      const r = await api('POST', '/v1/admin/exec-output/purge');
      ok(r);
      assert.ok(r.data.recordingsDeleted >= 3, JSON.stringify({ ...r.data, settings: undefined }));
      assert.equal(r.data.recordingsMore, false);
      assert.equal(r2get(key), null, '录像删掉了');
      assert.equal(r2get(recordingKey(B.ts, B.id, 1)), null);
      assert.ok(r2get(stranger), '认不出的对象不动');
      const p = r.data.settings.recordingLastPrune;
      assert.ok(p && p.deleted === r.data.recordingsDeleted && p.objects >= p.deleted && !p.error, JSON.stringify(p));
      assert.ok(p.through >= B.ts, '删到的时间点盖过这几段');
      const log = (await api('GET', '/v1/admin/audit?limit=5&action=exec.output.purge')).data[0];
      assert.ok(log && log.id > before, '删除本身记一条审计');
      assert.equal(log.detail, '删除全部留存的命令输出和终端录像');
      assert.equal(log.outcome, 'ok');
      // 删过的记录显示 expired，看不了，也不留查看记录
      assert.equal((await recRow(A.id)).recording, 'expired');
      assert.equal((await recRow(B.id)).recording, 'expired');
      const views = await lastId('recording.view');
      const gone = await recMeta(A.id);
      assert.equal(gone.status, 404);
      assert.match(gone.data.error, /录像已经过了保留期限/);
      assert.equal(await lastId('recording.view'), views);
      // 删完以后新开的终端照常录、能看
      await sleep(5);
      const s = await recOpen();
      await s.line('echo fresh-$((3*3))', 'fresh-9');
      await s.exit();
      await waitRec(s.id, 'saved');
      const again = await recPlay(s.id);
      assert.ok(again.text.includes('fresh-9'));
      for (let seq = 0; seq < again.meta.chunks; seq++) r2del(recordingKey(s.ts, s.id, seq));
      // 对象没了、标记还在：元数据接口 404，这一次查看记成 missing
      const lost = await recMeta(s.id);
      assert.equal(lost.status, 404);
      assert.match(lost.data.error, /录像已经不在了/);
      await sleep(300);
      assert.equal((await recViews(s.id))[0].outcome, 'missing');
    } finally {
      r2del(stranger);
    }
  });

  await t('删除全部时还开着的终端：照常用、照常录到结束，结束时把删除之后录的块也删掉，R2 里不留', async () => {
    const s = await recOpen();
    await s.line('head -c 400000 /dev/urandom | base64 -w 100; echo held-$((6*7))', 'held-42');
    await waitRec(s.id, 'recording');
    // 等在写的块落地，数一下删除之前写了几块
    await sleep(1500);
    const written = (await recMeta(s.id)).data.chunks;
    assert.ok(written >= 1);
    assert.ok(r2get(recordingKey(s.ts, s.id, 0)), '删除之前第 0 块在');
    ok(await api('POST', '/v1/admin/exec-output/purge'));
    assert.equal(r2get(recordingKey(s.ts, s.id, 0)), null, '已经写的块删掉了');
    assert.equal((await recRow(s.id)).recording, 'expired');
    assert.equal((await recMeta(s.id)).status, 404);
    // 终端不受影响，后面的输出接着录：结束时最后一块照常写上（库里的标记是 saved，列表里按过期显示）
    assert.equal(s.msgs.filter((m) => m.t === 'rec').length, 1, '没有收到录像停止的消息');
    await s.line('echo after-purge-$((1+1))', 'after-purge-2');
    await s.exit();
    await until(() => d1(`SELECT recording FROM audit WHERE id = ${s.id}`)[0].recording === 'saved', 20_000, '录像收尾');
    // 删除之后写的那一块（序号接着之前的）被录制器自己删掉了
    const late = recordingKey(s.ts, s.id, written);
    const t0 = Date.now();
    while (r2get(late) && Date.now() - t0 < 15_000) await sleep(300);
    assert.equal(r2get(late), null, '删除之后录的块没有留在 R2 里');
    assert.equal(r2get(recordingKey(s.ts, s.id, 0)), null);
    assert.equal((await recRow(s.id)).recording, 'expired');
    assert.equal((await recMeta(s.id)).status, 404);
    // 之后新开的终端不受影响，录像照常留着
    const n = await recOpen();
    await n.line('echo kept-$((4*4))', 'kept-16');
    await n.exit();
    await waitRec(n.id, 'saved');
    await sleep(1500);
    assert.ok(r2get(recordingKey(n.ts, n.id, 0)), '没被删除过的会话，收尾时不动它的对象');
    assert.ok((await recPlay(n.id)).text.includes('kept-16'));
  });

  await t('清理进度（through）只增不减：删除全部之后再跑定时清理、两个同时跑，删过的都不会变回能看', async () => {
    const purge = await api('POST', '/v1/admin/exec-output/purge');
    ok(purge);
    const pOut = purge.data.settings.execOutputLastPrune;
    const pRec = purge.data.settings.recordingLastPrune;
    assert.ok(pOut.through > Date.now() - 60_000 && pRec.through > Date.now() - 60_000);
    // 接着跑定时清理：它自己算出来的进度是「现在减去保留期限」，早得多
    assert.equal((await fetch(`${U}/__scheduled?cron=0+19+*+*+*`)).status, 200);
    let cur;
    const t0 = Date.now();
    do {
      await sleep(300);
      cur = (await api('GET', '/v1/admin/settings')).data;
    } while ((cur.execOutputLastPrune.cutoff === pOut.cutoff || cur.recordingLastPrune.cutoff === pRec.cutoff) && Date.now() - t0 < 15_000);
    for (const [now, was, what] of [
      [cur.execOutputLastPrune, pOut, '命令输出'],
      [cur.recordingLastPrune, pRec, '终端录像'],
    ]) {
      assert.ok(now.cutoff < was.cutoff - DAY && now.at >= was.at, `${what}：「上次清理」是后跑的这次 ${JSON.stringify(now)}`);
      assert.equal(now.through, was.through, `${what}：through 没有倒退`);
    }
    // 两个同时跑：不管谁后写，through 都不早于这次删除全部
    const before = Date.now();
    const [again, cron] = await Promise.all([api('POST', '/v1/admin/exec-output/purge'), fetch(`${U}/__scheduled?cron=0+19+*+*+*`)]);
    ok(again);
    assert.equal(cron.status, 200);
    await sleep(3000);
    const end = (await api('GET', '/v1/admin/settings')).data;
    assert.ok(end.execOutputLastPrune.through >= before, JSON.stringify(end.execOutputLastPrune));
    assert.ok(end.recordingLastPrune.through >= before, JSON.stringify(end.recordingLastPrune));
  });
}
await api('PATCH', '/v1/admin/settings', { json: { recording: recSettings.recording } });

console.log('\n总览');
await t('总览接口：只限管理身份；只读不写审计；range 不认识按 7d；英文界面翻译失败原因', async () => {
  const conn = `ov-${RUN}`;
  const tok = (await api('POST', '/v1/admin/tokens', { json: { name: `ov-${RUN}` } })).data;
  d1(
    `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES (${Date.now()}, 'ov-actor-${RUN}', 'exec', '${conn}', 'x', 'error 403: 命令命中黑名单，拒绝执行')`,
  );
  try {
    const maxId = () => Number(d1('SELECT MAX(id) AS m FROM audit')[0].m);
    const before = maxId();

    const day = await api('GET', '/v1/admin/overview?range=24h');
    ok(day);
    assert.equal(day.data.range, '24h');
    assert.equal(day.data.bucketMs, 3600000);
    assert.equal(day.data.activity.length, 24);
    assert.ok(day.data.from <= day.data.now && day.data.now - day.data.from < 25 * 3600000);
    assert.ok(day.data.totals.fail >= 1, JSON.stringify(day.data.totals));
    const mine = day.data.recentFailures.find((r) => r.connection === conn);
    assert.ok(mine, '刚写的失败记录在最近失败里');
    assert.equal(mine.outcome, 'error 403: 命令命中黑名单，拒绝执行');
    assert.equal(mine.detail, undefined, '最近失败不返回 detail');

    const en = await fetch(`${U}/v1/admin/overview?range=24h`, {
      headers: { Authorization: `Bearer ${admin.token}`, 'X-CFSSH-Lang': 'en' },
    });
    assert.equal(en.status, 200);
    const enMine = (await en.json()).recentFailures.find((r) => r.connection === conn);
    assert.ok(enMine && /denylist/.test(enMine.outcome) && !/[一-鿿]/.test(enMine.outcome), enMine?.outcome);

    const fallback = await api('GET', '/v1/admin/overview?range=bogus');
    ok(fallback);
    assert.equal(fallback.data.range, '7d');
    assert.equal(fallback.data.activity.length, 7);

    assert.equal((await api('GET', '/v1/admin/overview', { token: tok.token })).status, 403);
    assert.equal(maxId(), before, '总览只读，不写审计（令牌被拒也不写）');
  } finally {
    d1(`DELETE FROM audit WHERE connection = '${conn}'`);
    await api('DELETE', `/v1/admin/tokens/${tok.id}`);
  }
});

console.log('\n设置页：VPC 网络');
await t('VPC 绑定接口：本地没配 Access，管理身份读到只读（no-access）；令牌 403', async () => {
  const r = await api('GET', '/v1/admin/vpc');
  ok(r);
  assert.equal(r.data.editable, false);
  assert.equal(r.data.blocked, 'no-access');
  assert.ok(Array.isArray(r.data.bindings), JSON.stringify(r.data));
  assert.equal((await api('GET', '/v1/admin/vpc', { token: client.token })).status, 403);
});

// 网页上的卡片用无头 Chrome 看（经 CDP）：找不到 Chrome 时跳过，可以用 CHROME_PATH 指定
const CHROME = [
  process.env.CHROME_PATH,
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
].find((p) => p && fs.existsSync(p));

/** 起一个无头 Chrome，返回 { send, js, waitFor, mouse, close }。起不来时抛错（算这条用例失败）；close 等进程退出并删掉配置目录 */
async function openChrome() {
  const profile = path.join(TMP, `chrome-${crypto.randomUUID()}`);
  fs.mkdirSync(profile);
  const proc = spawn(
    CHROME,
    ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check', '--window-size=1280,900', 'about:blank'],
    { stdio: 'ignore' },
  );
  // 路径不对、不能执行时 spawn 发 error 事件：没人接的话整个测试进程会崩掉，跳过后面的清理
  let spawnError = null;
  const exited = new Promise((r) => {
    proc.once('exit', r);
    proc.once('error', (err) => {
      spawnError = err;
      r();
    });
  });
  const running = () => !spawnError && proc.exitCode === null && proc.signalCode === null;
  // 测试进程提前退出时（出错、process.exit）也带走 Chrome
  const killOnExit = () => proc.kill('SIGKILL');
  process.once('exit', killOnExit);
  let ws = null;
  const close = async () => {
    try {
      ws?.close();
    } catch {}
    if (running()) {
      proc.kill();
      await Promise.race([exited, sleep(3000)]);
    }
    if (running()) {
      proc.kill('SIGKILL');
      await Promise.race([exited, sleep(2000)]);
    }
    process.off('exit', killOnExit);
    try {
      fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    } catch {}
  };
  try {
    const portFile = path.join(profile, 'DevToolsActivePort');
    const readPort = () => {
      try {
        return Number(fs.readFileSync(portFile, 'utf8').split('\n')[0]) || 0;
      } catch {
        return 0;
      }
    };
    await until(() => readPort() > 0 || !running(), 10_000, 'Chrome 启动');
    if (spawnError) throw new Error(`Chrome 起不来（${CHROME}）：${spawnError.message}`);
    if (!running()) throw new Error(`Chrome 启动后马上退出了（${CHROME}）`);
    let page = null;
    for (let i = 0; i < 50 && !page; i++) {
      try {
        page = (await (await fetch(`http://127.0.0.1:${readPort()}/json/list`)).json()).find((x) => x.type === 'page');
      } catch {}
      if (!page) await sleep(100);
    }
    assert.ok(page, 'Chrome 没有可用的页面');
    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((res, rej) => {
      ws.addEventListener('open', res, { once: true });
      ws.addEventListener('error', () => rej(new Error('连不上 Chrome 的调试端口')), { once: true });
    });
  } catch (e) {
    await close();
    throw e;
  }
  let seq = 0;
  const pending = new Map();
  ws.addEventListener('message', (ev) => {
    const m = JSON.parse(ev.data);
    const p = m.id ? pending.get(m.id) : null;
    if (!p) return;
    pending.delete(m.id);
    if (m.error) p.rej(new Error(m.error.message));
    else p.res(m.result);
  });
  // Chrome 中途没了：还在等的命令都报错，不会一直卡着
  ws.addEventListener('close', () => {
    for (const p of pending.values()) p.rej(new Error('和 Chrome 的连接断开了'));
    pending.clear();
  });
  const send = (method, params = {}) =>
    new Promise((res, rej) => {
      if (ws.readyState !== WebSocket.OPEN) return rej(new Error('和 Chrome 的连接断开了'));
      const id = ++seq;
      pending.set(id, { res, rej });
      ws.send(JSON.stringify({ id, method, params }));
    });
  const js = async (expr) => {
    const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  };
  // 刷新页面的那一下，执行上下文已经销毁，evaluate 会报错：当作还没好，接着等
  const waitFor = async (expr, ms, what) => {
    const t0 = Date.now();
    let lastErr = null;
    while (Date.now() - t0 < ms) {
      try {
        if (await js(expr)) return;
        lastErr = null;
      } catch (err) {
        if (ws.readyState !== WebSocket.OPEN) throw err;
        lastErr = err;
      }
      await sleep(80);
    }
    throw new Error(`等待${what}超时${lastErr ? `（最后一次出错：${lastErr.message}）` : ''}`);
  };
  const mouse = (type, x, y) =>
    send('Input.dispatchMouseEvent', { type, x, y, button: type === 'mouseMoved' ? 'none' : 'left', clickCount: type === 'mouseMoved' ? 0 : 1 });
  return { send, js, waitFor, mouse, close };
}

if (CHROME) {
  await t('设置页 VPC 卡片（无头 Chrome）：整块只读，改动按钮变灰，data-tip 和只读那一行说明原因（中英文）', async () => {
    const b = await openChrome();
    try {
      // 登录：管理 token 写进 sessionStorage，界面语言写进 localStorage，再刷新到设置页
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`location.origin === ${JSON.stringify(new URL(U).origin)} && document.readyState === 'complete'`, 10_000, '登录页');
      const openSettings = async (lang) => {
        await b.js(
          `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', '${lang}'); history.replaceState(null, '', '/#/settings'); true`,
        );
        await b.send('Page.reload', { ignoreCache: true });
        await b.waitFor(`!window.__stale && !!document.querySelector('.vpc-card')?.dataset.vpcState`, 10_000, '设置页的 VPC 卡片');
        return b.js(`(() => {
          const card = document.querySelector('.vpc-card');
          const lock = card.querySelector('.vpc-lock');
          return {
            state: card.dataset.vpcState,
            badge: card.querySelector('.card-header .badge')?.textContent || '',
            lock: lock && !lock.hidden ? lock.textContent : '',
            warn: card.querySelector('.field-hint.is-warn')?.textContent || '',
            buttons: [...card.querySelectorAll('[data-vpc-action]')].map((x) => ({ action: x.dataset.vpcAction, disabled: x.disabled, tip: x.dataset.tip || '' })),
          };
        })()`);
      };
      const expectReadOnly = (s, reason) => {
        assert.equal(s.state, 'no-access', JSON.stringify(s));
        assert.equal(s.badge, '', '标题旁不放「只读」标识，原因写在只读那一行');
        assert.ok(s.lock.includes(reason), `只读那一行写着原因：${s.lock}`);
        assert.match(s.warn, /API Token|API token/, '一直看得见的安全提醒');
        for (const a of ['add', 'undo', 'save']) assert.ok(s.buttons.some((x) => x.action === a), `有 ${a} 按钮（变灰，不藏起来）`);
        for (const x of s.buttons) {
          assert.ok(x.disabled, `${x.action} 变灰`);
          assert.ok(x.tip.includes(reason), `${x.action} 的 data-tip 写着原因：${x.tip}`);
        }
      };

      const zh = await openSettings('zh');
      expectReadOnly(zh, '没开 Cloudflare Access');

      // 悬停变灰的「新增网络」能看到原因；点它也打不开新增表单
      await b.js(`document.querySelector('.vpc-card [data-vpc-action="add"]').scrollIntoView({ block: 'center' }); true`);
      await sleep(300);
      const pos = await b.js(
        `(() => { const r = document.querySelector('.vpc-card [data-vpc-action="add"]').getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`,
      );
      await b.mouse('mouseMoved', pos.x - 2, pos.y);
      await b.mouse('mouseMoved', pos.x, pos.y);
      await b.waitFor(
        `(() => { const tip = document.getElementById('cfssh-tip'); return !!tip && !tip.hidden && tip.textContent.includes('没开 Cloudflare Access'); })()`,
        3000,
        '悬停提示',
      );
      await b.mouse('mousePressed', pos.x, pos.y);
      await b.mouse('mouseReleased', pos.x, pos.y);
      await sleep(200);
      assert.equal(await b.js(`document.querySelector('.vpc-card .vpc-add').closest('.collapse').classList.contains('is-open')`), false, '新增表单没有打开');

      const en = await openSettings('en');
      expectReadOnly(en, 'Cloudflare Access is not set up');
    } finally {
      await b.close();
    }
  });
} else console.log('  - 跳过设置页 VPC 卡片的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

if (CHROME) {
  await t('审计页（无头 Chrome）：标题写谁在哪台机器上做了什么，命令在下一行，原因只在展开后显示；点一行原地展开，方向键换行，刷新后照样展开；小计分开数被拒绝；筛选能收起；窄屏不横向溢出', async () => {
    const conn = `book-${RUN}`;
    const now = Date.now();
    d1(
      `INSERT INTO audit (ts, actor, action, connection, detail, outcome, duration_ms) VALUES
         (${now - 4000}, 'admin', 'test', '${conn}', '保存前测试', 'error 412: 主机指纹未登记', 383),
         (${now - 3000}, 'admin', 'shell', '${conn}', '交互式终端 80x24', 'client heartbeat timeout in=1 out=2 cmds=2', 61000),
         (${now - 2000}, 'admin', 'exec', '${conn}', 'systemctl restart app', 'error 403: 命令不在允许名单里', 3),
         (${now - 1000}, 'admin', 'exec', '${conn}', 'echo book-${RUN}', 'exit=0', 12);
       INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
         SELECT ${now - 2900}, actor, 'shell.cmd', connection, 'cd /opt/app', 'cmd', id FROM audit WHERE connection = '${conn}' AND action = 'shell';
       INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
         SELECT ${now - 2800}, actor, 'shell.cmd', connection, 'git log -5', 'cmd', id FROM audit WHERE connection = '${conn}' AND action = 'shell';`,
    );
    const b = await openChrome();
    try {
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`location.origin === ${JSON.stringify(new URL(U).origin)} && document.readyState === 'complete'`, 10_000, '登录页');
      await b.js(
        `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/audit?connection=${conn}'); true`,
      );
      await b.send('Page.reload', { ignoreCache: true });
      await b.waitFor(`!window.__stale && document.querySelectorAll('.aud-row').length === 4`, 10_000, '审计记录');
      const state = () =>
        b.js(`({
          rows: [...document.querySelectorAll('.aud-row')].map((r) => ({
            title: r.querySelector('.aud-text')?.textContent || '',
            what: r.querySelector('.aud-what')?.textContent || '',
            headText: r.querySelector('.aud-head').textContent,
            open: r.classList.contains('is-open'),
            expanded: r.querySelector('.aud-head').getAttribute('aria-expanded'),
            bodyOpen: r.querySelector('.collapse').classList.contains('is-open'),
            kids: [...r.querySelectorAll('.aud-body .kid .line-text')].map((x) => x.textContent),
            error: r.querySelector('.aud-body .aud-code.is-err')?.textContent || '',
          })),
          sum: document.querySelector('.aud-sum-text')?.textContent || '',
          overflow: document.documentElement.scrollWidth - innerWidth,
        })`);
      let s = await state();
      // 这台机器不在机器列表里，名字后面标「（已删除）」
      const m = `${conn}（已删除）`;
      assert.deepEqual(
        s.rows.map((r) => [r.title, r.what]),
        [
          [`admin 在 ${m} 执行`, `echo book-${RUN}`],
          [`admin 在 ${m} 执行`, 'systemctl restart app'],
          [`admin 在 ${m} 的终端会话 1 分 1 秒`, 'cd /opt/app · git log -5'],
          [`admin 测试连接 ${m}`, '保存前测试'],
        ],
      );
      // 出错、被拒绝的原因不在收起的那一行里，展开才看得到
      assert.ok(!s.rows[1].headText.includes('命令不在允许名单里') && !s.rows[3].headText.includes('主机指纹未登记'), '收起时不显示原因');
      assert.ok(s.rows.every((r) => !r.open && r.expanded === 'false' && !r.bodyOpen), '一开始都收着');
      assert.equal(s.sum, '共 4 条 · 成功 2 · 失败 1 · 被拒绝 1');

      // 点终端会话那一行：原地展开，列出敲过的命令；再点一次收起
      const clickHead = (i) => b.js(`document.querySelectorAll('.aud-head')[${i}].click(); true`);
      await clickHead(2);
      s = await state();
      assert.equal(s.rows[2].open && s.rows[2].bodyOpen && s.rows[2].expanded === 'true', true, JSON.stringify(s.rows[2]));
      assert.deepEqual(s.rows[2].kids, ['cd /opt/app', 'git log -5']);
      await clickHead(2);
      s = await state();
      assert.equal(s.rows[2].open || s.rows[2].bodyOpen, false, '再点一次收起');

      // 键盘：焦点在第一行，往下一行，回车展开：详情里是报错原文
      await b.js(`document.querySelector('.aud-head').focus(); true`);
      const key = async (k, code, vk) => {
        await b.send('Input.dispatchKeyEvent', { type: 'keyDown', key: k, code, windowsVirtualKeyCode: vk });
        await b.send('Input.dispatchKeyEvent', { type: 'keyUp', key: k, code, windowsVirtualKeyCode: vk });
      };
      await key('ArrowDown', 'ArrowDown', 40);
      assert.equal(await b.js(`document.activeElement === document.querySelectorAll('.aud-head')[1]`), true, '方向键把焦点移到下一行');
      await b.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, text: '\r' });
      await b.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
      await b.waitFor(`document.querySelectorAll('.aud-row')[1].classList.contains('is-open')`, 3000, '回车展开');
      assert.equal((await state()).rows[1].error, '命令不在允许名单里');

      // 点刷新：展开着的那一行还展开着
      await b.js(`window.__before = document.querySelectorAll('.aud-row')[1]; document.querySelector('.page-actions .btn-icon').click(); true`);
      await b.waitFor(`document.querySelectorAll('.aud-row')[1] !== window.__before && document.querySelectorAll('.aud-row').length === 4`, 10_000, '刷新');
      s = await state();
      assert.deepEqual(s.rows.map((r) => r.open), [false, true, false, false], '刷新后照样展开');

      // 搜索框那一行和下拉框右边对齐；收起筛选后只留搜索框，按钮上标出生效的条件数（这里是机器），再点展开
      const edges = await b.js(`[document.querySelector('.aud-bar'), document.querySelector('.aud-selects')].map((x) => x.getBoundingClientRect().right)`);
      assert.ok(Math.abs(edges[0] - edges[1]) < 1, `搜索框那一行和下拉框右边对齐 ${JSON.stringify(edges)}`);
      const toggle = () =>
        b.js(`({ expanded: document.querySelector('.aud-toggle').getAttribute('aria-expanded'), open: document.getElementById('audit-filter-more').classList.contains('is-open'), n: document.querySelector('.aud-toggle-n').hidden ? '' : document.querySelector('.aud-toggle-n').textContent })`);
      assert.deepEqual(await toggle(), { expanded: 'true', open: true, n: '' });
      await b.js(`document.querySelector('.aud-toggle').click(); true`);
      assert.deepEqual(await toggle(), { expanded: 'false', open: false, n: '1' });
      await b.js(`document.querySelector('.aud-toggle').click(); true`);
      assert.deepEqual(await toggle(), { expanded: 'true', open: true, n: '' });

      // 窄屏：不横向溢出，展开照样能用
      await b.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
      await sleep(300);
      await clickHead(3);
      s = await state();
      assert.equal(s.rows[3].open, true);
      assert.equal(s.overflow <= 0, true, `窄屏横向溢出 ${s.overflow}px`);
    } finally {
      await b.close();
      d1(`DELETE FROM audit WHERE connection = '${conn}'`);
    }
  });
} else console.log('  - 跳过审计页的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

if (CHROME) {
  await t('设置页（无头 Chrome）：保留期限和归档在「审计记录」一块里；每块底下一行状态；删除全部输出和录像那一行标红，点了先弹确认框；窄屏不横向溢出', async () => {
    // 删除全部那一行在留存开着时才展开；测完改回原样
    const was = (await api('GET', '/v1/admin/settings')).data.execOutput;
    await patchSettings({ execOutput: true });
    const b = await openChrome();
    try {
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`location.origin === ${JSON.stringify(new URL(U).origin)} && document.readyState === 'complete'`, 10_000, '登录页');
      await b.js(
        `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/settings'); true`,
      );
      await b.send('Page.reload', { ignoreCache: true });
      await b.waitFor(`!window.__stale && !!document.querySelector('.settings-stack .set-row') && !!document.querySelector('.vpc-card')?.dataset.vpcState`, 10_000, '设置页');
      const audit = await b.js(`(() => {
        const card = document.querySelector('.settings-stack > .card');
        return {
          title: card.querySelector('.card-title').textContent,
          rows: [...card.querySelectorAll('.set-row .field-label')].map((x) => x.textContent),
          buttons: [...card.querySelectorAll('.set-foot-row button')].map((x) => x.textContent),
        };
      })()`);
      assert.deepEqual(audit, { title: '审计记录', rows: ['保留期限', '归档到 R2'], buttons: ['查看归档文件'] });

      const feet = await b.js(`[...document.querySelectorAll('.settings-stack .set-foot dt')].map((x) => x.textContent)`);
      for (const label of ['上次清理', '上次修改', '上次清理输出', '上次清理录像']) assert.ok(feet.includes(label), `状态行有「${label}」：${JSON.stringify(feet)}`);

      const danger = await b.js(`(() => {
        const row = document.querySelector('.set-row.is-danger');
        const btn = row?.querySelector('button.btn-danger-outline');
        return { label: row?.querySelector('.field-label')?.textContent || '', btn: btn?.textContent || '', open: !!row?.closest('.collapse')?.classList.contains('is-open') };
      })()`);
      assert.deepEqual(danger, { label: '删除全部输出和录像', btn: '删除全部…', open: true });
      // 点删除全部只弹确认框，取消后什么都不删
      await b.js(`document.querySelector('.set-row.is-danger button.btn-danger-outline').click(); true`);
      await b.waitFor(`document.querySelector('.modal-dialog[role="dialog"] .modal-title')?.textContent === '删除全部已存的输出和录像？'`, 3000, '确认框');
      await b.js(`document.querySelector('.modal-dialog .modal-footer .btn:not(.btn-danger)').click(); true`);
      await b.waitFor(`!document.querySelector('.modal-dialog[role="dialog"]')`, 3000, '取消后确认框关掉');

      await b.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
      await sleep(300);
      const overflow = await b.js(`document.documentElement.scrollWidth - innerWidth`);
      assert.equal(overflow <= 0, true, `窄屏横向溢出 ${overflow}px`);
    } finally {
      await b.close();
      await patchSettings({ execOutput: was });
    }
  });

  await t('用户名映射（无头 Chrome）：审计页把映射过的邮箱和 Access 小标签（标题行不带，详情里有）显示成起的名字，悬停看原来的，没映射的照旧；设置页添加时报错留在弹窗里，能改名、删除；窄屏不横向溢出', async () => {
    const before = (await api('GET', '/v1/admin/settings')).data.actorAliases;
    const who = `alias-ui-${RUN}@example.com`;
    const other = `alias-no-${RUN}@example.com`;
    const added = `alias-add-${RUN}@example.com`;
    const svc = `aliasui${RUN}.access`;
    const conn = `alias-${RUN}`;
    const now = Date.now();
    d1(
      `INSERT INTO audit (ts, actor, action, connection, detail, outcome, duration_ms) VALUES
         (${now - 3000}, '${other}', 'test', '${conn}', '测试连接', 'ok 40ms', 40),
         (${now - 2000}, 'mac(${svc})', 'exec', '${conn}', 'uptime', 'exit=0', 120),
         (${now - 1000}, '${who}', 'test', '${conn}', '测试连接', 'ok 42ms', 42);`,
    );
    await patchSettings({ actorAliases: [...before, { identity: who, name: '小王' }, { identity: svc, name: 'CI 流水线' }] });
    const b = await openChrome();
    try {
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`location.origin === ${JSON.stringify(new URL(U).origin)} && document.readyState === 'complete'`, 10_000, '登录页');
      const open = async (hash) => {
        await b.js(
          `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/${hash}'); true`,
        );
        await b.send('Page.reload', { ignoreCache: true });
      };

      await open(`#/audit?connection=${conn}`);
      await b.waitFor(`!window.__stale && document.querySelectorAll('.aud-row').length === 3`, 10_000, '审计记录');
      const rows = await b.js(`[...document.querySelectorAll('.aud-row')].map((r) => ({
        text: r.querySelector('.aud-text')?.textContent || '',
        // 展开后的详情里身份还会再出现一次，这里只看标题那一行
        alias: [...r.querySelectorAll('.aud-head .actor-alias')].map((x) => [x.textContent, x.dataset.tip]),
        via: [...r.querySelectorAll('.aud-head .actor-via')].map((x) => [x.textContent, x.dataset.tip]),
        detailVia: [...r.querySelectorAll('.aud-body .actor-via')].map((x) => [x.textContent, x.dataset.tip]),
      }))`);
      assert.deepEqual(rows[0].alias, [['小王', who]], JSON.stringify(rows[0]));
      assert.ok(rows[0].text.startsWith('小王') && !rows[0].text.includes(who), rows[0].text);
      assert.deepEqual(rows[1].via, [], `标题行不带 Access 小标签：${JSON.stringify(rows[1])}`);
      assert.ok(!rows[1].text.includes('Access'), rows[1].text);
      assert.deepEqual(rows[1].detailVia, [['Access CI 流水线', svc]], JSON.stringify(rows[1]));
      assert.deepEqual(rows[1].alias, []);
      assert.ok(rows[2].text.startsWith(other), `没映射的照旧显示邮箱：${rows[2].text}`);
      assert.deepEqual(rows[2].alias, []);

      await open('#/settings');
      await b.waitFor(`!window.__stale && !!document.querySelector('#settings-aliases .alias-table')`, 10_000, '设置页的用户名映射');
      const table = () => b.js(`[...document.querySelectorAll('#settings-aliases .alias-table tbody tr')].map((r) => [r.cells[0].textContent, r.cells[1].textContent])`);
      const has = async (identity) => (await table()).find((r) => r[0] === identity)?.[1] ?? null;
      assert.equal(await has(who), '小王');
      assert.equal(await has(svc), 'CI 流水线');

      // 添加：格式不对时网关的报错留在弹窗里，改对了再提交
      await b.js(`document.querySelector('[data-alias-action="add"]').click(); true`);
      await b.waitFor(`!!document.querySelector('#alias-identity')`, 3000, '添加弹窗');
      const submit = (identity, name) =>
        b.js(`(() => {
          document.querySelector('#alias-identity').value = ${JSON.stringify(identity)};
          const n = document.querySelector('#alias-name');
          n.value = ${JSON.stringify(name)};
          n.closest('form').requestSubmit();
          return true;
        })()`);
      await submit('not-an-email', '老张');
      await b.waitFor(`(document.querySelector('.modal-dialog .alert')?.textContent || '').includes('身份须为邮箱')`, 5000, '弹窗里的报错');
      assert.equal(await has('not-an-email'), null);
      await submit(who, '老张');
      await b.waitFor(`(document.querySelector('.modal-dialog .alert')?.textContent || '').includes('已有别名')`, 5000, '重复身份的报错');
      await submit(added.toUpperCase(), '老张');
      await b.waitFor(`!document.querySelector('#alias-identity')`, 5000, '保存后弹窗关掉');
      assert.equal(await has(added), '老张', '身份存成小写');

      // 改名
      const rowBtn = (identity, i) =>
        b.js(`(() => {
          const tr = [...document.querySelectorAll('#settings-aliases .alias-table tbody tr')].find((r) => r.cells[0].textContent === ${JSON.stringify(identity)});
          tr.querySelectorAll('.row-actions button')[${i}].click();
          return true;
        })()`);
      await rowBtn(added, 0);
      await b.waitFor(`document.querySelector('#alias-identity')?.value === ${JSON.stringify(added)}`, 3000, '修改弹窗带着原来的值');
      await submit(added, '张工');
      await b.waitFor(`!document.querySelector('#alias-identity')`, 5000, '保存后弹窗关掉');
      assert.equal(await has(added), '张工');

      // 删除：先弹确认框
      await rowBtn(added, 1);
      await b.waitFor(`!!document.querySelector('.modal-dialog[role="dialog"] .btn-danger')`, 3000, '删除确认框');
      assert.equal(await has(added), '张工', '确认之前不删');
      await b.js(`document.querySelector('.modal-dialog[role="dialog"] .btn-danger').click(); true`);
      await b.waitFor(`![...document.querySelectorAll('#settings-aliases .alias-table tbody tr')].some((r) => r.cells[0].textContent === ${JSON.stringify(added)})`, 5000, '删掉的那一行消失');
      const saved = (await api('GET', '/v1/admin/settings')).data.actorAliases;
      assert.equal(saved.some((x) => x.identity === added), false);
      assert.equal(saved.find((x) => x.identity === who)?.name, '小王', '别的映射不受影响');

      await b.send('Emulation.setDeviceMetricsOverride', { width: 375, height: 812, deviceScaleFactor: 1, mobile: true });
      await sleep(300);
      const overflow = await b.js(`document.documentElement.scrollWidth - innerWidth`);
      assert.equal(overflow <= 0, true, `窄屏横向溢出 ${overflow}px`);
    } finally {
      await b.close();
      await patchSettings({ actorAliases: before });
      d1(`DELETE FROM audit WHERE connection = '${conn}'`);
    }
  });
} else console.log('  - 跳过设置页布局的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

if (CHROME) {
  await t('任务（无头 Chrome）：点一行开弹窗，各步的输出直接显示，颜色码画成颜色、不露乱码，右上角复制的是纯文字；看输出、回放都不记审计；回放和详情一样大，底部只有关闭；窄屏不横向溢出', async () => {
    const was = (await api('GET', '/v1/admin/settings')).data.execOutput;
    await patchSettings({ execOutput: true });
    const mark = `ui-run-${RUN}`;
    const tr = await api('POST', '/v1/admin/tokens', { json: { name: `ui-run-${RUN}` } });
    ok(tr, 201);
    const tok = tr.data;
    let runId = 0;
    const b = await openChrome();
    try {
      const st = await api('POST', '/v1/runs', { token: tok.token, json: { connection: C.pw, purpose: `巡检 ${mark}` } });
      ok(st, 201);
      runId = st.data.run;
      const ex = (command) => api('POST', '/v1/exec', { token: tok.token, json: { connection: C.pw, command, run: runId } });
      ok(await ex(`printf '\\033[32mPASS\\033[0m disk ${mark}\\n\\033[1;33mWARN\\033[0m swap\\n\\033]0;title\\007\\033[2Kdone\\n'`));
      const failed = await ex('echo oops >&2; exit 3');
      ok(failed);
      assert.equal(failed.data.exitCode, 3);
      ok(await ex('uname -s'));
      ok(await api('POST', '/v1/runs/end', { token: tok.token, json: { run: runId } }));
      // 输出在命令返回之后才存好：等三步都标上 saved
      await until(
        async () => {
          const row = (await api('GET', `/v1/admin/audit?limit=5&action=run&q=${encodeURIComponent(mark)}`)).data[0];
          return row?.id === runId && row.commands?.length === 3 && row.commands.every((c) => c.exec_output === 'saved');
        },
        10_000,
        '任务各步的输出存好',
      );
      const maxId = () => Number(d1('SELECT MAX(id) AS n FROM audit')[0]?.n || 0);
      const before = maxId();

      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`location.origin === ${JSON.stringify(new URL(U).origin)} && document.readyState === 'complete'`, 10_000, '登录页');
      await b.js(
        `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/audit?action=run&q=${mark}&open=${runId}'); true`,
      );
      await b.send('Page.reload', { ignoreCache: true });
      // 地址里带 open=<id>：一进来就打开这个任务的弹窗，三步的输出取完
      await b.waitFor(
        `!window.__stale && document.querySelectorAll('.modal-dialog .aud-term').length === 3 && !document.querySelector('.modal-dialog .aud-term-wait') && document.querySelectorAll('.modal-dialog .aud-term-text').length === 3`,
        15_000,
        '任务弹窗和各步的输出',
      );
      const detail = await b.js(`(() => {
        const dlg = document.querySelector('.modal-dialog');
        const terms = [...dlg.querySelectorAll('.aud-term')];
        return {
          xl: dlg.classList.contains('modal-xl'),
          title: dlg.querySelector('.modal-title')?.textContent || '',
          rowOpen: document.querySelector('.aud-row.is-pop')?.classList.contains('is-open') || false,
          footer: [...dlg.querySelectorAll('.modal-footer button')].map((x) => x.textContent.trim()),
          lead: dlg.querySelector('.modal-footer button')?.classList.contains('aud-modal-lead') || false,
          copyAll: dlg.textContent.includes('复制全部命令'),
          hint: dlg.querySelector('.aud-step-hint')?.textContent || '',
          cmds: terms.map((x) => x.querySelector('.aud-term-cmd').textContent),
          outs: terms.map((x) => x.querySelector('.aud-term-out').textContent),
          esc: terms.some((x) => /[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f]|\\[[0-9;]*m/.test(x.querySelector('.aud-term-out').textContent)),
          colored: [...terms[0].querySelectorAll('.aud-term-out span')].map((s) => [s.className, s.textContent]),
          colorOk: getComputedStyle(terms[0].querySelector('.ansi-g')).color !== getComputedStyle(terms[0].querySelector('.aud-term-out')).color,
          stderr: [...terms[1].querySelectorAll('.aud-term-text.is-stderr')].map((x) => x.textContent),
          tools: terms.map((x) => x.querySelectorAll('.aud-term-tools button').length),
          res: [...dlg.querySelectorAll('.aud-step-res')].map((x) => x.textContent.split(' · ')[0]),
          tones: [...dlg.querySelectorAll('.aud-step-res')].map((x) => ['is-ok', 'is-warn', 'is-err'].find((c) => x.classList.contains(c)) || ''),
          width: dlg.offsetWidth,
        };
      })()`);
      assert.equal(detail.xl, true, '任务弹窗是 xl 尺寸');
      assert.equal(detail.title, `巡检 ${mark}`);
      assert.equal(detail.rowOpen, true, '弹窗开着时那一行标成打开');
      assert.deepEqual(detail.footer, ['回放', '关闭']);
      assert.equal(detail.lead, true, '回放靠左');
      assert.equal(detail.copyAll, false, '没有「复制全部命令」');
      assert.equal(detail.hint, '输出按原样显示，没有打码。');
      assert.deepEqual(detail.cmds.map((x) => x.replace(/^\$ /, '')), [
        `printf '\\033[32mPASS\\033[0m disk ${mark}\\n\\033[1;33mWARN\\033[0m swap\\n\\033]0;title\\007\\033[2Kdone\\n'`,
        'echo oops >&2; exit 3',
        'uname -s',
      ]);
      // 颜色码画成颜色，改标题、清行这类序列去掉，正文一个字不少
      assert.equal(detail.outs[0], `PASS disk ${mark}\nWARN swap\ndone`);
      assert.equal(detail.esc, false, `输出里露出了转义序列 ${JSON.stringify(detail.outs)}`);
      assert.deepEqual(detail.colored, [
        ['ansi-g', 'PASS'],
        ['ansi-y ansi-bold', 'WARN'],
      ]);
      assert.equal(detail.colorOk, true, '带颜色的字和正文颜色不同');
      assert.deepEqual(detail.stderr, ['oops']);
      assert.equal(detail.outs[1], 'stderroops');
      assert.equal(detail.outs[2], 'Linux');
      assert.deepEqual(detail.tools, [1, 1, 1], '每一步右上角有一个复制按钮');
      assert.deepEqual(detail.res, ['exit 0', 'exit 3', 'exit 0']);
      assert.deepEqual(detail.tones, ['is-ok', '', 'is-ok'], '非零退出是中性的，不标成警告或失败');

      // 复制出去的是去掉转义序列的纯文字
      await b.js(`window.__copied = []; navigator.clipboard.writeText = async (s) => { window.__copied.push(s); }; document.querySelector('.modal-dialog .aud-term-tools button').click(); true`);
      await b.waitFor(`window.__copied.length === 1`, 3000, '复制输出');
      assert.equal(await b.js(`window.__copied[0]`), `PASS disk ${mark}\nWARN swap\ndone\n`);

      // 回放：和任务详情一样宽，底部只有「关闭」；拖到最后，画面里有三条命令和结束那一行
      await b.js(`document.querySelector('.modal-dialog .modal-footer .aud-modal-lead').click(); true`);
      await b.waitFor(`!!document.querySelector('.replay-dialog .xterm-rows') && document.querySelectorAll('.replay-dialog .replay-tick').length === 3`, 10_000, '回放弹窗');
      await b.waitFor(
        `(() => {
          document.querySelector('.replay-dialog .replay-track')?.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
          return /任务结束/.test(document.querySelector('.replay-dialog .xterm-rows')?.textContent || '');
        })()`,
        10_000,
        '回放到最后',
      );
      const replay = await b.js(`(() => {
        const dlg = document.querySelector('.replay-dialog');
        return {
          xl: dlg.classList.contains('modal-xl'),
          title: dlg.querySelector('.modal-title')?.textContent || '',
          footer: [...dlg.querySelectorAll('.modal-footer button')].map((x) => x.textContent.trim()),
          width: dlg.offsetWidth,
          screen: [...dlg.querySelectorAll('.xterm-rows > div')].map((x) => x.textContent.replace(/\\s+$/, '')).filter(Boolean),
        };
      })()`);
      assert.equal(replay.xl, true);
      assert.equal(replay.title, '任务回放');
      assert.deepEqual(replay.footer, ['关闭']);
      // 比布局宽度（offsetWidth）：弹窗打开时有缩放动画，getBoundingClientRect 量到的是动画中的大小
      assert.ok(Math.abs(replay.width - detail.width) < 1, `回放 ${replay.width}px，任务详情 ${detail.width}px`);
      const screen = replay.screen.join('\n');
      for (const want of [`PASS disk ${mark}`, 'WARN swap', '$ echo oops >&2; exit 3', 'oops', 'exit 3', '$ uname -s', 'Linux', '任务结束：3 步 · 非零退出 1']) {
        assert.ok(screen.includes(want), `回放画面里有「${want}」：\n${screen}`);
      }
      assert.ok(!/\x1b|\[[0-9;]*m|title/.test(screen.replace(/\$ printf .*/, '')), `回放画面里露出了转义序列：\n${screen}`);

      // 窄屏：回放不超出屏幕，页面不横向溢出
      await b.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
      await sleep(300);
      const narrow = await b.js(`({ overflow: document.documentElement.scrollWidth - innerWidth, right: document.querySelector('.replay-dialog').getBoundingClientRect().right - innerWidth })`);
      assert.ok(narrow.overflow <= 0 && narrow.right <= 0.5, `窄屏溢出 ${JSON.stringify(narrow)}`);

      // 关掉回放回到任务详情，再关掉详情，那一行不再标成打开
      await b.js(`document.querySelector('.replay-dialog .modal-footer button').click(); true`);
      await b.waitFor(`!document.querySelector('.replay-dialog') && !!document.querySelector('.modal-dialog.modal-xl')`, 3000, '关掉回放');
      await b.js(`[...document.querySelectorAll('.modal-dialog .modal-footer button')].find((x) => x.textContent.trim() === '关闭').click(); true`);
      await b.waitFor(`!document.querySelector('.modal-dialog') && !document.querySelector('.aud-row.is-pop.is-open')`, 3000, '关掉任务详情');

      // 看任务输出、回放都没写审计
      const after = maxId();
      assert.equal(after, before, `多了审计：${JSON.stringify(d1(`SELECT action, detail FROM audit WHERE id > ${before}`))}`);
    } finally {
      await b.close();
      if (runId) d1(`DELETE FROM audit WHERE id = ${runId} OR parent_id = ${runId}`);
      await api('DELETE', `/v1/admin/tokens/${tok.id}`);
      await patchSettings({ execOutput: was });
    }
  });
} else console.log('  - 跳过任务弹窗和回放的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

if (CHROME) {
  await t('身份的 Access 小标签、系统图标和系统信息、主机 CA 一栏、签发短期证书的选项（无头 Chrome）', async () => {
    const mark = `ui-actor-${RUN}`;
    const now = Date.now();
    // 经 Access 服务令牌、经 MCP 的身份：标题行只显示名字，展开的详情里 Access 缩成小标签
    d1(`INSERT INTO audit (ts, actor, action, connection, detail, outcome, duration_ms) VALUES
      (${now}, 'mac(fb7c73ccd7dec3bb1f34a1fde90693bd.access)/mcp', 'exec', '${C.pw}', 'echo ${mark}', 'exit=0', 5)`);
    ok(await api('POST', '/v1/admin/test', { json: { connection: C.pw, sysinfo: true } }));
    const tr = await api('POST', '/v1/admin/host-cas', {
      json: { name: `ui-ca-${RUN}`, publicKey: fx('id_ed25519.pub').trim(), hosts: ['*.ui.test'] },
    });
    ok(tr, 201);
    const b = await openChrome();
    try {
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`document.readyState === 'complete'`, 10_000, '登录页');
      await b.js(
        `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/audit?q=${mark}'); true`,
      );
      await b.send('Page.reload', { ignoreCache: true });
      await b.waitFor(`!window.__stale && !!document.querySelector('.aud-row .aud-body .actor-via')`, 15_000, '审计详情里的 Access 标签');
      const actor = await b.js(`(() => {
        const row = document.querySelector('.aud-row');
        const a = row.querySelector('.aud-body .actor');
        return {
          head: row.querySelector('.aud-text').textContent,
          headVia: row.querySelectorAll('.aud-head .actor-via').length,
          name: a.firstChild.textContent,
          tag: a.querySelector('.actor-via').textContent,
          tip: a.querySelector('.actor-via').dataset.tip,
        };
      })()`);
      assert.match(actor.head, /mac\/mcp 在 /);
      assert.ok(!actor.head.includes('Access'), actor.head);
      assert.equal(actor.headVia, 0);
      assert.deepEqual(
        { name: actor.name, tag: actor.tag, tip: actor.tip },
        { name: 'mac/mcp', tag: 'Access fb7c…', tip: 'fb7c73ccd7dec3bb1f34a1fde90693bd.access' },
      );

      // 机器列表：名字前的系统图标，悬停看系统和架构
      await b.js(`location.hash = '#/machines'; true`);
      await b.waitFor(`[...document.querySelectorAll('.machine-name-link')].some((a) => a.textContent === ${JSON.stringify(C.pw)} && a.querySelector('.os-mark svg'))`, 15_000, '系统图标');
      const tip = await b.js(`[...document.querySelectorAll('.machine-name-link')].find((a) => a.textContent === ${JSON.stringify(C.pw)}).querySelector('.os-mark').dataset.tip`);
      assert.match(tip, /^Debian GNU\/Linux \d+.* · \S+$/);

      // 详情页：系统、架构两行
      await b.js(`location.hash = '#/machines/${encodeURIComponent(C.pw)}'; true`);
      await b.waitFor(`!!document.querySelector('.sysinfo-line .os-icon')`, 15_000, '详情页的系统');
      const rows = await b.js(`Object.fromEntries([...document.querySelectorAll('.kv-grid dt')].map((d) => [d.textContent, d.nextElementSibling.textContent]))`);
      assert.match(rows['系统'], /^Debian GNU\/Linux/);
      assert.match(rows['架构'], /^(x86_64|aarch64|arm64)$/);

      // 指纹页：主机 CA 一栏，列出名字、负责的主机
      await b.js(`location.hash = '#/known-hosts'; true`);
      await b.waitFor(`[...document.querySelectorAll('.ca-card tr')].some((r) => r.textContent.includes(${JSON.stringify(`ui-ca-${RUN}`)}))`, 15_000, '主机 CA 一栏');
      const caRow = await b.js(`[...document.querySelectorAll('.ca-card tbody tr')].find((r) => r.textContent.includes(${JSON.stringify(`ui-ca-${RUN}`)})).textContent`);
      assert.ok(caRow.includes('*.ui.test') && caRow.includes('ssh-ed25519'), caRow);

      // 机器表单：选密钥库后有「直接用这把密钥 / 签发短期证书」
      await b.js(`location.hash = '#/machines/new'; true`);
      await b.waitFor(`!!document.querySelector('input[name="authMode"][value="keyId"]')`, 15_000, '新增机器表单');
      await b.js(`document.querySelector('input[name="authMode"][value="keyId"]').click(); true`);
      await b.waitFor(`document.querySelectorAll('input[name="keyUse"]').length === 2`, 5000, '登录方式');
      const keyUse = await b.js(`[...document.querySelectorAll('input[name="keyUse"]')].map((i) => [i.value, i.checked, i.closest('label').textContent])`);
      assert.deepEqual(keyUse, [
        ['direct', true, '直接用这把密钥'],
        ['cert', false, '签发短期证书'],
      ]);
    } finally {
      await b.close();
      d1(`DELETE FROM audit WHERE detail = 'echo ${mark}'`);
      await api('DELETE', `/v1/admin/host-cas/${tr.data.id}`);
    }
  });
} else console.log('  - 跳过身份标签、系统信息和主机 CA 的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

if (CHROME) {
  await t('令牌页（无头 Chrome）：已吊销的令牌只有删除按钮，先弹确认框，确认后从列表去掉；没吊销的照旧是编辑和吊销', async () => {
    const live = (await api('POST', '/v1/admin/tokens', { json: { name: `ui-live-${RUN}` } })).data;
    const dead = (await api('POST', '/v1/admin/tokens', { json: { name: `ui-dead-${RUN}` } })).data;
    ok(await api('DELETE', `/v1/admin/tokens/${dead.id}`));
    const listed = async (id) => (await api('GET', '/v1/admin/tokens')).data.some((x) => x.id === id);
    const b = await openChrome();
    try {
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`document.readyState === 'complete'`, 10_000, '登录页');
      await b.js(
        `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/tokens'); true`,
      );
      await b.send('Page.reload', { ignoreCache: true });
      const row = (id) => `[...document.querySelectorAll('tbody tr')].find((r) => r.dataset.rowKey === ${JSON.stringify(id)})`;
      const labels = (id) => b.js(`[...(${row(id)}).querySelectorAll('.row-actions button')].map((x) => x.getAttribute('aria-label'))`);
      await b.waitFor(`!window.__stale && !!(${row(dead.id)}) && !!(${row(live.id)})`, 15_000, '令牌列表');
      assert.deepEqual(await labels(live.id), ['编辑', '吊销']);
      assert.deepEqual(await labels(dead.id), ['删除']);
      await b.js(`(${row(dead.id)}).querySelector('.row-actions button').click(); true`);
      await b.waitFor(`!!document.querySelector('.modal-dialog[role="dialog"] .btn-danger')`, 3000, '删除确认框');
      assert.ok(await listed(dead.id), '确认之前不删');
      await b.js(`document.querySelector('.modal-dialog[role="dialog"] .btn-danger').click(); true`);
      await b.waitFor(`!(${row(dead.id)})`, 5000, '删掉的那一行消失');
      assert.equal(await listed(dead.id), false);
      assert.ok(await b.js(`!!(${row(live.id)})`), '别的令牌还在');
    } finally {
      await b.close();
      await api('DELETE', `/v1/admin/tokens/${live.id}`);
    }
  });
} else console.log('  - 跳过令牌页删除按钮的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

if (CHROME) {
  await t('机器详情页（无头 Chrome）：有后台命令在跑时点断开，弹确认框说明没断开；取消不动命令，确认后停掉命令并断开', async () => {
    const tok = (await api('POST', '/v1/admin/tokens', { json: { name: `ui-job-${RUN}` } })).data;
    const st = await api('POST', '/v1/jobs', { token: tok.token, json: { connection: C.pw, command: 'sleep 4391' } });
    ok(st, 201);
    const state = async () => (await api('POST', '/v1/jobs/poll', { token: tok.token, json: { connection: C.pw, job: st.data.job } })).data.state;
    const b = await openChrome();
    try {
      await b.send('Page.navigate', { url: `${U}/#/login` });
      await b.waitFor(`document.readyState === 'complete'`, 10_000, '登录页');
      await b.js(
        `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/machines/${encodeURIComponent(C.pw)}'); true`,
      );
      await b.send('Page.reload', { ignoreCache: true });
      const closeBtn = `document.querySelector('button[aria-label="断开缓存连接"]')`;
      const dialog = `document.querySelector('.modal-dialog[role="dialog"]')`;
      const toasts = `[...document.querySelectorAll('.toast-msg')].map((x) => x.textContent)`;
      await b.waitFor(`!window.__stale && !!(${closeBtn})`, 15_000, '机器详情页的断开按钮');
      await b.js(`(${closeBtn}).click(); true`);
      await b.waitFor(`!!(${dialog})?.textContent.includes('有后台命令在跑')`, 5000, '确认框');
      assert.ok((await b.js(`(${dialog}).textContent`)).includes('连接没有断开'), '说明这次没有断开');
      assert.equal(await state(), 'running', '弹框时命令还在跑');
      // 取消：命令照常跑，也不提示「没有缓存连接」
      await b.js(`[...(${dialog}).querySelectorAll('button')].find((x) => x.textContent === '取消').click(); true`);
      await b.waitFor(`!(${dialog})`, 3000, '确认框关掉');
      assert.equal(await state(), 'running');
      assert.deepEqual(
        (await b.js(toasts)).filter((x) => x.includes('缓存')),
        [],
      );
      // 再点一次，确认：停掉命令并断开
      await b.js(`(${closeBtn}).click(); true`);
      await b.waitFor(`!!(${dialog})?.querySelector('.btn-danger')`, 5000, '确认框');
      assert.equal(await b.js(`(${dialog}).querySelector('.btn-danger').textContent`), '停掉并断开');
      await b.js(`(${dialog}).querySelector('.btn-danger').click(); true`);
      await b.waitFor(`(${toasts}).includes('已停掉 1 条后台命令并断开连接')`, 10_000, '停掉后的提示');
      let after = await state();
      for (let i = 0; i < 60 && after === 'running'; i++) {
        await sleep(150);
        after = await state();
      }
      assert.equal(after, 'abnormal', '后台命令被停掉');
    } finally {
      await b.close();
      await api('POST', '/v1/jobs/stop', { token: tok.token, json: { connection: C.pw, job: st.data.job } });
      await api('DELETE', `/v1/admin/tokens/${tok.id}`);
    }
  });
} else console.log('  - 跳过机器详情页断开按钮的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');

console.log('\nOAuth 授权页和授权列表');
{
  const OAUTH_CLIENT = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
  const OAUTH_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
  const newPkce = () => {
    const verifier = crypto.randomBytes(32).toString('base64url');
    return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
  };
  /** claude.ai 打开的授权地址 */
  const authorizeUrl = (challenge, over = {}) =>
    `${U}/oauth/authorize?` +
    new URLSearchParams({
      response_type: 'code',
      client_id: OAUTH_CLIENT,
      redirect_uri: OAUTH_REDIRECT,
      code_challenge: challenge,
      code_challenge_method: 'S256',
      state: `ui-${RUN}`,
      resource: `${U}/mcp`,
      ...over,
    });
  const tokenPost = async (form) => {
    const res = await fetch(`${U}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(form).toString(),
    });
    return { status: res.status, data: await res.json() };
  };
  const mcpTool = (token, name, args) =>
    api('POST', '/mcp', { token, json: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } } });
  const grantByName = async (name) => (await api('GET', '/v1/admin/oauth/grants')).data.find((x) => x.name === name);
  // 回调地址在 claude.ai 上，测试里不真的访问：页面要离开本站时记下目的地址并取消这次跳转
  const TRAP_LEAVING = `navigation.addEventListener('navigate', (e) => { if (new URL(e.destination.url).origin !== location.origin) { window.__leftTo = e.destination.url; e.preventDefault(); } }); true`;
  const leftTo = async (b, what) => {
    await b.waitFor(`typeof window.__leftTo === 'string'`, 10_000, what);
    return new URL(await b.js(`window.__leftTo`));
  };
  /** 不经页面，直接批准并换到令牌 */
  const connectGrant = async (name, grant = {}) => {
    const pk = newPkce();
    const r = await api('POST', '/v1/admin/oauth/authorize', {
      json: {
        request: { clientId: OAUTH_CLIENT, redirectUri: OAUTH_REDIRECT, responseType: 'code', codeChallenge: pk.challenge, codeChallengeMethod: 'S256' },
        grant: { name, connections: null, expiresAt: null, ...grant },
      },
    });
    ok(r, 201);
    const tok = await tokenPost({
      grant_type: 'authorization_code',
      code: new URL(r.data.redirectTo).searchParams.get('code'),
      client_id: OAUTH_CLIENT,
      redirect_uri: OAUTH_REDIRECT,
      code_verifier: pk.verifier,
    });
    assert.equal(tok.status, 200, JSON.stringify(tok.data));
    return { id: r.data.id, name, access: tok.data.access_token, refresh: tok.data.refresh_token };
  };

  await t('管理接口：批准、列表、吊销、删除只有管理身份能调；列表不带任何令牌', async () => {
    const g = await connectGrant(`ui-og-api-${RUN}`, { connections: [C.pw] });
    try {
      const list = await api('GET', '/v1/admin/oauth/grants');
      ok(list);
      const row = list.data.find((x) => x.id === g.id);
      assert.equal(row.actor, `oauth:${g.name}`);
      assert.equal(row.clientHost, 'claude.ai');
      assert.deepEqual(row.connections, [C.pw]);
      assert.ok(row.activatedAt);
      assert.ok(!/cf[cor]_|hash/i.test(JSON.stringify(list.data)));
      for (const [m, p] of [
        ['GET', '/v1/admin/oauth/grants'],
        ['DELETE', `/v1/admin/oauth/grants/${g.id}`],
        ['POST', `/v1/admin/oauth/grants/${g.id}/purge`],
      ]) {
        assert.equal((await api(m, p, { token: client.token })).status, 403, `${m} ${p}`);
        // OAuth 访问令牌在 /v1 上不认
        assert.equal((await api(m, p, { token: g.access })).status, 401, `${m} ${p}`);
      }
      assert.equal((await mcpTool(g.access, 'ssh_list_connections', {})).status, 200);
    } finally {
      await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
      await api('POST', `/v1/admin/oauth/grants/${g.id}/purge`);
    }
  });

  if (CHROME) {
    await t('授权页（无头 Chrome）：没登录先登录再回来；写明客户端、回跳域名和提醒；选好范围批准后带授权码跳回 claude.ai，换到的令牌只能碰选中的机器', async () => {
      const name = `ui-og-${RUN}`;
      const pk = newPkce();
      const b = await openChrome();
      try {
        await b.send('Page.navigate', { url: `${U}/#/login` });
        await b.waitFor(`document.readyState === 'complete'`, 10_000, '登录页');
        await b.js(`sessionStorage.clear(); localStorage.setItem('cfssh.lang', 'zh'); true`);
        await b.send('Page.navigate', { url: authorizeUrl(pk.challenge) });
        // 新开的窗口里没有管理 token：先到登录页，不画侧栏
        await b.waitFor(`!!document.querySelector('#admin-token-input')`, 15_000, '登录框');
        assert.equal(await b.js(`location.pathname`), '/oauth/authorize');
        assert.equal(await b.js(`!!document.querySelector('.authz-card')`), false);
        await b.js(
          `(() => { const i = document.querySelector('#admin-token-input'); i.value = ${JSON.stringify(admin.token)}; i.dispatchEvent(new Event('input', { bubbles: true })); i.form.requestSubmit(); return true; })()`,
        );
        await b.waitFor(`!!document.querySelector('.authz-facts')`, 15_000, '授权页');
        assert.equal(await b.js(`!!document.querySelector('.app-shell') || !!document.querySelector('.sidebar')`), false, '授权页不带侧栏');
        const page = await b.js(`document.querySelector('.authz-card').innerText`);
        assert.ok(page.includes('只批准你自己刚在 claude.ai 发起的连接'), page);
        assert.ok(page.includes(OAUTH_REDIRECT), page);
        assert.ok(page.includes(`${U}/mcp`), page);
        assert.deepEqual(await b.js(`[...document.querySelectorAll('.authz-facts dd strong')].map((x) => x.textContent)`), ['claude.ai', 'claude.ai']);
        assert.equal(await b.js(`getComputedStyle(document.querySelector('.authz-card .alert-warning')).display !== 'none'`), true);
        // 机器范围不预选、有效期默认 30 天，都写在「批准后这个客户端可以」里
        const summary = () => b.js(`[...document.querySelectorAll('.authz-summary li')].map((x) => x.textContent)`);
        const first = await summary();
        assert.equal(first[0], '机器范围还没选');
        assert.match(first[2], /^到 .+ 为止$/);
        assert.equal(await b.js(`document.querySelector('#authz-expiry').value`), '30d');
        assert.equal(await b.js(`document.querySelectorAll('input[name="authzConnMode"]:checked').length`), 0);
        // 页面刚显示出来的那一小会儿「批准」点不动（防双击劫持）；过后没选机器范围也批准不了
        const approveBtn = `document.querySelector('.authz-actions .btn-primary')`;
        const grantCount = async () => (await api('GET', '/v1/admin/oauth/grants')).data.length;
        const before = await grantCount();
        assert.equal(await b.js(`${approveBtn}.disabled`), true);
        await b.js(`${approveBtn}.click(); document.querySelector('.authz-card form').requestSubmit(); true`);
        await b.waitFor(`!${approveBtn}.disabled`, 5000, '批准按钮可点');
        await b.js(`${approveBtn}.click(); true`);
        await b.waitFor(`[...document.querySelectorAll('.authz-card form .field-error')].some((x) => x.textContent.includes('先选机器范围'))`, 3000, '没选机器范围的报错');
        assert.equal(await b.js(`location.pathname`), '/oauth/authorize');
        assert.equal(await grantCount(), before, '按钮锁着、或没选机器范围时，一条授权都不会建');
        // 起名、只选一台机器、7 天、加一条黑名单
        await b.js(
          `(() => {
            const set = (el, v) => { el.value = v; el.dispatchEvent(new Event('input', { bubbles: true })); el.dispatchEvent(new Event('change', { bubbles: true })); };
            set(document.querySelector('#authz-name'), ${JSON.stringify(name)});
            set(document.querySelector('#authz-expiry'), '7d');
            document.querySelector('input[name="authzConnMode"][value="some"]').click();
            const row = [...document.querySelectorAll('.conn-picker-row')].find((r) => r.querySelector('.mono').textContent === ${JSON.stringify(C.pw)});
            row.querySelector('input').click();
            set(document.querySelector('#authz-bl'), '^reboot');
            return true;
          })()`,
        );
        const picked = await summary();
        assert.equal(picked[0], '1 台指定的机器');
        assert.equal(picked[1], '命中黑名单的命令会被拒绝，其余都能执行，可以读写文件');
        assert.match(picked[2], /^到 .+ 为止$/);
        assert.equal(await grantByName(name), undefined, '点批准之前不留授权');
        await b.js(TRAP_LEAVING);
        await b.js(`document.querySelector('.authz-actions .btn-primary').click(); true`);
        // 浏览器要去的地址：回调地址带一次性授权码和原样的 state
        const back = await leftTo(b, '批准后跳回回调地址');
        assert.equal(back.origin + back.pathname, OAUTH_REDIRECT);
        assert.equal(back.searchParams.get('state'), `ui-${RUN}`);
        const code = back.searchParams.get('code');
        assert.match(code, /^cfc_[A-Za-z0-9_-]{43}$/);

        const row = await grantByName(name);
        assert.equal(back.searchParams.get('iss'), U);
        assert.deepEqual(row.connections, [C.pw]);
        assert.deepEqual(row.commandBlacklist, ['^reboot']);
        assert.ok(Math.abs(row.expiresAt - (Date.now() + 7 * 86_400_000)) < 120_000);
        assert.equal(row.activatedAt, null);
        const tok = await tokenPost({
          grant_type: 'authorization_code',
          code,
          client_id: OAUTH_CLIENT,
          redirect_uri: OAUTH_REDIRECT,
          code_verifier: pk.verifier,
          resource: `${U}/mcp`,
        });
        assert.equal(tok.status, 200, JSON.stringify(tok.data));
        const list = await mcpTool(tok.data.access_token, 'ssh_list_connections', {});
        assert.deepEqual(JSON.parse(list.data.result.content[0].text).map((c) => c.name), [C.pw]);
        const run = await mcpTool(tok.data.access_token, 'ssh_exec', { connection: C.pw, command: 'echo from-claude' });
        assert.equal(JSON.parse(run.data.result.content[0].text).stdout, 'from-claude\n');
        assert.match((await mcpTool(tok.data.access_token, 'ssh_exec', { connection: C.pw2, command: 'echo no' })).data.result.content[0].text, /^错误 403: /);
        assert.match((await mcpTool(tok.data.access_token, 'ssh_exec', { connection: C.pw, command: 'reboot' })).data.result.content[0].text, /^错误 403: /);
      } finally {
        await b.close();
        const row = await grantByName(name);
        if (row) {
          await api('DELETE', `/v1/admin/oauth/grants/${row.id}`);
          await api('POST', `/v1/admin/oauth/grants/${row.id}/purge`);
        }
      }
    });

    await t('授权页（无头 Chrome）：回调地址不在允许列表里的请求只报错，没有批准和拒绝按钮，哪里都不跳；点拒绝带 access_denied 跳回', async () => {
      const b = await openChrome();
      try {
        await b.send('Page.navigate', { url: `${U}/#/login` });
        await b.waitFor(`document.readyState === 'complete'`, 10_000, '登录页');
        await b.js(`sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); true`);
        for (const over of [
          { redirect_uri: 'https://evil.example/api/mcp/auth_callback' },
          { client_id: 'https://evil.example/oauth/mcp-oauth-client-metadata' },
          { code_challenge_method: 'plain' },
        ]) {
          await b.send('Page.navigate', { url: authorizeUrl(newPkce().challenge, over) });
          await b.waitFor(`!!document.querySelector('.authz-card .alert-error')`, 15_000, `报错（${JSON.stringify(over)}）`);
          assert.equal(await b.js(`document.querySelector('.authz-title').textContent`), '这个授权请求不能批准');
          assert.equal(await b.js(`document.querySelectorAll('.authz-actions button, .authz-card form').length`), 0);
          assert.equal(await b.js(`location.origin`), U);
          assert.equal(await b.js(`[...document.querySelectorAll('.authz-card a')].every((a) => new URL(a.href).origin === location.origin)`), true);
        }
        // 同一个参数给两遍：页面不替它挑一个，交给网关拒绝
        await b.send('Page.navigate', { url: `${authorizeUrl(newPkce().challenge)}&redirect_uri=${encodeURIComponent('https://evil.example/cb')}` });
        await b.waitFor(`!!document.querySelector('.authz-card .alert-error')`, 15_000, '重复参数的报错');
        // 合规的请求点拒绝
        const before = (await api('GET', '/v1/admin/oauth/grants')).data.length;
        await b.send('Page.navigate', { url: authorizeUrl(newPkce().challenge) });
        await b.waitFor(`!!document.querySelector('.authz-actions .btn-secondary')`, 15_000, '授权页');
        await b.js(TRAP_LEAVING);
        await b.js(`document.querySelector('.authz-actions .btn-secondary').click(); true`);
        const back = await leftTo(b, '拒绝后跳回回调地址');
        assert.equal(back.origin + back.pathname, OAUTH_REDIRECT);
        assert.equal(back.searchParams.get('error'), 'access_denied');
        assert.equal(back.searchParams.get('state'), `ui-${RUN}`);
        assert.equal(back.searchParams.get('code'), null);
        assert.equal((await api('GET', '/v1/admin/oauth/grants')).data.length, before);
      } finally {
        await b.close();
      }
    });

    await t('令牌页（无头 Chrome）：OAuth 授权列表写明客户端、范围和状态；吊销先弹确认框，确认后令牌马上失效；吊销了的才能删除', async () => {
      const g = await connectGrant(`ui-og-list-${RUN}`, { connections: [C.pw] });
      const b = await openChrome();
      try {
        await b.send('Page.navigate', { url: `${U}/#/login` });
        await b.waitFor(`document.readyState === 'complete'`, 10_000, '登录页');
        await b.js(
          `window.__stale = true; sessionStorage.setItem('cfssh.adminToken', ${JSON.stringify(admin.token)}); localStorage.setItem('cfssh.lang', 'zh'); history.replaceState(null, '', '/#/tokens'); true`,
        );
        await b.send('Page.reload', { ignoreCache: true });
        const row = `[...document.querySelectorAll('.oauth-card tbody tr')].find((r) => r.dataset.rowKey === ${JSON.stringify(g.id)})`;
        const labels = () => b.js(`[...(${row}).querySelectorAll('.row-actions button')].map((x) => x.getAttribute('aria-label'))`);
        const badge = () => b.js(`(${row}).querySelector('.badge').textContent`);
        await b.waitFor(`!window.__stale && !!(${row})`, 15_000, '授权列表');
        const text = await b.js(`(${row}).innerText`);
        assert.ok(text.includes(g.name) && text.includes('claude.ai'), text);
        // 审计身份和批准人不占行，收在名字和批准时间的悬停提示里
        assert.ok(!text.includes('oauth:'), text);
        assert.equal(await b.js(`(${row}).querySelector('td strong.tip-text').dataset.tip`), `审计身份：oauth:${g.name}`);
        assert.match(await b.js(`(${row}).querySelector('td span.tip-text').dataset.tip`), /^批准人：admin/);
        assert.equal(await badge(), '有效');
        assert.deepEqual(await labels(), ['吊销']);
        await b.js(`(${row}).querySelector('.row-actions button').click(); true`);
        await b.waitFor(`!!document.querySelector('.modal-dialog[role="dialog"] .btn-danger')`, 3000, '吊销确认框');
        assert.equal((await mcpTool(g.access, 'ssh_list_connections', {})).status, 200, '确认之前不吊销');
        await b.js(`document.querySelector('.modal-dialog[role="dialog"] .btn-danger').click(); true`);
        await b.waitFor(`(${row}) && (${row}).querySelector('.badge').textContent === '已吊销'`, 5000, '状态变成已吊销');
        assert.equal((await mcpTool(g.access, 'ssh_list_connections', {})).status, 401);
        assert.equal((await tokenPost({ grant_type: 'refresh_token', refresh_token: g.refresh, client_id: OAUTH_CLIENT })).data.error, 'invalid_grant');
        assert.deepEqual(await labels(), ['删除']);
        await b.waitFor(`!document.querySelector('.modal-dialog[role="dialog"]')`, 3000, '确认框关掉');
        await b.js(`(${row}).querySelector('.row-actions button').click(); true`);
        await b.waitFor(`!!document.querySelector('.modal-dialog[role="dialog"] .btn-danger')`, 3000, '删除确认框');
        await b.js(`document.querySelector('.modal-dialog[role="dialog"] .btn-danger').click(); true`);
        await b.waitFor(`!(${row})`, 5000, '删掉的那一行消失');
        assert.equal(await grantByName(g.name), undefined);
      } finally {
        await b.close();
        await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
        await api('POST', `/v1/admin/oauth/grants/${g.id}/purge`);
      }
    });
  } else console.log('  - 跳过 OAuth 授权页和授权列表的浏览器检查（找不到 Chrome，可以用 CHROME_PATH 指定）');
}

// ---------- 清理 ----------
for (const name of Object.values(C)) await api('DELETE', `/v1/admin/connections/${encodeURIComponent(name)}`);
await api('DELETE', `/v1/admin/connections/x-${RUN}`);
for (const id of [gen?.id, imp?.id].filter(Boolean)) await api('DELETE', `/v1/admin/keys/${id}`);
execFileSync('docker', ['exec', SSHD, 'sh', '-c', `sed -i '/cfssh-e2e-/d; /# no-newline-marker/d' /home/tester/.ssh/authorized_keys`]);
fs.rmSync(TMP, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
