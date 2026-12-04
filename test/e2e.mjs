// 端到端测试：本地 wrangler dev（127.0.0.1:8787）+ Docker 测试 sshd（127.0.0.1:2222）。
// 运行前：./test/sshd/up.sh，wrangler d1 migrations apply DB --local，wrangler dev。
// 用法：node test/e2e.mjs
import assert from 'node:assert/strict';
import { spawn, spawnSync, execFileSync } from 'node:child_process';
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'skills', 'cf-ssh-gateway', 'scripts', 'cfssh.py');
const PY = process.env.CFSSH_PYTHON || 'python3';
const FX = path.join(ROOT, 'test', 'fixtures');
const admin = JSON.parse(fs.readFileSync(path.join(FX, 'admin.json'), 'utf8'));
const client = JSON.parse(fs.readFileSync(path.join(FX, 'client.json'), 'utf8'));
const U = admin.url;
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'cfssh-e2e-'));
const REMOTE = `/tmp/cfssh-e2e-${Date.now()}`;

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

async function api(method, p, { token = admin.token, json, body, raw, headers = {} } = {}) {
  const res = await fetch(U + p, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(json ? { 'content-type': 'application/json' } : {}), ...headers },
    body: json ? JSON.stringify(json) : body,
  });
  if (raw) return res;
  const text = await res.text();
  return { status: res.status, data: text ? JSON.parse(text) : null };
}

function cli(args, { config = 'client.json', env = {}, input } = {}) {
  const r = spawnSync(PY, [CLI, '--config', path.join(FX, config), ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
    input,
    timeout: 600_000,
    maxBuffer: 64 * 1024 * 1024,
  });
  return { code: r.status, stdout: r.stdout, stderr: r.stderr };
}

function remoteExec(conn, command) {
  const r = cli(['exec', '--json', conn, command]);
  return JSON.parse(r.stdout);
}

function sha(file) {
  return crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
}

async function putConn(name, body) {
  const r = await api('PUT', `/v1/admin/connections/${encodeURIComponent(name)}`, { json: body });
  assert.equal(r.status, 200, JSON.stringify(r.data));
}

async function mcp(msg) {
  const res = await fetch(U + '/mcp', {
    method: 'POST',
    headers: { Authorization: `Bearer ${client.token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify(msg),
  });
  const text = await res.text();
  return { status: res.status, data: text ? JSON.parse(text) : null };
}

const key = (f) => fs.readFileSync(path.join(FX, f), 'utf8');
const base = { host: '127.0.0.1', port: 2222, username: 'tester' };
const sshdFp = (f) => execFileSync('docker', ['exec', 'cf-ssh-gateway-testsshd', 'ssh-keygen', '-lf', f], { encoding: 'utf8' }).split(' ')[1];
// 网关优先协商 RSA 主机公钥（256 位曲线排在后面），没指定类型时登记的是 RSA 那把
const hostFp = sshdFp('/etc/ssh/ssh_host_rsa_key.pub');
const edFp = sshdFp('/etc/ssh/ssh_host_ed25519_key.pub');

console.log('准备连接…');
await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222 } });
await putConn('t-pw', { ...base, password: 'testpass123', commandBlacklist: ['(^|[;&|()\\s])rm(\\s|$)'] });
await putConn('t-ed', { ...base, privateKey: key('id_ed25519') });
await putConn('t-rsa', { ...base, privateKey: key('id_rsa') });
await putConn('t-pass', { ...base, privateKey: key('id_ed25519_pass'), passphrase: 'keypass789' });
await putConn('t-wl', { ...base, password: 'testpass123', commandWhitelist: ['^echo\\s'] });
await putConn('t-badpw', { ...base, password: 'wrong-password' });
await putConn('t-pty', { ...base, password: 'testpass123', pty: true });

console.log('\n认证');
await t('无 token 401', async () => assert.equal((await fetch(U + '/v1/version')).status, 401));
await t('错 token 401', async () => assert.equal((await api('GET', '/v1/version', { token: 'x'.repeat(43) })).status, 401));
await t('API token 访问管理接口 403', async () => assert.equal((await api('GET', '/v1/admin/connections', { token: client.token })).status, 403));
await t('不存在的非 /v1 路径 404 且不需要认证', async () => assert.equal((await fetch(U + '/no-such-page')).status, 404));
await t('管理接口不返回凭据', async () => {
  const r = await api('GET', '/v1/admin/connections');
  const s = JSON.stringify(r.data);
  assert.ok(!s.includes('testpass123') && !s.includes('PRIVATE KEY') && !s.includes('secret_ct'));
});

console.log('\n主机公钥');
await t('未登记时拒绝连接并返回指纹', async () => {
  const r = await api('POST', '/v1/exec', { json: { connection: 't-pw', command: 'id' } });
  assert.equal(r.status, 412);
  assert.equal(r.data.fingerprint, hostFp);
});
await t('trust-host 错指纹被拒', async () => {
  const r = cli(['trust-host', '--fingerprint', 'SHA256:' + 'A'.repeat(43), 't-pw']);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /不一致，未登记/);
});
await t('trust-host 正确指纹登记', async () => {
  const r = cli(['trust-host', '--fingerprint', hostFp, 't-pw']);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /已登记/);
});
await t('探测和测试连接：主机公钥是 RSA，密钥交换是后量子的 mlkem768x25519-sha256', async () => {
  const pr = await api('POST', '/v1/admin/probe', { json: { connection: 't-pw' } });
  assert.equal(pr.status, 200, JSON.stringify(pr.data));
  assert.equal(pr.data.keyType, 'ssh-rsa');
  assert.equal(pr.data.registered, 'match');
  assert.equal(pr.data.kex, 'mlkem768x25519-sha256');
  const ed = await api('POST', '/v1/admin/probe', { json: { connection: 't-pw', keyTypes: ['ssh-ed25519'] } });
  assert.equal(ed.data.fingerprint, edFp);
  assert.equal(ed.data.registered, 'none');
  const r = await api('POST', '/v1/admin/test', { json: { connection: 't-pw' } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.keyType, 'ssh-rsa');
  assert.equal(r.data.kex, 'mlkem768x25519-sha256');
});
await t('登记记录被篡改时拒绝连接（409）', async () => {
  execFileSync('npx', ['wrangler', 'd1', 'execute', 'DB', '--local', '--command',
    `UPDATE known_hosts SET fingerprint='SHA256:${'B'.repeat(43)}' WHERE host='127.0.0.1' AND port=2222`], { cwd: ROOT, stdio: 'ignore' });
  await api('POST', '/v1/session/close', { json: {} });
  const r = await api('POST', '/v1/exec', { json: { connection: 't-ed', command: 'id' } });
  assert.equal(r.status, 409, JSON.stringify(r.data));
  assert.match(r.data.error, /不一致/);
  const tr = cli(['trust-host', '--fingerprint', hostFp, 't-ed']);
  assert.equal(tr.code, 1);
  assert.match(tr.stderr, /拒绝覆盖/);
  await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222 } });
  assert.equal(cli(['trust-host', '--fingerprint', hostFp, 't-ed']).code, 0);
});

console.log('\n执行命令');
for (const c of ['t-pw', 't-ed', 't-rsa', 't-pass']) {
  await t(`${c} 认证并执行`, async () => {
    const r = cli(['exec', c, 'echo ok-$(id -un)']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, 'ok-tester\n');
  });
}
await t('错误密码返回认证失败', async () => {
  const r = cli(['exec', 't-badpw', 'id']);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /认证失败/);
});
await t('退出码与 stderr', async () => {
  const j = remoteExec('t-pw', 'echo out; echo err >&2; exit 5');
  assert.deepEqual([j.exitCode, j.stdout, j.stderr], [5, 'out\n', 'err\n']);
});
await t('--directory 支持空格和单引号', async () => {
  const dir = `${REMOTE}/a b'c`;
  assert.equal(remoteExec('t-pw', `mkdir -p "${REMOTE}/a b'c"`).exitCode, 0);
  const r = cli(['exec', '--directory', dir, 't-pw', 'pwd']);
  assert.equal(r.stdout, dir + '\n', r.stderr);
});
await t('directory 进不去时整条命令都不执行（多条命令、多行命令都一样）', async () => {
  const directory = `${REMOTE}/no-such-dir`;
  for (const command of ['echo one; echo two', 'echo one\necho two']) {
    const r = await api('POST', '/v1/exec', { json: { connection: 't-pw', command, directory } });
    assert.deepEqual([r.data.exitCode, r.data.stdout], [1, ''], JSON.stringify(r.data));
  }
});
await t('directory 不能带换行等控制字符：csh / tcsh 登录 shell 会把换行后面的当成另一条命令，绕过命令名单', async () => {
  const marker = `${REMOTE}/dir-inject`;
  for (const directory of [`/tmp\ntouch ${marker}\n`, '/tmp\r', '/tmp\u0000x', '/tmp\tx', '/tmp\u007f']) {
    for (const p of ['/v1/exec', '/v1/jobs']) {
      const r = await api('POST', p, { json: { connection: 't-pw', command: 'pwd', directory } });
      assert.equal(r.status, 400, `${p} ${JSON.stringify(directory)} ${JSON.stringify(r.data)}`);
    }
  }
  const m = await mcp({
    jsonrpc: '2.0',
    id: 77,
    method: 'tools/call',
    params: { name: 'ssh_exec', arguments: { connection: 't-pw', command: 'pwd', directory: `/tmp\ntouch ${marker}\n` } },
  });
  assert.ok(m.data.error || m.data.result?.isError, JSON.stringify(m.data));
  assert.equal(remoteExec('t-pw', `test -e ${marker} && echo yes || echo no`).stdout, 'no\n');
  // 带目录的命令是一行（提权时整条包进单引号交给登录 shell，csh / tcsh 的单引号里不能有换行）
  const ok = await api('POST', '/v1/exec', { json: { connection: 't-pw', command: 'pwd', directory: '/tmp' } });
  assert.deepEqual([ok.data.exitCode, ok.data.stdout], [0, '/tmp\n'], JSON.stringify(ok.data));
});
await t('stdin 立即 EOF（cat 不会挂起）', async () => {
  const r = cli(['exec', '--timeout', '5000', 't-pw', 'cat; echo done']);
  assert.equal(r.stdout, 'done\n', r.stderr);
});
await t('超时返回并标记 timedOut', async () => {
  const t0 = Date.now();
  const r = cli(['exec', '--json', '--timeout', '1500', 't-pw', 'echo start; sleep 20']);
  const j = JSON.parse(r.stdout);
  assert.equal(r.code, 1);
  assert.match(j.error, /超时/);
  assert.equal(j.stdout, 'start\n');
  assert.ok(Date.now() - t0 < 12_000, '超时后应尽快返回');
});
await t('--pty 分配终端，连接级 pty 可被 --no-pty 覆盖', async () => {
  assert.match(cli(['exec', '--pty', 't-pw', 'tty']).stdout, /\/dev\/pts\//);
  assert.match(cli(['exec', 't-pty', 'tty']).stdout, /\/dev\/pts\//);
  assert.match(cli(['exec', '--no-pty', 't-pty', 'tty']).stdout, /not a tty/);
});
await t('超过 2 MiB 输出被截断', async () => {
  const r = cli(['exec', '--json', 't-pw', "head -c 3000000 /dev/zero | tr '\\0' a"]);
  const j = JSON.parse(r.stdout);
  assert.equal(j.stdout.length, 2 * 1024 * 1024);
  assert.equal(j.truncated, true);
});
await t('白名单：命中放行，未命中拒绝', async () => {
  assert.equal(cli(['exec', 't-wl', 'echo hi']).code, 0);
  const r = cli(['exec', 't-wl', 'id']);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /白名单/);
});
await t('黑名单拒绝', async () => {
  const r = cli(['exec', 't-pw', 'ls; rm -rf /tmp/nothing']);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /黑名单/);
});
await t('--command-file 执行多行脚本，拒绝 CRLF', async () => {
  const f = path.join(TMP, 's.sh');
  fs.writeFileSync(f, 'echo line1\necho line2\n');
  assert.equal(cli(['exec', '--connection', 't-pw', '--command-file', f]).stdout, 'line1\nline2\n');
  fs.writeFileSync(f, 'echo x\r\n');
  assert.match(cli(['exec', '--connection', 't-pw', '--command-file', f]).stderr, /CRLF/);
});
await t('参数写在连接名之后会被当作命令', async () => {
  assert.equal(cli(['exec', 't-pw', 'echo', '--json']).stdout, '--json\n');
});
await t('--no-cache 直连', async () => {
  assert.equal(cli(['exec', '--no-cache', 't-ed', 'echo nc']).stdout, 'nc\n');
});
await t('连接缓存复用，stop-daemon 关闭', async () => {
  cli(['exec', 't-ed', 'true']);
  const r = cli(['stop-daemon', 't-ed']);
  assert.match(r.stdout, /已关闭网关上的缓存连接: t-ed/);
  assert.match(cli(['stop-daemon', 't-ed']).stdout, /没有缓存连接/);
});
await t('更新连接配置后缓存连接失效', async () => {
  cli(['exec', 't-wl', 'echo warm']);
  await putConn('t-wl', { ...base, commandWhitelist: ['^(echo|id)(\\s|$)'] }); // 不传凭据，沿用旧密码
  assert.equal(cli(['exec', 't-wl', 'id -un']).stdout, 'tester\n');
});
await t('同一连接 12 个并发命令（通道上限 8，排队执行）', async () => {
  const rs = await Promise.all(
    Array.from({ length: 12 }, (_, i) => api('POST', '/v1/exec', { token: client.token, json: { connection: 't-ed', command: `sleep 1; echo ${i}` } })),
  );
  rs.forEach((r, i) => assert.equal(r.data.stdout, `${i}\n`, JSON.stringify(r.data)));
});
await t('远端 shell 被杀时报告异常终止', async () => {
  const j = remoteExec('t-pw', 'kill -9 $$');
  assert.notEqual(j.exitCode, 0);
  assert.ok(j.error, JSON.stringify(j));
});

console.log('\n文件传输');
assert.equal(remoteExec('t-pw', `mkdir -p ${REMOTE}/up`).exitCode, 0);
await t('上传小文件并覆盖已有文件', async () => {
  const f = path.join(TMP, 'small.txt');
  fs.writeFileSync(f, 'hello 世界\n');
  assert.equal(cli(['upload', 't-pw', f, `${REMOTE}/up/small.txt`]).stdout, 'File uploaded successfully\n');
  fs.writeFileSync(f, 'second\n');
  assert.equal(cli(['upload', 't-pw', f, `${REMOTE}/up/small.txt`]).code, 0);
  assert.equal(remoteExec('t-pw', `cat ${REMOTE}/up/small.txt`).stdout, 'second\n');
  assert.equal(remoteExec('t-pw', `ls -a ${REMOTE}/up | grep -c cfssh || true`).stdout.trim(), '0');
});
await t('上传空文件', async () => {
  const f = path.join(TMP, 'empty');
  fs.writeFileSync(f, '');
  assert.equal(cli(['upload', 't-pw', f, `${REMOTE}/up/empty`]).code, 0);
  assert.equal(remoteExec('t-pw', `stat -c %s ${REMOTE}/up/empty`).stdout, '0\n');
});
await t('上传覆盖已有文件：权限照旧', async () => {
  const f = path.join(TMP, 'mode.sh');
  const remote = `${REMOTE}/up/mode.sh`;
  fs.writeFileSync(f, '#!/bin/sh\necho v1\n');
  assert.equal(cli(['upload', 't-pw', f, remote]).code, 0);
  assert.equal(remoteExec('t-pw', `chmod 750 ${remote} && stat -c %a ${remote}`).stdout, '750\n');
  fs.writeFileSync(f, '#!/bin/sh\necho v2\n');
  assert.equal(cli(['upload', 't-pw', f, remote]).code, 0);
  assert.equal(remoteExec('t-pw', `stat -c %a ${remote}; ${remote}`).stdout, '750\nv2\n');
  assert.equal(remoteExec('t-pw', `ls -a ${REMOTE}/up | grep -c cfssh || true`).stdout.trim(), '0');
});
await t('远端目录不存在时报错', async () => {
  const r = cli(['upload', 't-pw', path.join(TMP, 'empty'), `${REMOTE}/nope/x`]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /远端目录不存在/);
});
const big = path.join(TMP, 'big.bin');
fs.writeFileSync(big, crypto.randomBytes(70 * 1024 * 1024 + 12345));
const bigSha = sha(big);
await t('70 MiB 多分块上传，sha256 一致', async () => {
  const r = cli(['upload', 't-ed', big, `${REMOTE}/up/big.bin`]);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(remoteExec('t-ed', `sha256sum ${REMOTE}/up/big.bin`).stdout.split(' ')[0], bigSha);
});
await t('上传断点续传：从已提交的分块继续', async () => {
  const st = fs.statSync(big);
  const q = { connection: 't-ed', path: `${REMOTE}/up/resume.bin`, size: st.size, mtime: Math.floor(st.mtimeMs), fileId: 'test-resume-0123456789' };
  const p = await api('POST', '/v1/upload/prepare', { token: client.token, json: q });
  assert.equal(p.data.offset, 0);
  const chunk = fs.readFileSync(big).subarray(0, 32 * 1024 * 1024);
  const qs = new URLSearchParams({ ...q, offset: 0, final: 0 });
  const r1 = await api('PUT', `/v1/upload?${qs}`, { token: client.token, body: chunk });
  assert.equal(r1.data.offset, chunk.length);
  const p2 = await api('POST', '/v1/upload/prepare', { token: client.token, json: q });
  assert.equal(p2.data.offset, chunk.length, '第二次 prepare 应返回已提交偏移');
  // 偏移错误的分块：网关不读请求体直接回 409，客户端可能先看到连接被重置；两种都可以接受
  try {
    const bad = await api('PUT', `/v1/upload?${new URLSearchParams({ ...q, offset: 0, final: 0 })}`, { token: client.token, body: chunk });
    assert.equal(bad.status, 409);
    assert.equal(bad.data.expectedOffset, chunk.length);
  } catch (e) {
    if (!/terminated|socket|ECONNRESET/i.test(String(e.message) + String(e.cause?.message))) throw e;
  }
  const p3 = await api('POST', '/v1/upload/prepare', { token: client.token, json: q });
  assert.equal(p3.data.offset, chunk.length, '错误分块不应改变已提交偏移');
  // 另一来源（CLI 的 fileId 不同）不会接着别人的半截上传写，而是从头传
  assert.equal(cli(['upload', 't-ed', big, `${REMOTE}/up/resume.bin`]).code, 0);
  assert.equal(remoteExec('t-ed', `sha256sum ${REMOTE}/up/resume.bin`).stdout.split(' ')[0], bigSha);
  const ap = await api('GET', '/v1/admin/audit?limit=20&connection=t-ed');
  assert.ok(ap.data.some((a) => a.action === 'upload.prepare' && a.outcome === 'offset=0' && /resume\.bin/.test(a.detail)));
});
await t('下载大文件，sha256 一致', async () => {
  const dst = path.join(TMP, 'big.down');
  const r = cli(['download', 't-rsa', `${REMOTE}/up/big.bin`, dst]);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(sha(dst), bigSha);
  assert.ok(!fs.existsSync(path.join(TMP, '.big.down.cfssh-part')) && !fs.existsSync(path.join(TMP, '.big.down.cfssh-meta')));
});
await t('下载断点续传：从本地 .part 继续', async () => {
  const dst = path.join(TMP, 'big.resume');
  const res = await api('GET', `/v1/download?${new URLSearchParams({ connection: 't-ed', path: `${REMOTE}/up/big.bin` })}`, { raw: true });
  const size = Number(res.headers.get('x-file-size'));
  const mtime = Number(res.headers.get('x-file-mtime'));
  await res.body.cancel();
  fs.writeFileSync(path.join(TMP, '.big.resume.cfssh-part'), fs.readFileSync(big).subarray(0, 10_000_000));
  fs.writeFileSync(path.join(TMP, '.big.resume.cfssh-meta'), JSON.stringify({ remote: `${REMOTE}/up/big.bin`, size, mtime }));
  const r = cli(['download', 't-ed', `${REMOTE}/up/big.bin`, dst]);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(sha(dst), bigSha);
  const audit = await api('GET', '/v1/admin/audit?limit=5&connection=t-ed');
  assert.ok(audit.data.some((a) => a.action === 'download' && /from 10000000/.test(a.detail)), '应从 10000000 续传');
});
await t('下载不存在的文件报 404', async () => {
  const r = cli(['download', 't-pw', `${REMOTE}/none`, path.join(TMP, 'none')]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /不存在/);
});
await t('递归上传/下载目录（指向目录的符号链接跳过）', async () => {
  const src = path.join(TMP, 'tree');
  fs.mkdirSync(path.join(src, 'sub', 'deep'), { recursive: true });
  fs.writeFileSync(path.join(src, 'a.txt'), 'A');
  fs.writeFileSync(path.join(src, 'sub', 'b.txt'), 'B');
  fs.writeFileSync(path.join(src, 'sub', 'deep', 'c.bin'), crypto.randomBytes(100_000));
  fs.symlinkSync(path.join(src, 'a.txt'), path.join(src, 'link-to-file'));
  fs.symlinkSync(path.join(src, 'sub'), path.join(src, 'link-to-dir'));
  const up = cli(['upload', '--recursive', 't-pw', src, `${REMOTE}/tree`]);
  assert.equal(up.code, 0, up.stderr);
  assert.match(up.stdout, /4 files/);
  const dst = path.join(TMP, 'tree.down');
  const down = cli(['download', '--recursive', 't-pw', `${REMOTE}/tree`, dst]);
  assert.equal(down.code, 0, down.stderr);
  assert.equal(fs.readFileSync(path.join(dst, 'link-to-file'), 'utf8'), 'A');
  assert.equal(sha(path.join(dst, 'sub', 'deep', 'c.bin')), sha(path.join(src, 'sub', 'deep', 'c.bin')));
  assert.ok(!fs.existsSync(path.join(dst, 'link-to-dir')));
});
await t('upload --json 输出格式', async () => {
  const r = cli(['upload', '--json', 't-pw', path.join(TMP, 'small.txt'), `${REMOTE}/up/j.txt`]);
  assert.deepEqual(JSON.parse(r.stdout), { exitCode: 0, stdout: 'File uploaded successfully', stderr: '' });
});

console.log('\nMCP');
await t('initialize 协商协议版本', async () => {
  const r = await mcp({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } } });
  assert.equal(r.data.result.protocolVersion, '2025-06-18');
  assert.ok(r.data.result.capabilities.tools);
});
await t('通知返回 202，GET 返回 405', async () => {
  assert.equal((await mcp({ jsonrpc: '2.0', method: 'notifications/initialized' })).status, 202);
  assert.equal((await fetch(U + '/mcp', { headers: { Authorization: `Bearer ${client.token}` } })).status, 405);
});
await t('tools/list 有 10 个工具', async () => {
  const r = await mcp({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
  assert.deepEqual(r.data.result.tools.map((x) => x.name).sort(), [
    'ssh_exec',
    'ssh_job_poll',
    'ssh_job_start',
    'ssh_job_stop',
    'ssh_list_connections',
    'ssh_read_file',
    'ssh_run_end',
    'ssh_run_start',
    'ssh_trust_host',
    'ssh_write_file',
  ]);
});
await t('ssh_exec：命令跑完不管退出码都不标 isError；failOnNonZeroExit 才标；超时标 isError 并带上已拿到的输出；被信号终止带 signal', async () => {
  const call = (args) =>
    mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'ssh_exec', arguments: { connection: 't-ed', ...args } } });
  const body = (r) => JSON.parse(r.data.result.content[0].text);
  for (const [command, exitCode, stdout, stderr] of [
    ['true', 0, '', ''],
    ['grep x /dev/null', 1, '', ''],
    ['echo mcp; echo err >&2; exit 2', 2, 'mcp\n', 'err\n'],
    ['echo before; ls /cfssh-no-such-path', 2, 'before\n', /cfssh-no-such-path/],
  ]) {
    const r = await call({ command });
    assert.equal(r.data.result.isError, false, `${command} ${JSON.stringify(r.data)}`);
    const b = body(r);
    assert.deepEqual([b.exitCode, b.stdout, b.error, b.signal], [exitCode, stdout, undefined, undefined], command);
    if (stderr instanceof RegExp) assert.match(b.stderr, stderr);
    else assert.equal(b.stderr, stderr, command);
  }
  // 要「命令失败即报错」的调用方：非零退出标 isError，内容照旧
  const strict = await call({ command: 'echo mcp; exit 2', failOnNonZeroExit: true });
  assert.equal(strict.data.result.isError, true);
  assert.deepEqual([body(strict).exitCode, body(strict).stdout], [2, 'mcp\n']);
  assert.equal((await call({ command: 'true', failOnNonZeroExit: true })).data.result.isError, false);
  assert.equal((await call({ command: 'true', failOnNonZeroExit: 'yes' })).data.result.isError, true, '参数类型不对报 400');
  // 被信号终止：没有退出码，正常返回并带 signal
  const sig = await call({ command: 'echo dying; kill -KILL $$' });
  assert.equal(sig.data.result.isError, false, JSON.stringify(sig.data));
  assert.deepEqual([body(sig).exitCode, body(sig).signal, body(sig).stdout], [null, 'SIGKILL', 'dying\n']);
  // 超时：网关中断了命令，标 isError，已经拿到的输出照样带上
  const slow = await call({ command: 'echo partial; echo perr >&2; sleep 60', timeoutMs: 1000 });
  assert.equal(slow.data.result.isError, true);
  const sb = body(slow);
  assert.deepEqual([sb.exitCode, sb.stdout, sb.stderr], [null, 'partial\n', 'perr\n']);
  assert.match(sb.error, /超时/);
});
await t('ssh_write_file 不覆盖已有文件，overwrite=true 才覆盖；ssh_read_file 读回', async () => {
  const p = `${REMOTE}/up/mcp.txt`;
  const call = (name, args) => mcp({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name, arguments: args } });
  assert.equal((await call('ssh_write_file', { connection: 't-pw', path: p, content: 'v1' })).data.result.isError, false);
  const again = await call('ssh_write_file', { connection: 't-pw', path: p, content: 'v2' });
  assert.equal(again.data.result.isError, true);
  assert.match(again.data.result.content[0].text, /已存在/);
  assert.equal(remoteExec('t-pw', `chmod 664 ${p}`).exitCode, 0);
  assert.equal((await call('ssh_write_file', { connection: 't-pw', path: p, content: 'v2', overwrite: true })).data.result.isError, false);
  assert.equal((await call('ssh_read_file', { connection: 't-pw', path: p })).data.result.content[0].text, 'v2');
  assert.equal(remoteExec('t-pw', `stat -c %a ${p}`).stdout, '664\n', '覆盖后权限照旧');
});
await t('ssh_read_file 单独一段给出 sha256；ssh_write_file 带 expectSha256 只覆盖这个版本，被别人改过就拒绝、原样不动；写完返回新的 sha256', async () => {
  const p = `${REMOTE}/up/mcp-ver.txt`;
  const call = (name, args) => mcp({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name, arguments: args } });
  const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
  const read = async () => (await call('ssh_read_file', { connection: 't-pw', path: p })).data.result.content.map((c) => c.text);
  assert.equal((await call('ssh_write_file', { connection: 't-pw', path: p, content: 'v1' })).data.result.isError, false);
  assert.deepEqual(await read(), ['v1', `sha256: ${sha('v1')}`]);
  // 读完之后别人改了：带着旧版本写回去被拒绝，报错里是现在的版本，文件不动
  assert.equal((await api('POST', '/v1/exec', { json: { connection: 't-pw', command: `printf other > ${p}` } })).status, 200);
  const stale = await call('ssh_write_file', { connection: 't-pw', path: p, content: 'v2', expectSha256: sha('v1') });
  assert.equal(stale.data.result.isError, true);
  assert.match(stale.data.result.content[0].text, /^错误 409: 远端文件已经被改过/);
  assert.ok(stale.data.result.content[0].text.includes(sha('other')));
  assert.deepEqual(await read(), ['other', `sha256: ${sha('other')}`]);
  // 版本对得上就覆盖，不用 overwrite；大写也认
  const good = await call('ssh_write_file', { connection: 't-pw', path: p, content: 'v2', expectSha256: sha('other').toUpperCase() });
  assert.equal(good.data.result.isError, false, JSON.stringify(good.data));
  assert.equal(good.data.result.content[0].text, `已写入 ${p}（2 字节，覆盖了原文件）\nsha256: ${sha('v2')}`);
  assert.equal((await read())[0], 'v2');
  // 目标不在了、格式不对
  const gone = await call('ssh_write_file', { connection: 't-pw', path: `${p}.none`, content: 'x', expectSha256: sha('v2') });
  assert.match(gone.data.result.content[0].text, /^错误 409: 远端文件不存在了/);
  const bad = await call('ssh_write_file', { connection: 't-pw', path: p, content: 'x', expectSha256: 'abc' });
  assert.equal(bad.data.result.isError, true);
  assert.match(bad.data.result.content[0].text, /expectSha256/);
  // 审计里写着要覆盖的版本
  const rows = (await api('GET', `/v1/admin/audit?limit=10&action=write-file&q=${encodeURIComponent('mcp-ver.txt')}`)).data;
  assert.equal(rows[0].detail, `${p}.none (1 bytes, if sha256=${sha('v2').slice(0, 12)}…)`);
  assert.equal(rows[0].outcome.startsWith('error 409: 远端文件不存在了'), true);
  assert.equal(rows[1].detail, `${p} (2 bytes, if sha256=${sha('other').slice(0, 12)}…)`);
  assert.equal(rows[1].outcome, 'overwritten');
});
await t('MCP 未知工具与参数错误', async () => {
  const r = await mcp({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'nope', arguments: {} } });
  assert.equal(r.data.error.code, -32602);
  const r2 = await mcp({ jsonrpc: '2.0', id: 6, method: 'tools/call', params: { name: 'ssh_exec', arguments: { connection: 't-pw' } } });
  assert.equal(r2.data.result.isError, true);
});


console.log('\n安全审查回归');
await t('trust-host 错指纹时不回显握手指纹', async () => {
  const r = await api('POST', '/v1/trust-host', { token: client.token, json: { connection: 't-ed', fingerprint: 'SHA256:' + 'C'.repeat(43) } });
  assert.equal(r.status, 400);
  assert.ok(!JSON.stringify(r.data).includes(hostFp));
});
await t('主机已登记 RSA 时，API token 不能追加 ECDSA，管理 token 可以', async () => {
  const pr = await api('POST', '/v1/admin/probe', { json: { connection: 't-ed', keyTypes: ['ecdsa-sha2-nistp256'] } });
  assert.equal(pr.data.keyType, 'ecdsa-sha2-nistp256');
  const body = { connection: 't-ed', fingerprint: pr.data.fingerprint, keyType: 'ecdsa-sha2-nistp256' };
  const r1 = await api('POST', '/v1/trust-host', { token: client.token, json: body });
  assert.equal(r1.status, 403, JSON.stringify(r1.data));
  const r2 = await api('POST', '/v1/trust-host', { json: body });
  assert.equal(r2.data.result, 'added');
  await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222, keyType: 'ecdsa-sha2-nistp256' } });
});
await t('非法 keyType 返回 400，不会建立连接', async () => {
  const r = await api('POST', '/v1/trust-host', { token: client.token, json: { connection: 't-ed', fingerprint: hostFp, keyType: 'x' } });
  assert.equal(r.status, 400);
});
await t('删除主机公钥记录后，缓存连接立即失效', async () => {
  assert.equal(cli(['exec', 't-ed', 'true']).code, 0);
  await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222, keyType: 'ssh-rsa' } });
  const r = await api('POST', '/v1/exec', { token: client.token, json: { connection: 't-ed', command: 'true' } });
  assert.equal(r.status, 412);
  assert.equal(cli(['trust-host', '--fingerprint', hostFp, 't-ed']).code, 0);
});
await t('改 host/port/username 而不重新提供凭据被拒', async () => {
  const r = await api('PUT', '/v1/admin/connections/t-badpw', { json: { ...base, host: 'localhost' } });
  assert.equal(r.status, 400);
  assert.match(r.data.error, /重新提供/);
  await putConn('t-badpw', { ...base, password: 'wrong-password' });
});
await t('D1 里直接改 host 后密文解不开（AAD 绑定）', async () => {
  const d1 = (sql) => execFileSync('npx', ['wrangler', 'd1', 'execute', 'DB', '--local', '--command', sql], { cwd: ROOT, stdio: 'ignore' });
  await putConn('t-aad', { ...base, password: 'testpass123' });
  d1("UPDATE connections SET host='localhost', updated_at=updated_at+1 WHERE name='t-aad'");
  const r = await api('POST', '/v1/exec', { token: client.token, json: { connection: 't-aad', command: 'id' } });
  assert.equal(r.status, 500);
  assert.match(r.data.error, /凭据解不开/);
  await api('DELETE', '/v1/admin/connections/t-aad');
});
await t('配置了白名单的连接禁止文件接口', async () => {
  const r = cli(['upload', 't-wl', path.join(TMP, 'small.txt'), `${REMOTE}/up/wl.txt`]);
  assert.equal(r.code, 1);
  assert.match(r.stderr, /白名单/);
  const m = await mcp({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'ssh_read_file', arguments: { connection: 't-wl', path: '/etc/hostname' } } });
  assert.equal(m.data.result.isError, true);
});
await t('同一路径并发上传两个不同文件，结果是其中一个完整文件', async () => {
  const a = path.join(TMP, 'ca.bin');
  const b = path.join(TMP, 'cb.bin');
  fs.writeFileSync(a, crypto.randomBytes(40 * 1024 * 1024));
  fs.writeFileSync(b, crypto.randomBytes(40 * 1024 * 1024));
  const target = `${REMOTE}/up/race.bin`;
  const run = (f) => new Promise((resolve) => {
    const child = spawn(PY, [CLI, '--config', path.join(FX, 'client.json'), 'upload', 't-ed', f, target]);
    child.on('exit', resolve);
  });
  await Promise.all([run(a), run(b)]);
  const got = remoteExec('t-ed', `sha256sum ${target}`).stdout.split(' ')[0];
  assert.ok([sha(a), sha(b)].includes(got), '远端文件必须完整等于其中一个');
});
await t('超长命令的审计保留头尾和 sha256', async () => {
  const cmd = 'echo ' + 'x'.repeat(20000) + ' >/dev/null; echo tail-marker';
  assert.equal(cli(['exec', 't-ed', cmd]).stdout, 'tail-marker\n');
  const a = await api('GET', '/v1/admin/audit?limit=3&connection=t-ed');
  const row = a.data.find((r) => r.action === 'exec' && /sha256=/.test(r.detail));
  assert.ok(row && row.detail.includes('tail-marker') && row.outcome === 'exit=0', JSON.stringify(a.data[0]).slice(0, 200));
});
await t('畸形 URL 编码返回 400', async () => {
  assert.equal((await api('PUT', '/v1/admin/connections/%E0%A4%A', { json: {} })).status, 400);
});
await t('CLI 拒绝非本机的 http 地址', async () => {
  const f = path.join(TMP, 'http.json');
  fs.writeFileSync(f, JSON.stringify({ url: 'http://example.com', token: 'x'.repeat(40) }));
  const r = spawnSync(PY, [CLI, '--config', f, 'list'], { encoding: 'utf8' });
  assert.equal(r.status, 1);
  assert.match(r.stderr, /https/);
});
await t('递归下载拒绝写到目标目录之外的远端路径', async () => {
  const srv = http.createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url.startsWith('/v1/fs/walk')) return res.end(JSON.stringify({ ok: true, files: [{ path: '../escaped.txt', size: 1, mtime: 1 }], dirs: [] }));
    res.statusCode = 500;
    res.end('{}');
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const f = path.join(TMP, 'mock.json');
  fs.writeFileSync(f, JSON.stringify({ url: `http://127.0.0.1:${srv.address().port}`, token: 'x'.repeat(40) }));
  const out = path.join(TMP, 'dl', 'out');
  const child = spawn(PY, [CLI, '--config', f, 'download', '--recursive', 'm', '/x', out]);
  let stderr = '';
  child.stderr.on('data', (d) => (stderr += d));
  const code = await new Promise((r) => child.on('exit', r));
  srv.close();
  assert.equal(code, 1);
  assert.match(stderr, /非法路径|目标目录之外/);
  assert.ok(!fs.existsSync(path.join(TMP, 'dl', 'escaped.txt')));
});

console.log('\n跳板');
// 测试 sshd 用 --hostname cfssh-target 启动：这个名字只在容器里能解析，只有经跳板才能连到
const jt = { host: 'cfssh-target', port: 22, username: 'tester', password: 'testpass123' };
await api('POST', '/v1/admin/known-hosts/delete', { json: { host: 'cfssh-target', port: 22 } });
await api('DELETE', '/v1/admin/connections/t-jt');
await putConn('t-jt', { ...jt, jumpHosts: ['t-ed'] });
await t('目标机没登记：412，带 hop=null 和目标地址', async () => {
  const r = await api('POST', '/v1/exec', { json: { connection: 't-jt', command: 'id' } });
  assert.equal(r.status, 412, JSON.stringify(r.data));
  assert.equal(r.data.hop, null);
  assert.equal(r.data.host, 'cfssh-target');
  assert.equal(r.data.port, 22);
  assert.equal(r.data.fingerprint, hostFp);
});
await t('trust-host 经跳板登记目标机', async () => {
  const r = cli(['trust-host', '--fingerprint', hostFp, 't-jt']);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /已登记/);
});
await t('经跳板执行命令', async () => {
  const r = remoteExec('t-jt', 'echo "$SSH_CONNECTION"');
  assert.equal(r.exitCode, 0, JSON.stringify(r));
  // 经跳板时目标机看到的来源地址就是容器自己（跳板在同一个容器里转发）
  const f = r.stdout.trim().split(' ');
  assert.equal(f[0], f[2], r.stdout);
});
await t('经跳板上传下载', async () => {
  const src = path.join(TMP, 'jump.txt');
  fs.writeFileSync(src, 'via-jump\n');
  assert.equal(cli(['upload', 't-jt', src, `${REMOTE}-jump.txt`]).code, 0);
  const out = path.join(TMP, 'jump-back.txt');
  assert.equal(cli(['download', 't-jt', `${REMOTE}-jump.txt`, out]).code, 0);
  assert.equal(fs.readFileSync(out, 'utf8'), 'via-jump\n');
  remoteExec('t-jt', `rm -f ${REMOTE}-jump.txt`);
});
await t('删掉跳板的指纹：缓存的连接被关，412 指明是哪一跳', async () => {
  assert.equal(remoteExec('t-jt', 'true').exitCode, 0);
  await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222 } });
  const r = await api('POST', '/v1/exec', { json: { connection: 't-jt', command: 'id' } });
  assert.equal(r.status, 412, JSON.stringify(r.data));
  assert.equal(r.data.hop, 't-ed');
  assert.equal(r.data.host, '127.0.0.1');
  assert.equal(r.data.port, 2222);
  assert.equal(cli(['trust-host', '--fingerprint', hostFp, 't-ed']).code, 0);
  assert.equal(remoteExec('t-jt', 'true').exitCode, 0);
});
await t('机器列表带 jumpHosts 和 usedAsJumpBy', async () => {
  const r = await api('GET', '/v1/admin/connections');
  const by = Object.fromEntries(r.data.map((c) => [c.name, c]));
  assert.deepEqual(by['t-jt'].jumpHosts, ['t-ed']);
  assert.deepEqual(by['t-jt'].usedAsJumpBy, []);
  assert.ok(by['t-ed'].usedAsJumpBy.includes('t-jt'), JSON.stringify(by['t-ed'].usedAsJumpBy));
  assert.deepEqual(by['t-ed'].jumpHosts, []);
});
await t('被当跳板的机器不能删（409 带 usedBy）', async () => {
  const r = await api('DELETE', '/v1/admin/connections/t-ed');
  assert.equal(r.status, 409, JSON.stringify(r.data));
  assert.ok(r.data.usedBy.includes('t-jt'), JSON.stringify(r.data.usedBy));
});
await t('跳板校验：自己、不存在、超过 3 台、重复', async () => {
  const bad = async (jumpHosts, re) => {
    const r = await api('PUT', '/v1/admin/connections/t-jt', { json: { ...jt, jumpHosts } });
    assert.equal(r.status, 400, JSON.stringify(r.data));
    assert.match(r.data.error, re);
  };
  await bad(['t-jt'], /自己/);
  await bad(['no-such-machine'], /不存在/);
  await bad(['t-ed', 't-rsa', 't-pass', 't-pw'], /3/);
  await bad(['t-ed', 't-ed'], /重复/);
});

await t('改跳板不重填凭据：400；保存前测试也不能带着已存凭据换路线', async () => {
  const { password, ...noCred } = jt;
  const r = await api('PUT', '/v1/admin/connections/t-jt', { json: { ...noCred, jumpHosts: ['t-rsa'] } });
  assert.equal(r.status, 400, JSON.stringify(r.data));
  assert.match(r.data.error, /跳板/);
  const d = await api('POST', '/v1/admin/test-draft', { json: { name: 't-jt', existing: 't-jt', ...noCred, jumpHosts: ['t-rsa'] } });
  assert.equal(d.status, 400, JSON.stringify(d.data));
});
await t('D1 里直接改跳板路线后密文解不开（AAD 绑定路线）', async () => {
  const d1 = (sql) => execFileSync('npx', ['wrangler', 'd1', 'execute', 'DB', '--local', '--command', sql], { cwd: ROOT, stdio: 'ignore' });
  d1(`UPDATE connections SET jump_hosts='["t-rsa"]', updated_at=updated_at+1 WHERE name='t-jt'`);
  try {
    const r = await api('POST', '/v1/exec', { json: { connection: 't-jt', command: 'id' } });
    assert.equal(r.status, 500, JSON.stringify(r.data));
    assert.match(r.data.error, /凭据解不开/);
  } finally {
    d1(`UPDATE connections SET jump_hosts='["t-ed"]', updated_at=updated_at+1 WHERE name='t-jt'`);
  }
  assert.equal(remoteExec('t-jt', 'echo restored').stdout, 'restored\n');
});
await t('跳板改地址：经它的机器凭据失效并在保存结果里列出，改回后恢复', async () => {
  await api('DELETE', '/v1/admin/connections/t-jt2');
  await api('DELETE', '/v1/admin/connections/t-hop2');
  await putConn('t-hop2', { ...base, privateKey: key('id_ed25519') });
  await putConn('t-jt2', { ...jt, jumpHosts: ['t-hop2'] });
  try {
    assert.equal(remoteExec('t-jt2', 'echo ok').stdout, 'ok\n');
    const r = await api('PUT', '/v1/admin/connections/t-hop2', { json: { ...base, host: 'localhost', privateKey: key('id_ed25519') } });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.deepEqual(r.data.credentialsInvalidated, ['t-jt2']);
    const ex = await api('POST', '/v1/exec', { json: { connection: 't-jt2', command: 'true' } });
    assert.equal(ex.status, 500, JSON.stringify(ex.data));
    assert.match(ex.data.error, /重新填写凭据/);
    await putConn('t-hop2', { ...base, privateKey: key('id_ed25519') });
    assert.equal(remoteExec('t-jt2', 'echo back').stdout, 'back\n');
  } finally {
    await api('DELETE', '/v1/admin/connections/t-jt2');
    await api('DELETE', '/v1/admin/connections/t-hop2');
  }
});
await t('限定范围的令牌看不到范围外跳板的细节', async () => {
  const tk = await api('POST', '/v1/admin/tokens', { json: { name: `scope-hop-${Date.now()}`, connections: ['t-jt'] } });
  assert.equal(tk.status, 201, JSON.stringify(tk.data));
  try {
    await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222 } });
    const r = await api('POST', '/v1/exec', { token: tk.data.token, json: { connection: 't-jt', command: 'id', noCache: true } });
    assert.equal(r.status, 412, JSON.stringify(r.data));
    assert.equal(r.data.hop, undefined);
    assert.equal(r.data.fingerprint, undefined);
    assert.ok(!JSON.stringify(r.data).includes('t-ed') && !JSON.stringify(r.data).includes('127.0.0.1'), JSON.stringify(r.data));
    const a = await api('POST', '/v1/exec', { json: { connection: 't-jt', command: 'id', noCache: true } });
    assert.equal(a.data.hop, 't-ed', '管理员照常能看到');
  } finally {
    assert.equal(cli(['trust-host', '--fingerprint', hostFp, 't-ed']).code, 0);
    await api('DELETE', `/v1/admin/tokens/${tk.data.id}`);
  }
});

console.log('\n保存前测试');
await api('POST', '/v1/admin/known-hosts/delete', { json: { host: 'cfssh-target', port: 22 } });
const draft = { name: 't-draft', ...jt, jumpHosts: ['t-ed'] };
await t('test-draft：目标机没登记 412', async () => {
  const r = await api('POST', '/v1/admin/test-draft', { json: draft });
  assert.equal(r.status, 412, JSON.stringify(r.data));
  assert.equal(r.data.hop, null);
  assert.equal(r.data.fingerprint, hostFp);
});
await t('trust-draft：指纹不对 400，不在路线上 400', async () => {
  let r = await api('POST', '/v1/admin/trust-draft', { json: { ...draft, trust: { host: 'cfssh-target', port: 22, fingerprint: 'SHA256:' + 'A'.repeat(43) } } });
  assert.equal(r.status, 400, JSON.stringify(r.data));
  r = await api('POST', '/v1/admin/trust-draft', { json: { ...draft, trust: { host: '10.9.9.9', port: 22, fingerprint: hostFp } } });
  assert.equal(r.status, 400, JSON.stringify(r.data));
});
await t('trust-draft 登记跳板这一跳（不改目标机地址）', async () => {
  await api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222 } });
  let r = await api('POST', '/v1/admin/test-draft', { json: draft });
  assert.equal(r.status, 412, JSON.stringify(r.data));
  assert.equal(r.data.hop, 't-ed');
  r = await api('POST', '/v1/admin/trust-draft', { json: { ...draft, trust: { host: r.data.host, port: r.data.port, fingerprint: r.data.fingerprint, keyType: r.data.keyType } } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.result, 'added');
  assert.equal(r.data.host, '127.0.0.1');
  r = await api('POST', '/v1/admin/test-draft', { json: draft });
  assert.equal(r.status, 412, '目标机仍未登记');
  assert.equal(r.data.hop, null);
});
await t('trust-draft 登记后 test-draft 成功，返回路线', async () => {
  let r = await api('POST', '/v1/admin/trust-draft', { json: { ...draft, trust: { host: 'cfssh-target', port: 22, fingerprint: hostFp } } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.result, 'added');
  r = await api('POST', '/v1/admin/trust-draft', { json: { ...draft, trust: { host: 'cfssh-target', port: 22, fingerprint: hostFp } } });
  assert.equal(r.data.result, 'exists');
  r = await api('POST', '/v1/admin/test-draft', { json: draft });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual(r.data.route.map((x) => x.name), ['t-ed', 't-draft']);
  assert.equal(r.data.fingerprint, hostFp);
  const list = await api('GET', '/v1/admin/connections');
  assert.ok(!list.data.some((c) => c.name === 't-draft'), '测试不应保存机器');
});
await t('test-draft 编辑时不填凭据，沿用已保存的', async () => {
  const { password, ...noCred } = jt;
  const r = await api('POST', '/v1/admin/test-draft', { json: { name: 't-jt', existing: 't-jt', ...noCred, jumpHosts: ['t-ed'] } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const r2 = await api('POST', '/v1/admin/test-draft', { json: { name: 't-jt', existing: 't-jt', ...noCred, username: 'admin2', jumpHosts: ['t-ed'] } });
  assert.equal(r2.status, 400, JSON.stringify(r2.data));
});
await t('test-draft 密码错误失败，不改任何东西', async () => {
  const r = await api('POST', '/v1/admin/test-draft', { json: { ...draft, password: 'wrong-password' } });
  assert.equal(r.status, 502, JSON.stringify(r.data));
  assert.match(r.data.error, /认证失败/);
});

console.log('\n防覆盖和名单校验');
await api('DELETE', '/v1/admin/connections/t-cc');
await t('expectedUpdatedAt：null 只建不改，旧版本被拒', async () => {
  const put = (body) => api('PUT', '/v1/admin/connections/t-cc', { json: { ...base, password: 'testpass123', ...body } });
  const a = await put({ expectedUpdatedAt: null });
  assert.equal(a.status, 200, JSON.stringify(a.data));
  assert.equal(a.data.created, true);
  assert.equal(typeof a.data.updatedAt, 'number');
  const dup = await put({ expectedUpdatedAt: null });
  assert.equal(dup.status, 409, JSON.stringify(dup.data));
  assert.equal(dup.data.code, 'conflict');
  const b = await put({ expectedUpdatedAt: a.data.updatedAt, commandBlacklist: ['^reboot$'] });
  assert.equal(b.status, 200, JSON.stringify(b.data));
  assert.ok(b.data.updatedAt > a.data.updatedAt);
  const stale = await put({ expectedUpdatedAt: a.data.updatedAt });
  // 编辑期间被删：不重填凭据也是 409（不是“新机器要提供凭据”的 400）
  const gone = await api('PUT', '/v1/admin/connections/t-cc-gone', { json: { ...base, expectedUpdatedAt: 123 } });
  assert.equal(gone.status, 409, JSON.stringify(gone.data));
  assert.equal(gone.data.updatedAt, null);
  assert.equal(stale.status, 409, JSON.stringify(stale.data));
  assert.equal(stale.data.code, 'conflict');
  assert.equal(stale.data.updatedAt, b.data.updatedAt);
  const list = await api('GET', '/v1/admin/connections');
  assert.deepEqual(list.data.find((c) => c.name === 't-cc').commandBlacklist, ['^reboot$'], '被拒的保存不能改数据');
  assert.equal((await api('DELETE', '/v1/admin/connections/t-cc')).status, 200);
});
await t('名单里的 POSIX 字符类被拒（机器和令牌）', async () => {
  const r = await api('PUT', '/v1/admin/connections/t-cc', { json: { ...base, password: 'testpass123', commandBlacklist: ['rm[[:space:]]+-rf'] } });
  assert.equal(r.status, 400, JSON.stringify(r.data));
  assert.match(r.data.error, /POSIX/);
  const r2 = await api('POST', '/v1/admin/tokens', { json: { name: 't-posix', commandWhitelist: ['^ls[[:space:]]'] } });
  assert.equal(r2.status, 400, JSON.stringify(r2.data));
  assert.match(r2.data.error, /POSIX/);
});

console.log('\n提权');
// 测试 sshd：tester 的 sudo 要密码（testpass123）；nopw 免密 sudo；su 切到 admin2 用 admin2 的密码
const SSHD = 'cf-ssh-gateway-testsshd';
const privStart = Date.now();
const privConns = ['t-sudo', 't-sudo-login', 't-sudo-key', 't-sudo-bad', 't-nopw', 't-su', 't-su-bad', 't-nopriv'];
for (const n of privConns) await api('DELETE', `/v1/admin/connections/${n}`);
await putConn('t-sudo', { ...base, password: 'testpass123', privilegeEnabled: true, sudoPassword: 'testpass123', suUser: 'admin2', suPassword: 'adminpass456', commandBlacklist: ['(^|[;&|()\\s])rm(\\s|$)'] });
await putConn('t-sudo-login', { ...base, password: 'testpass123', privilegeEnabled: true });
await putConn('t-sudo-key', { ...base, privateKey: key('id_ed25519'), privilegeEnabled: true });
await putConn('t-sudo-bad', { ...base, password: 'testpass123', privilegeEnabled: true, sudoPassword: 'not-the-password' });
await putConn('t-nopw', { ...base, username: 'nopw', password: 'nopwpass321', privilegeEnabled: true });
await putConn('t-su', { ...base, password: 'testpass123', privilegeEnabled: true, suUser: 'admin2', suPassword: 'adminpass456' });
await putConn('t-su-bad', { ...base, password: 'testpass123', privilegeEnabled: true, suUser: 'admin2', suPassword: 'wrong-su-pw' });
await putConn('t-nopriv', { ...base, password: 'testpass123' });
const pexec = (connection, command, extra = {}) =>
  api('POST', '/v1/exec', { json: { connection, command, privilege: 'sudo', noCache: true, ...extra } });
const noSecret = (r) => {
  const s = JSON.stringify(r.data);
  for (const pw of ['testpass123', 'adminpass456', 'not-the-password', 'wrong-su-pw', 'nopwpass321']) assert.ok(!s.includes(pw), `输出里有密码: ${s}`);
  assert.ok(!/cfssh-(sudo|start)-/.test(s), `输出里有提示或标记: ${s}`);
};
await t('sudo 用保存的 sudo 密码，stdout / stderr / 退出码分开且干净', async () => {
  const r = await pexec('t-sudo', 'id -un; echo to-err >&2; exit 3');
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.stdout, 'root\n');
  assert.equal(r.data.stderr, 'to-err\n');
  assert.equal(r.data.exitCode, 3);
  noSecret(r);
});
await t('sudo 没存 sudo 密码时不拿登录密码顶替：sudo -n 报需要密码', async () => {
  const r = await pexec('t-sudo-login', 'id -un');
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal(r.data.privilegeError, 'password_required');
  noSecret(r);
});
await t('提权执行的命令有语法错误：按命令自己的退出码返回，不是提权失败', async () => {
  const r = await pexec('t-sudo', 'echo A:x B:y C:z )');
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.notEqual(r.data.exitCode, 0);
  assert.match(r.data.stderr, /syntax error|unexpected/i);
});
await t('提权阶段超时返回 504', async () => {
  // 给 nopw 放一个不出提示、只会等着的假 sudo（经 ~/.bashrc 的 PATH 生效），模拟认不出的提示
  const setup =
    'mkdir -p /home/nopw/bin && printf "#!/bin/sh\\nsleep 30\\n" > /home/nopw/bin/sudo && chmod 755 /home/nopw/bin/sudo' +
    ' && cp /home/nopw/.bashrc /home/nopw/.bashrc.cfssh-bak' +
    ' && { echo "export PATH=/home/nopw/bin:\\$PATH"; cat /home/nopw/.bashrc.cfssh-bak; } > /home/nopw/.bashrc';
  execFileSync('docker', ['exec', SSHD, 'sh', '-c', setup]);
  try {
    const r = await pexec('t-nopw', 'id -un', { timeoutMs: 3000 });
    assert.equal(r.status, 504, JSON.stringify(r.data));
    assert.match(r.data.error, /提权阶段超时/);
  } finally {
    execFileSync('docker', ['exec', SSHD, 'sh', '-c', 'mv /home/nopw/.bashrc.cfssh-bak /home/nopw/.bashrc; rm -rf /home/nopw/bin']);
  }
});
await t('免密 sudo 用户：不需要密码', async () => {
  const r = await pexec('t-nopw', 'id -un');
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.stdout, 'root\n');
  noSecret(r);
});
await t('密钥登录又没存 sudo 密码：sudo -n 报需要密码（403）', async () => {
  const r = await pexec('t-sudo-key', 'id -un');
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal(r.data.privilegeError, 'password_required');
});
await t('sudo 密码错：403 wrong_password，命令没执行', async () => {
  const marker = `/tmp/cfssh-priv-${Date.now()}`;
  const r = await pexec('t-sudo-bad', `touch ${marker}`);
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal(r.data.privilegeError, 'wrong_password');
  noSecret(r);
  assert.equal(remoteExec('t-ed', `test -e ${marker} && echo yes || echo no`).stdout, 'no\n');
});
await t('su 切到 admin2', async () => {
  const r = await pexec('t-su', 'id -un; pwd', { privilege: 'su' });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.data.stdout, /^admin2\n/);
  noSecret(r);
});
await t('su 密码错：403 wrong_password', async () => {
  const r = await pexec('t-su-bad', 'id -un', { privilege: 'su' });
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal(r.data.privilegeError, 'wrong_password');
  noSecret(r);
});
await t('没允许提权的机器：403', async () => {
  const r = await pexec('t-nopriv', 'id -un');
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.match(r.data.error, /没有允许提权/);
});
await t('privilege 只能是 sudo / su', async () => {
  const r = await pexec('t-sudo', 'id -un', { privilege: 'doas' });
  assert.equal(r.status, 400, JSON.stringify(r.data));
});
await t('提权不绕过命令名单', async () => {
  const r = await pexec('t-sudo', 'rm -f /tmp/nothing');
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.match(r.data.error, /黑名单/);
});
await t('提权命令的 stdin 是 /dev/null，带目录执行', async () => {
  const r = await pexec('t-sudo', 'cat; pwd', { directory: '/etc', timeoutMs: 10_000 });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.timedOut, false);
  assert.equal(r.data.stdout, '/etc\n');
});
await t('PTY 模式下 sudo 也能执行，输出里没有提示和密码', async () => {
  const r = await pexec('t-sudo', 'id -un', { pty: true });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.stdout.replace(/\r/g, ''), 'root\n');
  noSecret(r);
});
await t('requiretty：自动分配 PTY 重试', async () => {
  execFileSync('docker', ['exec', SSHD, 'sh', '-c', "echo 'Defaults:nopw requiretty' > /etc/sudoers.d/zz-tty && chmod 440 /etc/sudoers.d/zz-tty"]);
  try {
    const r = await pexec('t-nopw', 'id -un');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.stdout.replace(/\r/g, ''), 'root\n');
  } finally {
    execFileSync('docker', ['exec', SSHD, 'rm', '-f', '/etc/sudoers.d/zz-tty']);
  }
});
await t('CLI --sudo，MCP privilege', async () => {
  const c = cli(['exec', '--sudo', 't-sudo', 'id -un']);
  assert.equal(c.code, 0, c.stderr);
  assert.equal(c.stdout, 'root\n');
  const m = await mcp({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'ssh_exec', arguments: { connection: 't-su', command: 'id -un', privilege: 'su' } } });
  assert.equal(m.status, 200, JSON.stringify(m.data));
  assert.match(m.data.result.content[0].text, /admin2/);
});
await t('审计记下提权方式和目标用户，不记密码', async () => {
  const a = await api('GET', '/v1/admin/audit?limit=20&connection=t-sudo');
  const row = a.data.find((x) => x.action === 'exec' && x.detail.includes('id -un; echo to-err'));
  assert.ok(row, JSON.stringify(a.data.slice(0, 3)));
  assert.match(row.detail, /^\[sudo→root\] /);
  // 只看这次运行写的记录（审计跨运行保留）
  assert.ok(!JSON.stringify(a.data.filter((x) => x.ts >= privStart)).includes('testpass123'));
});
await t('列表带 privilegeEnabled 和密码是否已存，不带密码', async () => {
  const r = await api('GET', '/v1/admin/connections');
  const c = r.data.find((x) => x.name === 't-sudo');
  assert.equal(c.privilegeEnabled, true);
  assert.equal(c.hasSudoPassword, true);
  assert.equal(c.hasSuPassword, true);
  assert.equal(c.suUser, 'admin2');
  assert.equal(c.sudoUser, null);
  assert.ok(!JSON.stringify(r.data).includes('adminpass456'));
  const pub = await api('GET', '/v1/connections', { token: client.token });
  const p = pub.data.find((x) => x.name === 't-sudo');
  if (p) assert.equal(p.privilegeEnabled, true);
});
await t('改地址时提权密码要重填；关掉提权时直接丢弃', async () => {
  let r = await api('PUT', '/v1/admin/connections/t-su', { json: { ...base, host: 'localhost', password: 'testpass123', privilegeEnabled: true, suUser: 'admin2' } });
  assert.equal(r.status, 400, JSON.stringify(r.data));
  assert.match(r.data.error, /su 密码/);
  r = await api('PUT', '/v1/admin/connections/t-su', { json: { ...base, host: 'localhost', password: 'testpass123', privilegeEnabled: false, suUser: 'admin2' } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const list = await api('GET', '/v1/admin/connections');
  assert.equal(list.data.find((x) => x.name === 't-su').hasSuPassword, false);
});
await t('清除提权密码（传 null）', async () => {
  await putConn('t-sudo-bad', { ...base, privilegeEnabled: true, sudoPassword: null });
  const list = await api('GET', '/v1/admin/connections');
  assert.equal(list.data.find((x) => x.name === 't-sudo-bad').hasSudoPassword, false);
});
for (const n of privConns) await api('DELETE', `/v1/admin/connections/${n}`);

console.log('\n审计');
await t('审计日志记录 exec，管理员可查询', async () => {
  const r = cli(['admin', 'audit', '--limit', '200'], { config: 'admin.json' });
  assert.match(r.stdout, /cli\s+exec\s+t-pw/);
  assert.match(r.stdout, /cli\/mcp\s+write-file/);
});

console.log('\n令牌有效期和次数上限');
const RUN = Date.now().toString(36);
const DAY = 86_400_000;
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
const limitTokens = [];
const issueLimited = async (name, body = {}) => {
  const r = await api('POST', '/v1/admin/tokens', { json: { name: `${name}-${RUN}`, ...body } });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  limitTokens.push(r.data);
  return r.data;
};
const execAs = (token, command, connection = 't-ed') => api('POST', '/v1/exec', { token, json: { connection, command } });
const mcpAs = (token, name, args) =>
  api('POST', '/mcp', { token, json: { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } } });
const limitRow = async (tok) => (await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === tok.id);

await t('max_uses=2：两次 exec 成功，第三次 403；列机器、whoami 不算次数，用完了也能调', async () => {
  const tok = await issueLimited('lim2', { maxUses: 2 });
  assert.deepEqual([tok.maxUses, tok.expiresAt, tok.useCount], [2, null, 0]);
  assert.equal((await api('GET', '/v1/connections', { token: tok.token })).status, 200);
  assert.equal((await execAs(tok.token, 'echo use-1')).data.stdout, 'use-1\n');
  assert.equal((await api('GET', '/v1/connections', { token: tok.token })).status, 200);
  let me = await api('GET', '/v1/whoami', { token: tok.token });
  assert.deepEqual([me.data.maxUses, me.data.useCount, me.data.expiresAt], [2, 1, null]);
  assert.equal((await execAs(tok.token, 'echo use-2')).status, 200);
  const third = await execAs(tok.token, 'echo use-3');
  assert.equal(third.status, 403, JSON.stringify(third.data));
  assert.equal(third.data.error, 'token 的使用次数已用完');
  // 用完了：列机器、whoami 照常，能看到原因
  assert.equal((await api('GET', '/v1/connections', { token: tok.token })).status, 200);
  me = await api('GET', '/v1/whoami', { token: tok.token });
  assert.equal(me.status, 200);
  assert.deepEqual([me.data.maxUses, me.data.useCount], [2, 2]);
  const row = await limitRow(tok);
  assert.deepEqual([row.maxUses, row.useCount, row.expiresAt], [2, 2, null]);
  // 被拒的这次照常记审计，没执行
  await new Promise((r) => setTimeout(r, 300));
  const a = await api('GET', `/v1/admin/audit?limit=20&actor=${encodeURIComponent(tok.name)}`);
  assert.ok(a.data.some((x) => x.detail === 'echo use-3' && x.outcome === 'error 403: token 的使用次数已用完'), JSON.stringify(a.data.slice(0, 3)));
  assert.equal(a.data.filter((x) => x.action === 'exec' && /^exit=/.test(x.outcome)).length, 2);
});
await t('次数口径：exec、MCP 工具、登记指纹、下载、建目录各算一次；stat、walk、列机器、断开连接不算', async () => {
  const tok = await issueLimited('lim-mix', { maxUses: 100 });
  const used = async () => (await api('GET', '/v1/whoami', { token: tok.token })).data.useCount;
  const free = [
    () => api('GET', '/v1/connections', { token: tok.token }),
    () => api('POST', '/v1/fs/stat', { token: tok.token, json: { connection: 't-ed', path: '/etc/hostname' } }),
    () => api('POST', '/v1/fs/walk', { token: tok.token, json: { connection: 't-ed', path: '/etc/ssh' } }),
    () => api('POST', '/v1/session/close', { token: tok.token, json: { connection: 't-ed' } }),
    () => mcpAs(tok.token, 'ssh_list_connections', {}),
  ];
  for (const call of free) assert.equal((await call()).status, 200);
  assert.equal(await used(), 0);
  const counted = [
    () => execAs(tok.token, 'true'),
    () => api('POST', '/v1/trust-host', { token: tok.token, json: { connection: 't-ed', fingerprint: hostFp } }),
    () => api('GET', `/v1/download?connection=t-ed&path=/etc/hostname`, { token: tok.token, raw: true }).then(async (r) => ({ status: r.status, text: await r.text() })),
    () => api('POST', '/v1/fs/mkdirp', { token: tok.token, json: { connection: 't-ed', path: `${REMOTE}/lim-${RUN}` } }),
    () => mcpAs(tok.token, 'ssh_exec', { connection: 't-ed', command: 'true' }),
    () => mcpAs(tok.token, 'ssh_read_file', { connection: 't-ed', path: '/etc/hostname' }),
  ];
  for (const call of counted) assert.equal((await call()).status, 200);
  assert.equal(await used(), counted.length);
  // 被策略拒绝的也算（已经写了审计 started）
  assert.equal((await execAs(tok.token, 'ls; rm -rf /tmp/nothing-here', 't-pw')).status, 403);
  assert.equal(await used(), counted.length + 1);
});
await t('限次令牌传文件：分块只认自己 prepare 过的上传；用完后 stat、walk 拒绝，断开连接照常；最后一次 prepare 的上传能传完', async () => {
  const tok = await issueLimited('lim-up', { maxUses: 2 });
  const dir = `${REMOTE}/limup-${RUN}`;
  const planted = 'p'.repeat(16);
  const plant = (n) =>
    `printf '' > ${dir}/.p${n}.txt.cfssh-part && printf '%s' '{"v":2,"fileId":"${planted}","size":5,"mtime":0,"committed":0}' > ${dir}/.p${n}.txt.cfssh-meta`;
  const chunk = (name, fileId, body, { size = 5, offset = 0, final = true } = {}) =>
    api('PUT', `/v1/upload?${new URLSearchParams({ connection: 't-ed', path: `${dir}/${name}`, size: String(size), mtime: '0', fileId, offset: String(offset), final: String(final) })}`, {
      token: tok.token,
      body,
    });
  // 第 1 次：exec 预埋两份续传元数据
  const planting = await execAs(tok.token, `mkdir -p ${dir} && ${plant(1)} && ${plant(2)}`);
  assert.equal(planting.data.exitCode, 0, JSON.stringify(planting.data));
  // 还有次数：没 prepare 过的上传要求重新 prepare，不写文件
  let r = await chunk('p1.txt', planted, 'hello');
  assert.equal(r.status, 409, JSON.stringify(r.data));
  assert.equal(r.data.expectedOffset, 0);
  // 第 2 次（最后一次）：prepare 一个两块的上传，用完次数后两块照样传完
  const fid = 'q'.repeat(16);
  r = await api('POST', '/v1/upload/prepare', { token: tok.token, json: { connection: 't-ed', path: `${dir}/ok.txt`, size: 10, mtime: 0, fileId: fid } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal((await api('GET', '/v1/whoami', { token: tok.token })).data.useCount, 2);
  assert.equal((await chunk('ok.txt', fid, 'hello', { size: 10, final: false })).status, 200);
  r = await chunk('ok.txt', fid, 'world', { size: 10, offset: 5 });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.data.done, true);
  // 传完以后登记作废，同一个上传不能再写
  assert.equal((await chunk('ok.txt', fid, 'hello', { size: 10, final: false })).status, 403);
  // 次数用完：预埋的上传 403，stat、walk 403；列机器、whoami、断开连接照常
  r = await chunk('p2.txt', planted, 'hello');
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal(r.data.error, 'token 的使用次数已用完');
  for (const [p, body] of [
    ['/v1/fs/stat', { connection: 't-ed', path: '/etc/hostname' }],
    ['/v1/fs/walk', { connection: 't-ed', path: '/etc/ssh' }],
  ]) {
    const x = await api('POST', p, { token: tok.token, json: body });
    assert.equal(x.status, 403, p);
    assert.equal(x.data.error, 'token 的使用次数已用完');
  }
  assert.equal((await api('POST', '/v1/session/close', { token: tok.token, json: { connection: 't-ed' } })).status, 200);
  assert.equal((await api('GET', '/v1/connections', { token: tok.token })).status, 200);
  assert.equal((await limitRow(tok)).useCount, 2);
  // 远端只有正常传完的那个文件
  const ls = await api('POST', '/v1/exec', { json: { connection: 't-ed', command: `cat ${dir}/ok.txt; echo; ls ${dir}; rm -rf ${dir}` } });
  assert.equal(ls.data.stdout, 'helloworld\nok.txt\n');
});
await t('不限次的令牌也不能用预埋的续传元数据跳过 prepare 的审计写文件', async () => {
  const tok = await issueLimited('nolim-up');
  assert.equal(tok.maxUses, null);
  const dir = `${REMOTE}/nolimup-${RUN}`;
  const planted = 'n'.repeat(16);
  const planting = await execAs(
    tok.token,
    `mkdir -p ${dir} && printf '' > ${dir}/.x.txt.cfssh-part && printf '%s' '{"v":2,"fileId":"${planted}","size":5,"mtime":0,"committed":0}' > ${dir}/.x.txt.cfssh-meta`,
  );
  assert.equal(planting.data.exitCode, 0, JSON.stringify(planting.data));
  const q = new URLSearchParams({ connection: 't-ed', path: `${dir}/x.txt`, size: '5', mtime: '0', fileId: planted, offset: '0', final: 'true' });
  const r = await api('PUT', `/v1/upload?${q}`, { token: tok.token, body: 'hello' });
  assert.equal(r.status, 409, JSON.stringify(r.data));
  assert.equal(r.data.expectedOffset, 0);
  const ls = await api('POST', '/v1/exec', { json: { connection: 't-ed', command: `ls ${dir}; rm -rf ${dir}` } });
  assert.equal(ls.data.stdout, '');
});
await t('上限 1 的令牌用 cfssh 能传完一个文件（prepare 算一次，分块不算）', async () => {
  const tok = await issueLimited('lim-cli', { maxUses: 1 });
  const cfg = path.join(TMP, 'lim-cli.json');
  fs.writeFileSync(cfg, JSON.stringify({ url: U, token: tok.token }), { mode: 0o600 });
  const local = path.join(TMP, 'lim-cli.bin');
  fs.writeFileSync(local, Buffer.alloc(3 * 1024 * 1024 + 17, 7));
  const remote = `${REMOTE}/lim-cli-${RUN}.bin`;
  const up = spawnSync(PY, [CLI, '--config', cfg, 'upload', 't-ed', local, remote], { encoding: 'utf8' });
  assert.equal(up.status, 0, up.stderr);
  assert.equal((await limitRow(tok)).useCount, 1);
  const size = await api('POST', '/v1/exec', { json: { connection: 't-ed', command: `stat -c %s ${remote}; rm -f ${remote}` } });
  assert.equal(size.data.stdout.trim(), String(3 * 1024 * 1024 + 17));
  // 次数用完：再传一次在 prepare 就被拒
  const again = spawnSync(PY, [CLI, '--config', cfg, 'upload', 't-ed', local, remote], { encoding: 'utf8' });
  assert.equal(again.status, 1);
  assert.match(again.stderr, /token 的使用次数已用完/);
});
await t('并发请求不会超额：上限 3，同时发 6 个 exec，只成功 3 个', async () => {
  const tok = await issueLimited('lim-race', { maxUses: 3 });
  const rs = await Promise.all(Array.from({ length: 6 }, (_, i) => execAs(tok.token, `echo race-${i}`)));
  assert.equal(rs.filter((r) => r.status === 200).length, 3, JSON.stringify(rs.map((r) => r.status)));
  assert.ok(rs.filter((r) => r.status !== 200).every((r) => r.status === 403 && r.data.error === 'token 的使用次数已用完'));
  assert.equal((await limitRow(tok)).useCount, 3);
});
await t('MCP 次数用完返回错误文字，不执行', async () => {
  const tok = await issueLimited('lim-mcp', { maxUses: 1 });
  const ok1 = await mcpAs(tok.token, 'ssh_exec', { connection: 't-ed', command: 'echo m1' });
  assert.equal(ok1.data.result.isError, false, JSON.stringify(ok1.data));
  const no = await mcpAs(tok.token, 'ssh_exec', { connection: 't-ed', command: 'echo m2' });
  assert.equal(no.data.result.isError, true);
  assert.match(no.data.result.content[0].text, /^错误 403: token 的使用次数已用完/);
});
await t('过期的令牌 401「token 已过期」，和无效分开；延长有效期后恢复', async () => {
  const tok = await issueLimited('lim-exp', { expiresAt: Date.now() + DAY });
  assert.ok(Math.abs(tok.expiresAt - (Date.now() + DAY)) < 60_000);
  assert.equal((await execAs(tok.token, 'echo before-expiry')).status, 200);
  d1(`UPDATE api_tokens SET expires_at = ${Date.now() - 1000} WHERE id = '${tok.id}'`);
  for (const r of [await api('GET', '/v1/connections', { token: tok.token }), await api('GET', '/v1/whoami', { token: tok.token }), await execAs(tok.token, 'echo after-expiry')]) {
    assert.equal(r.status, 401);
    assert.equal(r.data.error, 'token 已过期');
  }
  const en = await api('GET', '/v1/connections', { token: tok.token, headers: { 'X-CFSSH-Lang': 'en' } });
  assert.equal(en.data.error, 'Token has expired');
  assert.equal((await api('GET', '/v1/connections', { token: 'cfs_' + 'A'.repeat(43) })).data.error, 'token 无效');
  // CLI 照常显示报错并给出提示
  const cfg = path.join(TMP, 'expired.json');
  fs.writeFileSync(cfg, JSON.stringify({ url: U, token: tok.token }), { mode: 0o600 });
  const c = spawnSync(PY, [CLI, '--config', cfg, 'list'], { encoding: 'utf8' });
  assert.equal(c.status, 1);
  assert.match(c.stderr, /token 已过期/);
  assert.match(c.stderr, /管理网页/);
  // 过期的令牌仍占着名字：撞名时提示先吊销
  const clash = await api('POST', '/v1/admin/tokens', { json: { name: tok.name } });
  assert.equal(clash.status, 409);
  assert.match(clash.data.error, /已过期.*先吊销/);
  // 延长已过期的令牌
  const ext = await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { expiresAt: Date.now() + 2 * DAY } });
  assert.equal(ext.status, 200, JSON.stringify(ext.data));
  assert.equal((await execAs(tok.token, 'echo extended')).status, 200);
  const me = await api('GET', '/v1/whoami', { token: tok.token });
  assert.ok(me.data.expiresAt > Date.now() + DAY);
  // 改回永不过期
  assert.equal((await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { expiresAt: null } })).data.expiresAt, null);
});
await t('签发和修改的校验：到期时间在过去或太远、上限越界都是 400；不能改已用次数', async () => {
  const bad = [
    { expiresAt: Date.now() - 1000 },
    { expiresAt: Date.now() + 3651 * DAY },
    { expiresAt: '2030-01-01' },
    { expiresAt: 1.5 },
    { maxUses: 0 },
    { maxUses: 1_000_001 },
    { maxUses: 2.5 },
    { maxUses: '5' },
  ];
  for (const body of bad) {
    const r = await api('POST', '/v1/admin/tokens', { json: { name: `lim-bad-${RUN}`, ...body } });
    assert.equal(r.status, 400, JSON.stringify(body) + JSON.stringify(r.data));
  }
  assert.ok(!(await api('GET', '/v1/admin/tokens')).data.some((x) => x.name === `lim-bad-${RUN}`), '失败时不留令牌');
  const tok = await issueLimited('lim-edit', { maxUses: 1, expiresAt: Date.now() + 3650 * DAY - 60_000 });
  for (const body of [...bad, { useCount: 0 }]) {
    const r = await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: body });
    assert.equal(r.status, 400, JSON.stringify(body) + JSON.stringify(r.data));
  }
  const row = await limitRow(tok);
  assert.deepEqual([row.maxUses, row.useCount], [1, 0]);
});
await t('修改上限立即生效；修改写审计；已吊销的不能改', async () => {
  const tok = await issueLimited('lim-raise', { maxUses: 1 });
  assert.equal((await execAs(tok.token, 'true')).status, 200);
  assert.equal((await execAs(tok.token, 'true')).status, 403);
  const r = await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { maxUses: 2 } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual([r.data.maxUses, r.data.useCount], [2, 1]);
  assert.equal((await execAs(tok.token, 'true')).status, 200);
  assert.equal((await execAs(tok.token, 'true')).status, 403);
  // 改成不限
  assert.equal((await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { maxUses: null } })).data.maxUses, null);
  assert.equal((await execAs(tok.token, 'true')).status, 200);
  await new Promise((res) => setTimeout(res, 300));
  const logs = (await api('GET', `/v1/admin/audit?limit=20&action=token.update&q=${encodeURIComponent(tok.name)}`)).data;
  assert.ok(logs.some((x) => x.detail.includes('次数上限 1 → 2')), JSON.stringify(logs.slice(0, 2)));
  assert.ok(logs.some((x) => x.detail.includes('次数上限 2 → 不限')));
  const created = (await api('GET', `/v1/admin/audit?limit=5&action=token.create&q=${encodeURIComponent(tok.name)}`)).data;
  assert.match(created[0].detail, /次数上限 1$/);
  assert.equal((await api('DELETE', `/v1/admin/tokens/${tok.id}`)).status, 200);
  const gone = await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { maxUses: 5 } });
  assert.equal(gone.status, 409);
});
await t('删除令牌：没吊销的 409，吊销后才能删，删了列表里就没了，记一条 token.delete；令牌调不了；再删 404', async () => {
  const tok = await issueLimited('lim-del');
  const purge = (id, opts) => api('POST', `/v1/admin/tokens/${id}/purge`, opts);
  const live = await purge(tok.id);
  assert.equal(live.status, 409, JSON.stringify(live.data));
  assert.match(live.data.error, /先吊销再删除/);
  assert.ok(await limitRow(tok), '没吊销的还在');
  assert.equal((await api('DELETE', `/v1/admin/tokens/${tok.id}`)).status, 200);
  assert.equal((await purge(tok.id, { token: client.token })).status, 403);
  assert.ok((await limitRow(tok)).revokedAt, '令牌来删被拒，记录还在');
  assert.equal((await purge('bad id!')).status, 400);
  const r = await purge(tok.id);
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual(r.data, { ok: true });
  assert.equal(await limitRow(tok), undefined, '列表里没了');
  assert.equal((await execAs(tok.token, 'true')).status, 401, '删掉的令牌照样用不了');
  const again = await purge(tok.id);
  assert.equal(again.status, 404);
  await new Promise((res) => setTimeout(res, 300));
  const logs = (await api('GET', `/v1/admin/audit?limit=5&action=token.delete&q=${encodeURIComponent(tok.prefix)}`)).data;
  assert.equal(logs[0]?.detail, `${tok.name} ${tok.prefix}…`, JSON.stringify(logs.slice(0, 2)));
  assert.equal(logs[0].outcome, 'ok');
  assert.equal(logs[0].actor, 'admin');
  const revoked = (await api('GET', `/v1/admin/audit?limit=5&action=token.revoke&q=${encodeURIComponent(tok.prefix)}`)).data;
  assert.equal(revoked.length, 1, '吊销记录还在');
});
await t('管理 token 和静态 token 不受影响：whoami 不带次数字段，列表里静态 token 是 null', async () => {
  for (const token of [admin.token, client.token]) {
    const me = await api('GET', '/v1/whoami', { token });
    assert.equal(me.status, 200);
    assert.ok(!('useCount' in me.data) && !('maxUses' in me.data) && !('expiresAt' in me.data), JSON.stringify(me.data));
  }
  const list = (await api('GET', '/v1/admin/tokens')).data;
  const secret = list.find((x) => x.source === 'secret');
  assert.deepEqual([secret.expiresAt, secret.maxUses, secret.useCount], [null, null, null]);
});
for (const tok of limitTokens) await api('DELETE', `/v1/admin/tokens/${tok.id}`);

console.log('\n审计搜索和导出');
const aq = `aq-${RUN}`;
// 时间放在两分钟前：时间范围换算成 id 边界时假定顶层记录写入时的 ts 接近当时（见 src/db.ts 的 AUDIT_TS_SLACK），
// 补写太早的 ts 会被边界漏掉
const T0 = Date.now() - 2 * 60_000;
d1(
  `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES
     (${T0}, 'aq-alice-${RUN}', 'exec', '${aq}', 'echo 100%_done', 'exit=0'),
     (${T0 + 1000}, 'aq-bob-${RUN}', 'exec', '${aq}', 'echo 100xxdone', 'timeout'),
     (${T0 + 2000}, 'aq-alice-${RUN}', 'token.create', '${aq}', 'back\\slash', 'ok'),
     (${T0 + 3000}, 'aq-alice-${RUN}', 'upload.prepare', '${aq}', '/tmp/a (1 bytes)', 'offset=0'),
     (${T0 + 4000}, 'aq-alice-${RUN}', 'upload', '${aq}', '/tmp/a (1 bytes, chunk@0)', 'error 403: 被拒绝'),
     (${T0 + 5000}, 'aq-bob-${RUN}', 'exec', '${aq}', 'sleep 100', 'started'),
     (${T0 + 6000}, 'aq-bob-${RUN}', 'shell', '${aq}', '交互式终端 80x24', 'exit=130 in=1 out=2 cmds=2'),
     (${T0 + 7000}, 'aq-bob-${RUN}', 'tokenizer', '${aq}', 'not a token action', 'ok');
   INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
     SELECT ${T0 + 6100}, actor, 'shell.cmd', connection, 'cat /etc/needle-${RUN}', 'cmd', id FROM audit WHERE connection = '${aq}' AND action = 'shell';
   INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
     SELECT ${T0 + 6200}, actor, 'shell.cmd', connection, 'ls', 'cmd', id FROM audit WHERE connection = '${aq}' AND action = 'shell';`,
);
const auditQ = async (qs) => {
  const res = await api('GET', `/v1/admin/audit?connection=${aq}&limit=100&count=1&${qs}`, { raw: true });
  const rows = await res.json();
  return { status: res.status, rows, total: res.headers.get('X-Total-Count'), details: Array.isArray(rows) ? rows.map((r) => r.detail) : rows };
};
await t('q：匹配 detail、actor；% 和 _ 当普通字符；计数按筛选算', async () => {
  let r = await auditQ(`q=${encodeURIComponent('100%_')}`);
  assert.deepEqual(r.details, ['echo 100%_done']);
  assert.equal(r.total, '1');
  r = await auditQ(`q=${encodeURIComponent('100_x')}`);
  assert.deepEqual(r.details, []);
  assert.equal(r.total, '0');
  r = await auditQ(`q=${encodeURIComponent('back\\slash')}`);
  assert.deepEqual(r.details, ['back\\slash']);
  r = await auditQ(`q=${encodeURIComponent(`bob-${RUN}`)}`);
  assert.equal(r.rows.length, 4);
  assert.equal(r.total, '4');
  // 大小写不敏感
  assert.equal((await auditQ(`q=ECHO+100`)).rows.length, 2);
  // 也匹配机器名
  assert.equal((await api('GET', `/v1/admin/audit?limit=100&q=${aq}`)).data.length, 8);
});
await t('数完时带 X-Total-Outcomes：按结果分类，被拒绝单列不算失败，非零退出不算失败', async () => {
  const res = await api('GET', `/v1/admin/audit?connection=${aq}&limit=1&count=1`, { raw: true });
  assert.equal(res.headers.get('X-Total-Count'), '8');
  assert.equal(res.headers.get('X-Total-More'), null);
  assert.equal(res.headers.get('X-Total-Outcomes'), 'success=5,failure=1,denied=1,running=1');
  // 分类也按筛选条件算
  const f = await api('GET', `/v1/admin/audit?connection=${aq}&limit=1&count=1&outcome=failure`, { raw: true });
  assert.equal(f.headers.get('X-Total-Count'), '2');
  assert.equal(f.headers.get('X-Total-Outcomes'), 'success=0,failure=1,denied=1,running=0');
  // 不带 count=1 时不给
  const n = await api('GET', `/v1/admin/audit?connection=${aq}&limit=1`, { raw: true });
  assert.equal(n.headers.get('X-Total-Outcomes'), null);
});
await t('q 搜到终端里敲过的命令时返回所属会话（带全部命令）', async () => {
  const r = await auditQ(`q=needle-${RUN}`);
  assert.equal(r.rows.length, 1);
  assert.equal(r.rows[0].action, 'shell');
  assert.equal(r.rows[0].command_count, 2);
  assert.deepEqual(r.rows[0].commands.map((c) => c.detail), [`cat /etc/needle-${RUN}`, 'ls']);
  assert.equal(r.total, '1');
});
await t('actor 精确匹配；action 精确或以点结尾的前缀', async () => {
  assert.equal((await auditQ(`actor=aq-alice-${RUN}`)).rows.length, 4);
  assert.equal((await auditQ(`actor=aq-alice`)).rows.length, 0);
  assert.deepEqual((await auditQ('action=exec')).details.sort(), ['echo 100%_done', 'echo 100xxdone', 'sleep 100']);
  assert.deepEqual((await auditQ('action=token.')).details, ['back\\slash']);
  assert.deepEqual((await auditQ('action=upload.')).rows.map((x) => x.action), ['upload', 'upload.prepare']);
  assert.deepEqual((await auditQ('action=upload')).rows.map((x) => x.action), ['upload']);
  assert.equal((await auditQ(`action=exec&actor=aq-bob-${RUN}`)).total, '2');
});
await t('actor 连同「名字/mcp」「名字(邮箱)」一起算；前缀相同的别的名字不算', async () => {
  const c = `aqa-${RUN}`;
  const me = `aq-carol-${RUN}`;
  d1(
    `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES
       (${T0}, '${me}', 'exec', '${c}', 'a', 'exit=0'),
       (${T0}, '${me}/mcp', 'exec', '${c}', 'b', 'exit=0'),
       (${T0}, '${me}(c@example.com)', 'exec', '${c}', 'c', 'exit=0'),
       (${T0}, '${me}(c@example.com)/mcp', 'exec', '${c}', 'd', 'exit=0'),
       (${T0}, '${me}x', 'exec', '${c}', 'e', 'exit=0'),
       (${T0}, '${me}-2', 'exec', '${c}', 'f', 'exit=0'),
       (${T0}, '${me}/mcpx', 'exec', '${c}', 'g', 'exit=0');`,
  );
  const q = async (actor) => {
    const res = await api('GET', `/v1/admin/audit?connection=${c}&limit=100&count=1&actor=${encodeURIComponent(actor)}`, { raw: true });
    const rows = await res.json();
    return { details: rows.map((r) => r.detail).sort(), total: res.headers.get('X-Total-Count') };
  };
  let r = await q(me);
  assert.deepEqual(r.details, ['a', 'b', 'c', 'd']);
  assert.equal(r.total, '4');
  r = await q(`${me}/mcp`);
  assert.deepEqual(r.details, ['b']);
});
await t('from / to 含两端；outcome 分成功、失败、进行中（退出码不算失败）', async () => {
  assert.equal((await auditQ(`from=${T0 + 1000}&to=${T0 + 3000}`)).rows.length, 3);
  assert.equal((await auditQ(`from=${T0 + 6000}`)).total, '2');
  assert.equal((await auditQ(`to=${T0}`)).rows.length, 1);
  assert.deepEqual((await auditQ('outcome=running')).details, ['sleep 100']);
  assert.deepEqual((await auditQ('outcome=failure')).rows.map((x) => x.outcome).sort(), ['error 403: 被拒绝', 'timeout']);
  assert.equal((await auditQ('outcome=success')).total, '5');
});
await t('筛选参数校验：q 超长、action 非法、from 晚于 to、outcome 不认识、after 不带 parent 都是 400', async () => {
  for (const qs of [`q=${'x'.repeat(201)}`, 'action=a%20b', `from=${T0 + 1}&to=${T0}`, 'outcome=ok', 'after=5', 'from=-1']) {
    const r = await api('GET', `/v1/admin/audit?${qs}`);
    assert.equal(r.status, 400, `${qs} ${JSON.stringify(r.data)}`);
  }
  assert.equal((await api('GET', `/v1/admin/audit?q=${'x'.repeat(200)}`)).status, 200);
  assert.equal((await api('GET', `/v1/admin/audit?q=x`, { token: client.token })).status, 403);
});
await t('parent 加 after 分页取完终端命令', async () => {
  const shellId = (await auditQ('action=shell')).rows[0].id;
  const p1 = await api('GET', `/v1/admin/audit?parent=${shellId}&limit=1`);
  assert.deepEqual(p1.data.map((x) => x.detail), [`cat /etc/needle-${RUN}`]);
  const p2 = await api('GET', `/v1/admin/audit?parent=${shellId}&limit=1&after=${p1.data[0].id}`);
  assert.deepEqual(p2.data.map((x) => x.detail), ['ls']);
  const p3 = await api('GET', `/v1/admin/audit?parent=${shellId}&limit=1&after=${p2.data[0].id}`);
  assert.deepEqual(p3.data, []);
});
await t('导出登记：先写 audit.export（started，detail 是筛选条件），结束后补行数，只能结束一次', async () => {
  const st = await api('POST', '/v1/admin/audit/export', { json: { format: 'csv', q: '100%', actor: 'x"y', action: 'token.', from: T0, outcome: 'failure', connection: aq } });
  assert.equal(st.status, 201, JSON.stringify(st.data));
  assert.equal(st.data.before, st.data.id);
  let row = (await api('GET', `/v1/admin/audit?limit=5&action=audit.export`)).data.find((x) => x.id === st.data.id);
  assert.equal(row.outcome, 'started');
  assert.equal(row.actor, 'admin');
  assert.equal(row.detail, `csv q="100%" connection="${aq}" actor="x\\"y" action="token." from=${new Date(T0).toISOString()} outcome=failure`);
  const fin = await api('POST', '/v1/admin/audit/export/finish', { json: { id: st.data.id, rows: 42, status: 'truncated' } });
  assert.equal(fin.status, 200, JSON.stringify(fin.data));
  row = (await api('GET', `/v1/admin/audit?limit=5&action=audit.export`)).data.find((x) => x.id === st.data.id);
  assert.equal(row.outcome, 'rows=42 truncated');
  assert.ok(row.duration_ms >= 0);
  assert.equal((await api('POST', '/v1/admin/audit/export/finish', { json: { id: st.data.id, rows: 1, status: 'done' } })).status, 404);
  // 取消、失败
  const c = await api('POST', '/v1/admin/audit/export', { json: { format: 'jsonl' } });
  assert.equal((await api('POST', '/v1/admin/audit/export/finish', { json: { id: c.data.id, rows: 7, status: 'cancelled' } })).status, 200);
  const f = await api('POST', '/v1/admin/audit/export', { json: { format: 'jsonl' } });
  assert.equal((await api('POST', '/v1/admin/audit/export/finish', { json: { id: f.data.id, rows: 3, status: 'failed' } })).status, 200);
  const rows = (await api('GET', `/v1/admin/audit?limit=10&action=audit.`)).data;
  assert.equal(rows.find((x) => x.id === c.data.id).outcome, 'cancelled rows=7');
  assert.equal(rows.find((x) => x.id === c.data.id).detail, 'jsonl');
  assert.equal(rows.find((x) => x.id === f.data.id).outcome, 'error: 导出中断（已导出 3 行）');
  // 校验
  for (const body of [{ format: 'xlsx' }, { format: 'csv', outcome: 'ok' }, { format: 'csv', q: 'x'.repeat(201) }]) {
    assert.equal((await api('POST', '/v1/admin/audit/export', { json: body })).status, 400, JSON.stringify(body));
  }
  for (const body of [{ id: c.data.id, rows: 1, status: 'nope' }, { id: 0, rows: 1, status: 'done' }, { id: c.data.id, rows: -1, status: 'done' }]) {
    assert.equal((await api('POST', '/v1/admin/audit/export/finish', { json: body })).status, 400, JSON.stringify(body));
  }
  // 不是导出记录的 id 改不了
  const other = (await auditQ('action=exec')).rows[0].id;
  assert.equal((await api('POST', '/v1/admin/audit/export/finish', { json: { id: other, rows: 1, status: 'done' } })).status, 404);
  // 令牌不能导出
  assert.equal((await api('POST', '/v1/admin/audit/export', { token: client.token, json: { format: 'csv' } })).status, 403);
});
d1(`DELETE FROM audit WHERE connection = '${aq}'`);

console.log('\n任务');
const runToks = [];
const runTok = async (name, body = {}) => {
  const r = await api('POST', '/v1/admin/tokens', { json: { name: `${name}-${RUN}`, ...body } });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  runToks.push(r.data);
  return r.data;
};
const openRunAs = (token, connection, purpose) => api('POST', '/v1/runs', { token, json: { connection, purpose } });
const runRow = async (id) => (await api('GET', `/v1/admin/audit?limit=100&action=run`)).data.find((x) => x.id === id);
const mcpJson = (r) => JSON.parse(r.data.result.content[0].text);
await t('开任务、挂步骤、结束：步骤不出现在顶层，任务行带汇总和命令；开、结束不占次数，每一步照常计次', async () => {
  const tok = await runTok('run-a', { maxUses: 10 });
  const st = await openRunAs(tok.token, 't-pw', '  升级\n  nginx\t到 1.27 ');
  assert.equal(st.status, 201, JSON.stringify(st.data));
  assert.deepEqual([st.data.idleTimeoutMs, st.data.maxDurationMs, st.data.maxSteps], [15 * 60_000, 4 * 3_600_000, 500]);
  const run = st.data.run;
  const ex = (command, connection = 't-pw', token = tok.token) => api('POST', '/v1/exec', { token, json: { connection, command, run } });
  assert.equal((await ex('echo step-one')).data.stdout, 'step-one\n');
  assert.equal((await ex('exit 3')).data.exitCode, 3);
  assert.equal((await ex('rm -f /tmp/nothing')).status, 403, '黑名单拦下也挂在任务里');
  // 换机器 409，别的身份 404；这两次都不挂进任务、不占次数
  const other = await ex('echo no', 't-ed');
  assert.equal(other.status, 409);
  assert.equal(other.data.error, '任务是在 t-pw 上开的，不能用在 t-ed 上');
  const stranger = await ex('echo no', 't-pw', client.token);
  assert.equal(stranger.status, 404);
  assert.equal(stranger.data.error, '任务不存在，或者不是这个身份开的');
  assert.equal((await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-pw', command: 'echo x', run: 'abc' } })).status, 400);

  let row = await runRow(run);
  assert.equal(row.outcome, 'started');
  assert.equal(row.detail, '升级 nginx 到 1.27');
  assert.equal(row.actor, `run-a-${RUN}`);
  assert.deepEqual(row.run.steps, 3);
  assert.deepEqual(row.commands.map((c) => [c.action, c.detail]), [
    ['exec', 'echo step-one'],
    ['exec', 'exit 3'],
    ['exec', 'rm -f /tmp/nothing'],
  ]);

  const end = await api('POST', '/v1/runs/end', { token: tok.token, json: { run } });
  assert.equal(end.status, 200, JSON.stringify(end.data));
  assert.deepEqual(
    [end.data.run, end.data.steps, end.data.failed, end.data.denied, end.data.nonZeroExit, end.data.reason],
    [run, 3, 0, 1, 1, 'end'],
    '非零退出不算失败，单独数',
  );
  assert.ok(end.data.durationMs >= 0);
  // 再结束一次原样返回，别人结束不了
  assert.deepEqual((await api('POST', '/v1/runs/end', { token: tok.token, json: { run } })).data, end.data);
  assert.equal((await api('POST', '/v1/runs/end', { token: client.token, json: { run } })).status, 404);
  assert.equal((await api('POST', '/v1/runs/end', { token: tok.token, json: { run: 0 } })).status, 400);
  const after = await ex('echo late');
  assert.equal(after.status, 409);
  assert.equal(after.data.error, '任务已经结束，请重新开一个');

  row = await runRow(run);
  assert.equal(row.outcome, 'steps=3 failed=0 denied=1 nonzero=1');
  assert.deepEqual([row.run.steps, row.run.failed, row.run.denied, row.run.nonzero], [3, 0, 1, 1]);
  assert.equal((await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === tok.id).useCount, 3);
  // 步骤不出现在顶层：这个身份的顶层只有任务和两次被拒的尝试
  const top = (await api('GET', `/v1/admin/audit?limit=100&actor=run-a-${RUN}`)).data;
  assert.deepEqual(top.map((x) => [x.action, x.connection]).sort(), [
    ['exec', 't-ed'],
    ['exec', 't-pw'],
    ['run', 't-pw'],
  ]);
  assert.match(top.find((x) => x.connection === 't-ed').outcome, /^error 409: /);
  // 子记录按 parent 能取全
  assert.deepEqual((await api('GET', `/v1/admin/audit?parent=${run}&limit=100`)).data.map((x) => x.detail), ['echo step-one', 'exit 3', 'rm -f /tmp/nothing']);
});
await t('筛选：关键字、动作、失败都能找到里面有一步符合的任务；只被拒绝的任务算被拒绝', async () => {
  const tok = await runTok('run-f');
  const who = `run-f-${RUN}`;
  const q = async (qs) => {
    const res = await api('GET', `/v1/admin/audit?limit=100&count=1&actor=${who}&${qs}`, { raw: true });
    const rows = await res.json();
    return { ids: rows.map((x) => x.id), total: res.headers.get('X-Total-Count'), outcomes: res.headers.get('X-Total-Outcomes') };
  };
  const a = (await openRunAs(tok.token, 't-pw', '只被拒绝')).data.run;
  assert.equal((await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-pw', command: `rm needle-${RUN}`, run: a } })).status, 403);
  await api('POST', '/v1/runs/end', { token: tok.token, json: { run: a } });
  const b = (await openRunAs(tok.token, 't-ed', '全部成功')).data.run;
  assert.equal((await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-ed', command: 'echo fine', run: b } })).data.exitCode, 0);
  await api('POST', '/v1/runs/end', { token: tok.token, json: { run: b } });
  const c = (await openRunAs(tok.token, 't-ed', '还没结束')).data.run;

  assert.deepEqual((await q(`q=needle-${RUN}`)).ids, [a]);
  assert.deepEqual((await q('action=exec')).ids, [b, a]);
  assert.deepEqual((await q('action=run')).ids, [c, b, a]);
  assert.deepEqual((await q('outcome=failure')).ids, [a]);
  assert.deepEqual((await q('outcome=running')).ids, [c]);
  const all = await q('');
  assert.equal(all.total, '3');
  assert.equal(all.outcomes, 'success=1,failure=0,denied=1,running=1');
  await api('POST', '/v1/runs/end', { token: tok.token, json: { run: c } });
});
await t('开任务的检查：机器不存在 404、令牌范围外 403、次数用完 403；开新任务时收尾这台机器上过期的任务', async () => {
  const scoped = await runTok('run-s', { connections: ['t-ed'] });
  assert.equal((await openRunAs(scoped.token, 'nope-machine', 'x')).status, 403);
  assert.equal((await openRunAs(scoped.token, 't-pw', 'x')).status, 403);
  assert.equal((await openRunAs(admin.token, `nope-${RUN}`, 'x')).status, 404);
  const one = await runTok('run-1', { maxUses: 1 });
  assert.equal((await execAs(one.token, 'echo only')).data.stdout, 'only\n');
  const ex = await openRunAs(one.token, 't-ed', 'x');
  assert.equal(ex.status, 403);
  assert.match(ex.data.error, /次数/);
  // 25 分钟前开的、最后一步在 20 分钟前：已经空闲超时
  const who = `run-s-${RUN}`;
  const ts = Date.now() - 25 * 60_000;
  d1(
    `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES (${ts}, '${who}', 'run', 't-ed', 'old', 'started');
     INSERT INTO audit (ts, actor, action, connection, detail, outcome, duration_ms, parent_id)
       SELECT ${ts + 5 * 60_000}, actor, 'exec', connection, 'echo old', 'exit=0', 1500, id FROM audit WHERE actor = '${who}' AND action = 'run' AND ts = ${ts};`,
  );
  const old = d1(`SELECT id FROM audit WHERE actor = '${who}' AND action = 'run' AND ts = ${ts}`)[0].id;
  // 令牌的签发时间挪到这个任务之前：比令牌还早开的任务不认（见本用例最后）
  d1(`UPDATE api_tokens SET created_at = ${ts - 60_000} WHERE name = '${who}'`);
  const late = await api('POST', '/v1/exec', { token: scoped.token, json: { connection: 't-ed', command: 'echo x', run: old } });
  assert.equal(late.status, 409);
  assert.equal(late.data.error, '任务空闲超过 15 分钟，已经结束，请重新开一个');
  assert.equal((await openRunAs(scoped.token, 't-ed', 'new')).status, 201);
  const [o] = d1(`SELECT outcome, duration_ms FROM audit WHERE id = ${old}`);
  assert.deepEqual([o.outcome, o.duration_ms], ['steps=1 failed=0 denied=0 nonzero=0 idle', 5 * 60_000 + 1500]);
  // 比令牌签发得还早的任务：是吊销前同名令牌开的，当它不存在
  d1(`INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES (${ts - 120_000}, '${who}', 'run', 't-ed', 'older', 'started')`);
  const older = d1(`SELECT id FROM audit WHERE actor = '${who}' AND action = 'run' AND ts = ${ts - 120_000}`)[0].id;
  const stale = await api('POST', '/v1/exec', { token: scoped.token, json: { connection: 't-ed', command: 'echo x', run: older } });
  assert.equal(stale.status, 404, JSON.stringify(stale.data));
});
await t('列审计时收尾过了总时长的任务；结束时按到期原因记', async () => {
  const who = `run-x-${RUN}`;
  const ts = Date.now() - 5 * 3_600_000;
  d1(
    `INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES (${ts}, '${who}', 'run', 't-ed', 'long', 'started');
     INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id)
       SELECT ${Date.now() - 60_000}, actor, 'exec', connection, 'echo busy', 'exit=1', id FROM audit WHERE actor = '${who}' AND action = 'run';`,
  );
  const rows = (await api('GET', `/v1/admin/audit?limit=10&actor=${who}`)).data;
  assert.equal(rows.length, 1);
  assert.deepEqual([rows[0].outcome, rows[0].duration_ms], ['steps=1 failed=0 denied=0 nonzero=1 expired', 4 * 3_600_000]);
  assert.equal(d1(`SELECT outcome FROM audit WHERE id = ${rows[0].id}`)[0].outcome, 'steps=1 failed=0 denied=0 nonzero=1 expired');
});
await t('MCP：ssh_run_start / ssh_run_end，runId 挂 ssh_exec、ssh_write_file、ssh_read_file；和同名令牌的普通调用不是一个身份', async () => {
  const tok = await runTok('run-m', { maxUses: 10 });
  const st = await mcpAs(tok.token, 'ssh_run_start', { connection: 't-ed', purpose: 'mcp 任务' });
  assert.equal(st.data.result.isError, false, JSON.stringify(st.data));
  const runId = mcpJson(st).runId;
  const f = `${REMOTE}/run-mcp.txt`;
  assert.equal(mcpJson(await mcpAs(tok.token, 'ssh_exec', { connection: 't-ed', command: 'echo m1', runId })).stdout, 'm1\n');
  assert.equal((await mcpAs(tok.token, 'ssh_write_file', { connection: 't-ed', path: f, content: 'mcp-run', runId })).data.result.isError, false);
  assert.equal((await mcpAs(tok.token, 'ssh_read_file', { connection: 't-ed', path: f, runId })).data.result.content[0].text, 'mcp-run');
  const plain = await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-ed', command: 'echo no', run: runId } });
  assert.equal(plain.status, 404, '普通调用和 MCP 调用是两个身份');
  const bad = await mcpAs(tok.token, 'ssh_exec', { connection: 't-pw', command: 'echo no', runId });
  assert.equal(bad.data.result.isError, true);
  assert.match(bad.data.result.content[0].text, /t-ed 上开的/);
  const end = mcpJson(await mcpAs(tok.token, 'ssh_run_end', { runId }));
  assert.equal(end.runId, runId);
  assert.equal(end.reason, 'end');
  assert.equal(end.failed, 0);
  const row = await runRow(runId);
  assert.equal(row.actor, `run-m-${RUN}/mcp`);
  assert.equal(row.run.steps, end.steps);
  assert.ok(end.steps >= 3, JSON.stringify(row.commands.map((c) => c.action)));
  assert.deepEqual(row.commands[0].detail, 'echo m1');
  const tools = (await api('POST', '/mcp', { token: tok.token, json: { jsonrpc: '2.0', id: 1, method: 'tools/list' } })).data.result.tools;
  assert.ok(tools.some((x) => x.name === 'ssh_run_start') && tools.some((x) => x.name === 'ssh_run_end'));
});
await t('MCP 任务统计：非零退出计 nonZeroExit 不计 failed；被拒绝计 denied；超时、认证失败计 failed；审计照常记退出码、不算失败', async () => {
  const tok = await runTok('run-exit', { maxUses: 20 });
  const call = (name, args) => mcpAs(tok.token, name, args);
  const open = async (connection) => mcpJson(await call('ssh_run_start', { connection, purpose: '退出码' })).runId;
  const exec = (connection, runId, command, extra = {}) => call('ssh_exec', { connection, command, runId, ...extra });

  // 命令都跑完了：退出码 0、1、2
  const ok = await open('t-pw');
  for (const [command, code] of [
    ['true', 0],
    ['grep x /dev/null', 1],
    ['ls /cfssh-no-such-path', 2],
  ]) {
    const r = await exec('t-pw', ok, command);
    assert.equal(r.data.result.isError, false, `${command} ${JSON.stringify(r.data)}`);
    assert.equal(mcpJson(r).exitCode, code, command);
  }
  let end = mcpJson(await call('ssh_run_end', { runId: ok }));
  assert.deepEqual([end.steps, end.failed, end.denied, end.nonZeroExit], [3, 0, 0, 2], JSON.stringify(end));
  let row = await runRow(ok);
  assert.equal(row.outcome, 'steps=3 failed=0 denied=0 nonzero=2');
  assert.deepEqual(row.commands.map((c) => c.outcome), ['exit=0', 'exit=1', 'exit=2'], '审计照常记退出码');
  const mine = (qs) => api('GET', `/v1/admin/audit?limit=100&actor=${encodeURIComponent(`run-exit-${RUN}/mcp`)}&${qs}`);
  assert.deepEqual((await mine('outcome=success')).data.map((x) => x.id), [ok], '只有非零退出的任务算成功');
  assert.deepEqual((await mine('outcome=failure')).data, []);

  // 被名单拒绝、超时
  const bad = await open('t-pw');
  const denied = await exec('t-pw', bad, 'rm -f /tmp/nothing');
  assert.equal(denied.data.result.isError, true);
  assert.match(denied.data.result.content[0].text, /^错误 403: /);
  const slow = await exec('t-pw', bad, 'echo partial; sleep 60', { timeoutMs: 1000 });
  assert.equal(slow.data.result.isError, true);
  assert.deepEqual([mcpJson(slow).exitCode, mcpJson(slow).stdout], [null, 'partial\n']);
  end = mcpJson(await call('ssh_run_end', { runId: bad }));
  assert.deepEqual([end.steps, end.failed, end.denied, end.nonZeroExit], [2, 1, 1, 0], JSON.stringify(end));
  assert.deepEqual((await mine('outcome=failure')).data.map((x) => x.id), [bad]);

  // 认证失败
  const auth = await open('t-badpw');
  const af = await exec('t-badpw', auth, 'true');
  assert.equal(af.data.result.isError, true);
  assert.match(af.data.result.content[0].text, /认证失败/);
  end = mcpJson(await call('ssh_run_end', { runId: auth }));
  assert.deepEqual([end.steps, end.failed, end.denied, end.nonZeroExit], [1, 1, 0, 0], JSON.stringify(end));
});
await t('CLI：run start / --run 上传、执行、下载 / run end；上传完成那条挂上但不算一步', async () => {
  const st = cli(['run', 'start', 't-pw', 'CLI', '任务']);
  assert.equal(st.code, 0, st.stderr);
  const run = JSON.parse(st.stdout).run;
  const f = path.join(TMP, 'run-up.txt');
  fs.writeFileSync(f, 'run-upload\n');
  const up = cli(['upload', '--run', String(run), 't-pw', f, `${REMOTE}/run-up.txt`]);
  assert.equal(up.code, 0, up.stderr);
  assert.equal(JSON.parse(cli(['exec', '--json', '--run', String(run), 't-pw', `cat ${REMOTE}/run-up.txt`]).stdout).stdout, 'run-upload\n');
  const dst = path.join(TMP, 'run-down.txt');
  const down = cli(['download', '--run', String(run), 't-pw', `${REMOTE}/run-up.txt`, dst]);
  assert.equal(down.code, 0, down.stderr);
  assert.equal(fs.readFileSync(dst, 'utf8'), 'run-upload\n');
  const wrong = cli(['exec', '--run', String(run), 't-ed', 'echo no']);
  assert.equal(wrong.code, 1);
  assert.match(wrong.stderr, /t-pw 上开的/);
  assert.match(cli(['exec', '--run', 'x', 't-pw', 'echo no']).stderr, /任务 id 必须是/);
  const end = cli(['run', 'end', String(run)]);
  assert.equal(end.code, 0, end.stderr);
  const sum = JSON.parse(end.stdout);
  const row = await runRow(run);
  assert.equal(row.detail, 'CLI 任务');
  const acts = row.commands.map((c) => c.action);
  assert.ok(acts.includes('upload.prepare') && acts.includes('upload') && acts.includes('exec') && acts.includes('download'), acts.join());
  assert.equal(sum.steps, acts.filter((a) => a !== 'upload').length, acts.join());
  assert.deepEqual([sum.failed, sum.denied], [0, 0]);
});
await t('任务的输出：管理身份按步直接取，不记审计；只认挂在这个任务下面的命令，单独执行的命令取不到', async () => {
  const cur = (await api('GET', '/v1/admin/settings')).data;
  if (!cur.archiveBucket) {
    console.log('  - 没配 ARCHIVE 存储桶，跳过');
    return;
  }
  const ok = (r) => assert.equal(r.status, 200, JSON.stringify(r.data));
  ok(await api('PATCH', '/v1/admin/settings', { json: { execOutput: true } }));
  try {
    const tok = await runTok('run-o');
    // 输出在命令返回之后才存，等标记写上
    const waitSaved = async (qs) => {
      let rows = [];
      for (let i = 0; i < 100; i++) {
        rows = (await api('GET', `/v1/admin/audit?${qs}`)).data;
        if (rows.every((k) => k.exec_output)) break;
        await new Promise((r) => setTimeout(r, 100));
      }
      return rows;
    };
    const runIn = async (purpose, commands) => {
      const run = (await openRunAs(tok.token, 't-pw', purpose)).data.run;
      for (const command of commands) ok(await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-pw', command, run } }));
      await api('POST', '/v1/runs/end', { token: tok.token, json: { run } });
      return { run, kids: await waitSaved(`parent=${run}&limit=10`) };
    };
    const a = await runIn('看输出', [`echo out-${RUN}; echo err-${RUN} >&2`, 'true']);
    assert.deepEqual(a.kids.map((k) => k.exec_output), ['saved', 'empty']);
    const step = (run, id, opts) => api('GET', `/v1/admin/audit/run-output?${new URLSearchParams({ run, id })}`, opts);
    const top = async () => (await api('GET', '/v1/admin/audit?limit=1')).data[0]?.id ?? 0;
    const before = await top();

    assert.equal((await step(a.run, a.kids[0].id, { token: tok.token })).status, 403, '令牌不能看');
    for (let i = 0; i < 2; i++) {
      const s = await step(a.run, a.kids[0].id);
      ok(s);
      assert.deepEqual([s.data.stdout.text, s.data.stderr.text, s.data.exitCode], [`out-${RUN}\n`, `err-${RUN}\n`, 0]);
    }
    assert.equal(await top(), before, '取任务的输出不记审计');

    // 没存输出的步骤、别的任务的步骤、对不上的任务 id：404；参数不对 400
    assert.equal((await step(a.run, a.kids[1].id)).status, 404);
    const b = await runIn('别的任务', [`echo other-${RUN}`]);
    assert.equal((await step(a.run, b.kids[0].id)).status, 404);
    ok(await step(b.run, b.kids[0].id));
    assert.equal((await step(a.kids[0].id, a.kids[0].id)).status, 404);
    assert.equal((await api('GET', `/v1/admin/audit/run-output?run=x&id=${a.kids[0].id}`)).status, 400);
    // 单独执行的命令只能走 exec-output（每看一次记一条），不能借这个接口不记审计地看
    ok(await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-pw', command: `echo solo-${RUN}` } }));
    const [solo] = await waitSaved(`q=${encodeURIComponent(`solo-${RUN}`)}&action=exec&limit=1`);
    assert.equal(solo.exec_output, 'saved');
    assert.equal((await step(solo.id, solo.id)).status, 404);
    assert.equal((await step(a.run, solo.id)).status, 404);
  } finally {
    await api('PATCH', '/v1/admin/settings', { json: { execOutput: cur.execOutput } });
  }
});
console.log('\n后台命令');
const startJob = (token, json) => api('POST', '/v1/jobs', { token, json: { connection: 't-pw', ...json } });
const pollJob = (token, json) => api('POST', '/v1/jobs/poll', { token, json: { connection: 't-pw', ...json } });
const stopJob = (token, json) => api('POST', '/v1/jobs/stop', { token, json: { connection: 't-pw', ...json } });
/** 一直取到命令结束、输出取完，返回拼起来的输出和最后一次的结果 */
const drainJob = async (token, job, connection = 't-pw') => {
  let so = 0;
  let se = 0;
  let stdout = '';
  let stderr = '';
  let skipped = 0;
  for (let i = 0; i < 200; i++) {
    const r = await pollJob(token, { connection, job, stdoutOffset: so, stderrOffset: se, waitMs: 5000 });
    assert.equal(r.status, 200, JSON.stringify(r.data));
    stdout += r.data.stdout;
    stderr += r.data.stderr;
    skipped += r.data.stdoutSkipped + r.data.stderrSkipped;
    so = r.data.stdoutOffset;
    se = r.data.stderrOffset;
    if (r.data.state !== 'running' && !r.data.more) return { last: r.data, stdout, stderr, skipped };
  }
  assert.fail('后台命令一直没结束');
};
/** 远端还有没有这条命令的进程（命令里带一个不会撞车的数字） */
const remoteHas = async (pattern) => {
  const r = await api('POST', '/v1/exec', { json: { connection: 't-pw', command: `ps -eo args | grep -c '${pattern}' || true` } });
  return Number(r.data.stdout.trim());
};
await t('开后台命令马上返回 id；按偏移一段段取输出，等到有新输出才返回；结束后有退出码；审计和 exec 一样，结果在结束时补上；只开那一下计次', async () => {
  const tok = await runTok('job-a', { maxUses: 5 });
  const cmd = `for i in 1 2 3; do echo job-$i; sleep 1; done; echo oops >&2; exit 4`;
  const t0 = Date.now();
  const st = await startJob(tok.token, { command: cmd });
  assert.equal(st.status, 201, JSON.stringify(st.data));
  assert.ok(Date.now() - t0 < 2500, '不等命令跑完');
  assert.match(st.data.job, /^[0-9a-f]{24}$/);
  assert.equal(st.data.timeoutMs, 30 * 60_000);
  const job = st.data.job;
  // 开着的时候审计是 started
  let [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent('job-$i')}`)).data;
  assert.deepEqual([row.actor, row.detail, row.outcome], [`job-a-${RUN}`, cmd, 'started']);
  // 第一段马上有；没有新输出时等到有了再返回
  const p1 = await pollJob(tok.token, { job, waitMs: 5000 });
  assert.equal(p1.status, 200, JSON.stringify(p1.data));
  assert.equal(p1.data.state, 'running');
  assert.ok(p1.data.stdout.startsWith('job-1\n'), JSON.stringify(p1.data));
  const t1 = Date.now();
  const p2 = await pollJob(tok.token, { job, stdoutOffset: p1.data.stdoutOffset, waitMs: 5000 });
  assert.ok(Date.now() - t1 > 300, '没有新输出时等着');
  assert.match(p2.data.stdout, /^job-\d\n/);
  // 从头取到结束（结束后结果还留着，从 0 开始取得到全部）
  const d = await drainJob(tok.token, job);
  assert.equal(d.stdout, 'job-1\njob-2\njob-3\n');
  assert.ok(d.stdout.startsWith(p1.data.stdout + p2.data.stdout));
  assert.equal(d.stderr, 'oops\n');
  assert.deepEqual([d.last.state, d.last.exitCode, d.last.stdoutTotal, d.last.stderrTotal, d.skipped], ['exited', 4, 18, 5, 0]);
  assert.ok(d.last.durationMs >= 3000, String(d.last.durationMs));
  // 从头再取一遍照样能取（结束后结果留 10 分钟）
  const again = await pollJob(tok.token, { job });
  assert.deepEqual([again.data.stdout, again.data.stderr, again.data.more], ['job-1\njob-2\njob-3\n', 'oops\n', false]);
  [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent('job-$i')}`)).data;
  for (let i = 0; i < 50 && row.outcome === 'started'; i++) {
    await new Promise((r) => setTimeout(r, 100));
    [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent('job-$i')}`)).data;
  }
  assert.equal(row.outcome, 'exit=4');
  assert.ok(row.duration_ms >= 3000, String(row.duration_ms));
  // 开命令算一次，取输出不算
  assert.equal((await api('GET', '/v1/admin/tokens')).data.find((x) => x.id === tok.id).useCount, 1);
});
await t('后台命令：别的身份取不到、停不了（404）；参数不对 400；机器名单、令牌范围照查，被拒的记失败审计', async () => {
  const tok = await runTok('job-b');
  const st = await startJob(tok.token, { command: 'sleep 4321; echo never' });
  assert.equal(st.status, 201, JSON.stringify(st.data));
  const job = st.data.job;
  try {
    assert.equal((await pollJob(client.token, { job })).status, 404);
    assert.equal((await stopJob(client.token, { job })).status, 404);
    assert.equal((await pollJob(undefined, { job })).status, 404, '管理身份也不行：只认开命令的身份');
    assert.equal((await pollJob(tok.token, { job, connection: 't-ed' })).status, 404, '换了机器找不到');
    assert.equal((await pollJob(tok.token, { job: 'abc' })).status, 400);
    assert.equal((await pollJob(tok.token, { job, waitMs: 25_001 })).status, 400);
    assert.equal((await pollJob(tok.token, { job, stdoutOffset: -1 })).status, 400);
    assert.equal((await startJob(tok.token, { command: 'true', timeoutMs: 4 * 3_600_000 + 1 })).status, 400);
  } finally {
    await stopJob(tok.token, { job });
  }
  const wl = await startJob(tok.token, { connection: 't-wl', command: `rm -f /tmp/job-wl-${RUN}` });
  assert.equal(wl.status, 403, JSON.stringify(wl.data));
  const [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent(`job-wl-${RUN}`)}`)).data;
  assert.match(row.outcome, /^error 403: /);
  const narrow = await runTok('job-c', { connections: ['t-ed'] });
  assert.equal((await startJob(narrow.token, { command: 'echo no' })).status, 403);
});
await t('停掉后台命令：远端进程真的没了，审计记 stopped；再停一次原样返回；超时也一样杀掉进程（exec 的超时同样）', async () => {
  const tok = await runTok('job-s');
  const st = await startJob(tok.token, { command: 'echo before; sleep 4322; echo never' });
  const job = st.data.job;
  await pollJob(tok.token, { job, waitMs: 3000 });
  // sh 和 sleep 两个进程的命令行里都有它
  assert.ok((await remoteHas('[s]leep 4322')) >= 1);
  const stop = await stopJob(tok.token, { job });
  assert.equal(stop.status, 200, JSON.stringify(stop.data));
  assert.deepEqual([stop.data.state, stop.data.stopped, stop.data.exitCode], ['stopped', true, null]);
  assert.ok(stop.data.durationMs < 4000, `停得快：${stop.data.durationMs}ms`);
  assert.equal(await remoteHas('[s]leep 4322'), 0, '远端进程被杀掉了');
  const again = await stopJob(tok.token, { job });
  assert.deepEqual([again.data.state, again.data.stopped], ['stopped', false]);
  assert.equal((await pollJob(tok.token, { job })).data.stdout, 'before\n');
  const [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent('sleep 4322')}`)).data;
  assert.equal(row.outcome, 'stopped');
  // 后台命令超时：杀掉进程，结果 timeout
  const to = await startJob(tok.token, { command: 'sleep 4323', timeoutMs: 1000 });
  const d = await drainJob(tok.token, to.data.job);
  assert.equal(d.last.state, 'timeout');
  assert.equal(await remoteHas('[s]leep 4323'), 0);
  // exec 超时同样杀掉（不分配 PTY 时 stdin 一开始就关了，以前 KILL 发不出去）
  const ex = await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-pw', command: 'sleep 4324', timeoutMs: 1000 } });
  assert.equal(ex.data.timedOut, true);
  assert.equal(await remoteHas('[s]leep 4324'), 0);
});
await t('后台命令输出很多：每路只留最近 1 MiB，一次最多取 128 KiB，跳过的字节数和取到的加起来等于总数；一台机器最多同时 4 条', async () => {
  const tok = await runTok('job-l');
  const st = await startJob(tok.token, { command: "head -c 3000000 /dev/zero | tr '\\0' a" });
  const d = await drainJob(tok.token, st.data.job);
  assert.equal(d.last.stdoutTotal, 3_000_000);
  assert.ok(d.skipped > 0 && d.skipped < 3_000_000 - 1024 * 1024 + 1, String(d.skipped));
  assert.equal(d.stdout.length + d.skipped, 3_000_000);
  assert.ok(/^a+$/.test(d.stdout));
  const one = await pollJob(tok.token, { job: st.data.job });
  assert.equal(one.data.stdout.length, 128 * 1024);
  assert.equal(one.data.more, true);
  const jobs = [];
  try {
    for (let i = 0; i < 4; i++) {
      const r = await startJob(tok.token, { command: 'sleep 4325' });
      assert.equal(r.status, 201, JSON.stringify(r.data));
      jobs.push(r.data.job);
    }
    const fifth = await startJob(tok.token, { command: 'sleep 4325' });
    assert.equal(fifth.status, 429, JSON.stringify(fifth.data));
    assert.match(fifth.data.error, /已经有 4 条后台命令在跑/);
    // 同时 exec 照常能用
    assert.equal((await api('POST', '/v1/exec', { token: tok.token, json: { connection: 't-pw', command: 'echo still' } })).data.stdout, 'still\n');
  } finally {
    for (const job of jobs) await stopJob(tok.token, { job });
  }
  assert.equal(await remoteHas('[s]leep 4325'), 0);
});
await t('后台命令挂进任务；输出按设置留存；MCP 的 ssh_job_start / ssh_job_poll / ssh_job_stop 和 HTTP 不是一个身份', async () => {
  const tok = await runTok('job-r');
  const cur = (await api('GET', '/v1/admin/settings')).data;
  if (cur.archiveBucket) await api('PATCH', '/v1/admin/settings', { json: { execOutput: true } });
  try {
    const run = (await openRunAs(tok.token, 't-pw', '后台命令')).data.run;
    const st = await startJob(tok.token, { command: `echo in-run-${RUN}; exit 2`, run });
    assert.equal(st.status, 201, JSON.stringify(st.data));
    await drainJob(tok.token, st.data.job);
    const end = await api('POST', '/v1/runs/end', { token: tok.token, json: { run } });
    assert.deepEqual([end.data.steps, end.data.failed, end.data.nonZeroExit], [1, 0, 1]);
    let r = await runRow(run);
    assert.deepEqual(r.commands.map((c) => [c.detail, c.outcome]), [[`echo in-run-${RUN}; exit 2`, 'exit=2']]);
    if (cur.archiveBucket) {
      // 输出和 exec 一样在结束后留存
      for (let i = 0; i < 100 && !r.commands[0].exec_output; i++) {
        await new Promise((res) => setTimeout(res, 100));
        r = await runRow(run);
      }
      assert.equal(r.commands[0].exec_output, 'saved');
      const out = await api('GET', `/v1/admin/audit/run-output?${new URLSearchParams({ run, id: r.commands[0].id })}`);
      assert.deepEqual([out.data.stdout.text, out.data.exitCode], [`in-run-${RUN}\n`, 2]);
    } else console.log('  - 没配 ARCHIVE 存储桶，跳过输出留存');
  } finally {
    if (cur.archiveBucket) await api('PATCH', '/v1/admin/settings', { json: { execOutput: cur.execOutput } });
  }

  const m = await mcpAs(tok.token, 'ssh_job_start', { connection: 't-pw', command: 'echo mcp-job; sleep 1; echo done' });
  assert.equal(m.data.result.isError, false, JSON.stringify(m.data));
  const jobId = mcpJson(m).jobId;
  assert.equal((await pollJob(tok.token, { job: jobId })).status, 404, 'HTTP 和 MCP 是两个身份');
  let out = '';
  let so = 0;
  let last;
  for (let i = 0; i < 20; i++) {
    const p = await mcpAs(tok.token, 'ssh_job_poll', { connection: 't-pw', jobId, stdoutOffset: so });
    last = mcpJson(p);
    out += last.stdout;
    so = last.stdoutOffset;
    if (last.state !== 'running') {
      assert.equal(p.data.result.isError, false);
      break;
    }
  }
  assert.deepEqual([out, last.state, last.exitCode, last.jobId], ['mcp-job\ndone\n', 'exited', 0, jobId]);
  const fail = await mcpAs(tok.token, 'ssh_job_start', { connection: 't-pw', command: 'exit 5' });
  const fp = await mcpAs(tok.token, 'ssh_job_poll', { connection: 't-pw', jobId: mcpJson(fail).jobId, waitMs: 5000 });
  assert.deepEqual([mcpJson(fp).state, mcpJson(fp).exitCode], ['exited', 5]);
  assert.equal(fp.data.result.isError, false, '非零退出照常返回，不标 isError');
  const slow = await mcpAs(tok.token, 'ssh_job_start', { connection: 't-pw', command: 'echo half; sleep 60', timeoutMs: 1000 });
  // 有新输出就先返回，接着取到结束为止
  let tp;
  let half = '';
  let hso = 0;
  for (let i = 0; i < 10; i++) {
    tp = await mcpAs(tok.token, 'ssh_job_poll', { connection: 't-pw', jobId: mcpJson(slow).jobId, stdoutOffset: hso, waitMs: 8000 });
    half += mcpJson(tp).stdout;
    hso = mcpJson(tp).stdoutOffset;
    if (mcpJson(tp).state !== 'running') break;
    assert.equal(tp.data.result.isError, false, '还在跑的不标 isError');
  }
  assert.deepEqual([mcpJson(tp).state, half], ['timeout', 'half\n']);
  assert.equal(tp.data.result.isError, true, '超时标 isError');
  const sl = await mcpAs(tok.token, 'ssh_job_start', { connection: 't-pw', command: 'sleep 4326' });
  const sp = await mcpAs(tok.token, 'ssh_job_stop', { connection: 't-pw', jobId: mcpJson(sl).jobId });
  assert.deepEqual([mcpJson(sp).state, mcpJson(sp).stopped], ['stopped', true]);
  const [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent('mcp-job')}`)).data;
  assert.equal(row.actor, `job-r-${RUN}/mcp`);
});
await t('后台命令比任务晚结束：任务的汇总跟着重算；有后台命令在跑时 session/close 不断开这台机器', async () => {
  const tok = await runTok('job-late');
  const run = (await openRunAs(tok.token, 't-pw', '晚结束')).data.run;
  const st = await startJob(tok.token, { command: 'sleep 2; echo late; exit 3', run });
  assert.equal(st.status, 201, JSON.stringify(st.data));
  const end = await api('POST', '/v1/runs/end', { token: tok.token, json: { run } });
  assert.deepEqual([end.data.steps, end.data.failed, end.data.nonZeroExit], [1, 0, 0]);
  const close = await api('POST', '/v1/session/close', { token: tok.token, json: { connection: 't-pw' } });
  assert.deepEqual([close.status, close.data.closed, close.data.busy], [200, [], ['t-pw']]);
  const done = await drainJob(tok.token, st.data.job);
  assert.deepEqual([done.last.state, done.last.exitCode, done.stdout], ['exited', 3, 'late\n']);
  let r = await runRow(run);
  for (let i = 0; i < 50 && r.outcome !== 'steps=1 failed=0 denied=0 nonzero=1'; i++) {
    await new Promise((res) => setTimeout(res, 100));
    r = await runRow(run);
  }
  assert.equal(r.outcome, 'steps=1 failed=0 denied=0 nonzero=1');
});
/** 等远端这条命令的进程没了（收权后网关发 KILL，稍等一下） */
const waitRemoteGone = async (pattern) => {
  for (let i = 0; i < 40 && (await remoteHas(pattern)) > 0; i++) await new Promise((res) => setTimeout(res, 150));
  return remoteHas(pattern);
};
const execOutcome = async (q) => {
  for (let i = 0; i < 40; i++) {
    const [row] = (await api('GET', `/v1/admin/audit?limit=1&action=exec&q=${encodeURIComponent(q)}`)).data;
    if (row && row.outcome !== 'started') return row.outcome;
    await new Promise((res) => setTimeout(res, 150));
  }
  return 'started';
};
await t('收权时停掉在跑的后台命令：改机器的命令名单、吊销令牌、改令牌范围都停，审计记 abnormal；别的令牌的、只改有效期的不停', async () => {
  const BL = ['(^|[;&|()\\s])rm(\\s|$)'];
  const a = await runTok('job-rv-a');
  const b = await runTok('job-rv-b');
  // 改机器的命令名单：这台机器上的全停，缓存连接不动
  let st = await startJob(a.token, { command: 'sleep 4331' });
  assert.equal(st.status, 201, JSON.stringify(st.data));
  try {
    await putConn('t-pw', { ...base, commandBlacklist: [...BL, 'e2e-never-matches'] });
    const d = await drainJob(a.token, st.data.job);
    assert.equal(d.last.state, 'abnormal');
    assert.equal(await waitRemoteGone('[s]leep 4331'), 0, '远端进程被杀掉了');
    assert.equal(await execOutcome('sleep 4331'), 'abnormal');
  } finally {
    await putConn('t-pw', { ...base, commandBlacklist: BL });
  }
  // 吊销令牌：只停它开的
  st = await startJob(b.token, { command: 'sleep 4332' });
  const other = await startJob(a.token, { command: 'sleep 4333' });
  assert.deepEqual([st.status, other.status], [201, 201]);
  const rv = await api('DELETE', `/v1/admin/tokens/${b.id}`);
  assert.deepEqual([rv.status, rv.data.stoppedJobs, rv.data.jobsNotStopped], [200, 1, 0], JSON.stringify(rv.data));
  assert.equal(await waitRemoteGone('[s]leep 4332'), 0);
  assert.equal(await execOutcome('sleep 4332'), 'abnormal');
  assert.ok((await remoteHas('[s]leep 4333')) >= 1, '别的令牌开的照常跑');
  const [rvRow] = (await api('GET', `/v1/admin/audit?limit=1&action=token.revoke&q=${encodeURIComponent(b.prefix)}`)).data;
  assert.match(rvRow.detail, /，停掉后台命令 1 条$/);
  // 只改有效期：范围没变，不停
  let up = await api('PATCH', `/v1/admin/tokens/${a.id}`, { json: { expiresAt: Date.now() + 3_600_000 } });
  assert.deepEqual([up.status, up.data.stoppedJobs], [200, undefined], JSON.stringify(up.data));
  assert.ok((await remoteHas('[s]leep 4333')) >= 1);
  // 改了令牌的范围：它开的停掉
  up = await api('PATCH', `/v1/admin/tokens/${a.id}`, { json: { commandBlacklist: ['e2e-never-matches'] } });
  assert.deepEqual([up.status, up.data.stoppedJobs, up.data.jobsNotStopped], [200, 1, 0], JSON.stringify(up.data));
  assert.equal((await drainJob(a.token, other.data.job)).last.state, 'abnormal');
  assert.equal(await waitRemoteGone('[s]leep 4333'), 0);
});
await t('强制断开：管理身份带 jobs 才连后台命令一起停；令牌不行（403），不指明机器 400；普通的断开只报这台机器在忙', async () => {
  const tok = await runTok('job-fc');
  const st = await startJob(tok.token, { command: 'sleep 4335' });
  assert.equal(st.status, 201, JSON.stringify(st.data));
  let r = await api('POST', '/v1/session/close', { json: { connection: 't-pw' } });
  assert.deepEqual([r.status, r.data.closed, r.data.busy], [200, [], ['t-pw']], '管理身份不带 jobs 也不动后台命令');
  r = await api('POST', '/v1/session/close', { token: tok.token, json: { connection: 't-pw', jobs: true } });
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal((await api('POST', '/v1/session/close', { json: { jobs: true } })).status, 400);
  assert.ok((await remoteHas('[s]leep 4335')) >= 1);
  r = await api('POST', '/v1/session/close', { json: { connection: 't-pw', jobs: true } });
  assert.deepEqual([r.status, r.data.stoppedJobs, r.data.busy], [200, 1, []], JSON.stringify(r.data));
  assert.equal((await drainJob(tok.token, st.data.job)).last.state, 'abnormal');
  assert.equal(await waitRemoteGone('[s]leep 4335'), 0);
  const [row] = (await api('GET', '/v1/admin/audit?limit=1&action=session.close')).data;
  assert.match(row.outcome, /^closed=\d+ stopped=1$/);
});
await t('令牌名不能带 /（和 MCP 身份的 /mcp 后缀分不开）', async () => {
  const r = await api('POST', '/v1/admin/tokens', { json: { name: `bad-${RUN}/mcp` } });
  assert.equal(r.status, 400, JSON.stringify(r.data));
});
await t('令牌名和身份别名不能互相冒充：令牌名不带 @、不叫 system；显示名不叫 admin、不像邮箱、不和令牌同名；令牌也不能叫已有的显示名', async () => {
  const mk = (name) => api('POST', '/v1/admin/tokens', { json: { name } });
  assert.equal((await mk(`alice-${RUN}@example.com`)).status, 400, '带 @ 的名字和单点登录管理员的身份是一个样子');
  assert.equal((await mk('system')).status, 409);
  assert.equal((await mk('System')).status, 409);
  const before = (await api('GET', '/v1/admin/settings')).data.actorAliases;
  const save = (list) => api('PATCH', '/v1/admin/settings', { json: { actorAliases: [...before, ...list] } });
  const id = (n) => `alias-${n}-${RUN}@example.com`;
  try {
    for (const name of ['admin', 'System', 'bob@example.com', 'abc.access']) {
      assert.equal((await save([{ identity: id(1), name }])).status, 400, name);
    }
    const tok = await runTok('alias-clash');
    const clash = await save([{ identity: id(1), name: tok.name.toUpperCase() }]);
    assert.equal(clash.status, 409, '显示名和令牌同名（不分大小写）');
    const ok = await save([{ identity: id(1), name: `小王-${RUN}` }]);
    assert.equal(ok.status, 200, JSON.stringify(ok.data));
    assert.equal((await mk(`小王-${RUN}`)).status, 409, '令牌不能叫已有的显示名');
  } finally {
    await api('PATCH', '/v1/admin/settings', { json: { actorAliases: before } });
  }
});
await t('CLI：job start / wait（退出码同 exec）/ poll / stop', async () => {
  const st = cli(['job', 'start', 't-pw', 'echo cli-job; echo cli-err >&2; exit 3']);
  assert.equal(st.code, 0, st.stderr);
  const job = JSON.parse(st.stdout).job;
  const w = cli(['job', 'wait', 't-pw', job]);
  assert.equal(w.code, 1);
  assert.equal(w.stdout, 'cli-job\n');
  assert.equal(w.stderr, 'cli-err\n[remote] 命令退出码 3\n');
  const p = JSON.parse(cli(['job', 'poll', '--stdout-offset', '4', 't-pw', job]).stdout);
  assert.deepEqual([p.stdout, p.state, p.exitCode, p.ok], ['job\n', 'exited', 3, undefined]);
  const ok = cli(['job', 'start', 't-pw', 'echo fine']);
  assert.equal(cli(['job', 'wait', 't-pw', JSON.parse(ok.stdout).job]).code, 0);
  const sl = cli(['job', 'start', '--timeout', '60000', 't-pw', 'sleep 4327']);
  const stop = JSON.parse(cli(['job', 'stop', 't-pw', JSON.parse(sl.stdout).job]).stdout);
  assert.deepEqual([stop.state, stop.stopped], ['stopped', true]);
  assert.match(cli(['job', 'poll', 't-pw', 'nope']).stderr, /job id 必须是/);
});
for (const tok of runToks) await api('DELETE', `/v1/admin/tokens/${tok.id}`);

console.log('\n主机 CA 和用户证书');
// 在测试 sshd 上配主机证书和 TrustedUserCAKeys（运行时改，测完还原），sshd 收到 HUP 重新读配置
const dockerSh = (cmd, input) => execFileSync('docker', ['exec', '-i', SSHD, 'sh', '-c', cmd], { input, encoding: 'utf8' });
const reloadSshd = async () => {
  dockerSh('kill -HUP 1');
  for (let i = 0; i < 30; i++) {
    await new Promise((r) => setTimeout(r, 200));
    try {
      execFileSync('ssh-keyscan', ['-p', '2222', '-t', 'ed25519', '127.0.0.1'], { stdio: 'ignore', timeout: 3000 });
      return;
    } catch {}
  }
  throw new Error('sshd 重新加载后没起来');
};
const CERT_DIR = fs.mkdtempSync(path.join(TMP, 'certs-'));
const keygen = (...args) => execFileSync('ssh-keygen', args, { cwd: CERT_DIR, stdio: ['ignore', 'pipe', 'pipe'] }).toString();
keygen('-q', '-t', 'ed25519', '-N', '', '-C', 'e2e-host-ca', '-f', path.join(CERT_DIR, 'host_ca'));
fs.writeFileSync(path.join(CERT_DIR, 'host.pub'), dockerSh('cat /etc/ssh/ssh_host_ed25519_key.pub'));
/** 给测试 sshd 的 ed25519 主机公钥签证书，装进容器 */
const installHostCert = async (principals, validity = '-5m:+1h') => {
  keygen('-q', '-s', path.join(CERT_DIR, 'host_ca'), '-h', '-I', 'e2e-host', '-n', principals, '-V', validity, path.join(CERT_DIR, 'host.pub'));
  dockerSh('cat > /etc/ssh/ssh_host_ed25519_key-cert.pub', fs.readFileSync(path.join(CERT_DIR, 'host-cert.pub')));
  await reloadSshd();
};
const hostCaLine = fs.readFileSync(path.join(CERT_DIR, 'host_ca.pub'), 'utf8').trim();
const addCa = (body) => api('POST', '/v1/admin/host-cas', { json: { name: 'e2e-ca', publicKey: hostCaLine, ...body } });
const dropCas = async () => {
  for (const c of (await api('GET', '/v1/admin/host-cas')).data) await api('DELETE', `/v1/admin/host-cas/${c.id}`);
};
const unpin = () => api('POST', '/v1/admin/known-hosts/delete', { json: { host: '127.0.0.1', port: 2222 } });
const testConn = (connection) => api('POST', '/v1/admin/test', { json: { connection } });
let certKeyId = null;
try {
  dockerSh(
    "printf 'HostCertificate /etc/ssh/ssh_host_ed25519_key-cert.pub\\nTrustedUserCAKeys /etc/ssh/cfssh_user_ca.pub\\n' > /etc/ssh/sshd_config.d/cfssh-cert.conf && touch /etc/ssh/cfssh_user_ca.pub",
  );
  await installHostCert('127.0.0.1,cfssh-target');
  await dropCas();

  await t('没登记主机 CA 时照旧要求登记指纹（412）', async () => {
    await unpin();
    const r = await testConn('t-pw');
    assert.equal(r.status, 412, JSON.stringify(r.data));
    assert.equal(r.data.fingerprint, hostFp);
  });

  await t('登记主机 CA：@cert-authority 行带出主机名单，先写审计；同一把 CA 不能登记两次', async () => {
    const r = await api('POST', '/v1/admin/host-cas', { json: { name: 'e2e-ca', publicKey: `@cert-authority 127.0.0.1,*.e2e.test ${hostCaLine}` } });
    assert.equal(r.status, 201, JSON.stringify(r.data));
    assert.deepEqual(r.data.hosts, ['127.0.0.1', '*.e2e.test']);
    assert.match(r.data.fingerprint, /^SHA256:/);
    const again = await addCa({ name: 'e2e-ca2', hosts: ['*'] });
    assert.equal(again.status, 409);
    const a = (await api('GET', '/v1/admin/audit?action=host-ca.add&limit=1')).data[0];
    assert.equal(a.outcome, 'ok');
    assert.match(a.detail, /e2e-ca ssh-ed25519 SHA256:\S+ 负责 127\.0\.0\.1, \*\.e2e\.test/);
    assert.equal((await addCa({ name: 'bad', hosts: ['a b'] })).status, 400);
    assert.equal((await addCa({ name: 'bad', hosts: [] })).status, 400);
    // OpenSSH 的 !排除 和 [主机]:端口 不支持，写在请求里还是 @cert-authority 行里都拒绝
    assert.equal((await addCa({ name: 'bad', hosts: ['*', '!db.e2e.test'] })).status, 400);
    for (const line of [`@cert-authority *,!db.e2e.test ${hostCaLine}`, `@cert-authority [127.0.0.1]:2222 ${hostCaLine}`]) {
      assert.equal((await api('POST', '/v1/admin/host-cas', { json: { name: 'bad', publicKey: line } })).status, 400, line.slice(0, 40));
    }
    assert.equal((await api('POST', '/v1/admin/host-cas', { json: { name: 'bad', publicKey: 'ssh-ed25519 AAAA' } })).status, 400);
  });

  await t('主机出示 CA 签的证书：不用登记指纹也能连，结果写明是哪把 CA', async () => {
    const r = await testConn('t-pw');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.hostCa, 'e2e-ca');
    assert.equal(r.data.fingerprint, edFp, '指纹是证书里那把公钥的');
    assert.equal((await api('GET', '/v1/admin/known-hosts')).data.filter((k) => k.host === '127.0.0.1' && k.port === 2222).length, 0, '不会自动登记');
    const ex = remoteExec('t-pw', 'echo via-cert');
    assert.equal(ex.stdout, 'via-cert\n');
  });

  await t('证书过期、主机名不在证书里时拒绝（412，带原因和指纹）', async () => {
    await installHostCert('127.0.0.1', '20200101:20200102');
    let r = await testConn('t-pw');
    assert.equal(r.status, 412);
    assert.match(r.data.error, /主机证书没通过校验（证书已经过期/);
    assert.equal(r.data.fingerprint, edFp);
    await installHostCert('other.e2e.test');
    r = await testConn('t-pw');
    assert.equal(r.status, 412);
    assert.match(r.data.error, /里没有 127\.0\.0\.1/);
    const en = await api('POST', '/v1/admin/test', { json: { connection: 't-pw' }, headers: { 'X-CFSSH-Lang': 'en' } });
    assert.match(en.data.error, /failed verification \(the certificate host names \(other\.e2e\.test\) do not include 127\.0\.0\.1\)/);
    await installHostCert('127.0.0.1,cfssh-target');
  });

  await t('CA 不负责这个主机名时不请主机出示证书；删掉 CA 后连不上', async () => {
    await dropCas();
    assert.equal((await addCa({ hosts: ['*.e2e.test'] })).status, 201);
    assert.equal((await testConn('t-pw')).status, 412);
    await dropCas();
    assert.equal((await addCa({ hosts: ['127.0.0.*'] })).status, 201);
    assert.equal((await testConn('t-pw')).status, 200);
    await dropCas();
    assert.equal((await testConn('t-pw')).status, 412);
    assert.equal((await api('GET', '/v1/admin/audit?action=host-ca.delete&limit=1')).data[0].outcome, 'ok');
  });

  await t('登记过指纹的主机按登记的比对，证书不起作用', async () => {
    assert.equal((await addCa({ hosts: ['*'] })).status, 201);
    assert.equal(cli(['trust-host', '--fingerprint', hostFp, 't-pw']).code, 0);
    const r = await testConn('t-pw');
    assert.equal(r.status, 200);
    assert.equal(r.data.hostCa, undefined);
    await dropCas();
  });

  await t('用密钥库的密钥签发短期证书登录：目标机只信任 CA，不需要 authorized_keys', async () => {
    const k = await api('POST', '/v1/admin/keys', { json: { name: 'e2e-user-ca', generate: true, algorithm: 'ed25519' } });
    assert.equal(k.status, 201, JSON.stringify(k.data));
    certKeyId = k.data.id;
    dockerSh('cat > /etc/ssh/cfssh_user_ca.pub', `${k.data.publicKey}\n`);
    await reloadSshd();
    // nopw 没有 authorized_keys：直接用这把密钥登录不了，签证书才行
    await putConn('t-cert', { ...base, username: 'nopw', keyId: certKeyId });
    let r = await testConn('t-cert');
    assert.equal(r.status, 502, JSON.stringify(r.data));
    assert.match(r.data.error, /认证失败/);
    await putConn('t-cert', { ...base, username: 'nopw', keyId: certKeyId, keyCert: true });
    const conn = (await api('GET', '/v1/admin/connections')).data.find((c) => c.name === 't-cert');
    assert.equal(conn.keyCert, true);
    r = await testConn('t-cert');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    const ex = await api('POST', '/v1/exec', { json: { connection: 't-cert', command: 'id -un; tty || true' }, token: client.token });
    assert.equal(ex.status, 200, JSON.stringify(ex.data));
    assert.match(ex.data.stdout, /^nopw\n/);
    // sshd 日志里能看到证书的 Key ID 和 CA 指纹
    const logs = spawnSync('docker', ['logs', '--tail', '200', SSHD], { encoding: 'utf8' });
    // 临时密钥是 P-384：证书类型是 ECDSA-CERT
    assert.match(logs.stdout + logs.stderr, /Accepted publickey for nopw .*ssh2: ECDSA-CERT .*ID cf-ssh-gateway t-cert \(serial \d+\) CA ED25519 /);
    const a = (await api('GET', '/v1/admin/audit?action=conn.update&connection=t-cert&limit=1')).data[0];
    assert.match(a.detail, /签发短期证书登录/);
  });

  await t('签发证书只能配密钥库的密钥；保存前测试也能用证书', async () => {
    const bad = await api('PUT', '/v1/admin/connections/t-cert2', { json: { ...base, password: 'x', keyCert: true } });
    assert.equal(bad.status, 400);
    assert.match(bad.data.error, /keyCert 只能和密钥库的密钥/);
    const draft = await api('POST', '/v1/admin/test-draft', { json: { name: 'draft-cert', ...base, username: 'nopw', keyId: certKeyId, keyCert: true } });
    assert.equal(draft.status, 200, JSON.stringify(draft.data));
    const direct = await api('POST', '/v1/admin/test-draft', { json: { name: 'draft-cert', ...base, username: 'nopw', keyId: certKeyId } });
    assert.equal(direct.status, 502);
  });

  await t('当跳板的机器也能用证书登录（证书带 permit-port-forwarding）', async () => {
    await putConn('t-cert-via', { host: 'cfssh-target', port: 22, username: 'tester', password: 'testpass123', jumpHosts: ['t-cert'] });
    await api('POST', '/v1/admin/known-hosts/delete', { json: { host: 'cfssh-target', port: 22 } });
    const fp = (await testConn('t-cert-via')).data.fingerprint;
    assert.equal(cli(['trust-host', '--fingerprint', fp, 't-cert-via']).code, 0);
    const r = await testConn('t-cert-via');
    assert.equal(r.status, 200, JSON.stringify(r.data));
  });
} finally {
  await api('DELETE', '/v1/admin/connections/t-cert-via');
  await api('DELETE', '/v1/admin/connections/t-cert');
  if (certKeyId) await api('DELETE', `/v1/admin/keys/${certKeyId}`);
  await dropCas();
  dockerSh('rm -f /etc/ssh/sshd_config.d/cfssh-cert.conf /etc/ssh/ssh_host_ed25519_key-cert.pub /etc/ssh/cfssh_user_ca.pub');
  await reloadSshd();
  // 还原：127.0.0.1:2222 登记着测试 sshd 的指纹
  await unpin();
  assert.equal(cli(['trust-host', '--fingerprint', hostFp, 't-pw']).code, 0);
}

console.log('\n密钥交换回退');
// 运行时改测试 sshd 的 KexAlgorithms，模拟不支持后量子的老服务器，测完还原
try {
  await t('服务器不支持后量子时退到 P-384，不用 X25519', async () => {
    dockerSh("printf 'KexAlgorithms curve25519-sha256,ecdh-sha2-nistp384\\n' > /etc/ssh/sshd_config.d/cfssh-kex.conf");
    await reloadSshd();
    const r = await testConn('t-pw');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.kex, 'ecdh-sha2-nistp384');
    const pr = await api('POST', '/v1/admin/probe', { json: { connection: 't-pw' } });
    assert.equal(pr.data.kex, 'ecdh-sha2-nistp384');
  });
  await t('只剩 X25519 的服务器照样能连（兜底兼容）', async () => {
    dockerSh("printf 'KexAlgorithms curve25519-sha256\\n' > /etc/ssh/sshd_config.d/cfssh-kex.conf");
    await reloadSshd();
    const r = await testConn('t-pw');
    assert.equal(r.status, 200, JSON.stringify(r.data));
    assert.equal(r.data.kex, 'curve25519-sha256');
  });
} finally {
  dockerSh('rm -f /etc/ssh/sshd_config.d/cfssh-kex.conf');
  await reloadSshd();
}

console.log('\n多语言');
const HAN = /[一-鿿]/;
const EN = { 'X-CFSSH-Lang': 'en' };
await t('带 X-CFSSH-Lang: en 时报错是英文，不带时是中文', async () => {
  const zh = await api('GET', '/v1/admin/nope');
  assert.match(zh.data.error, /未知接口/);
  const en = await api('GET', '/v1/admin/nope', { headers: EN });
  assert.equal(en.status, 404);
  assert.equal(en.data.error, 'Unknown endpoint: GET /v1/admin/nope');
});
await t('Durable Object 里的报错也翻译：黑名单拒绝', async () => {
  const r = await api('POST', '/v1/exec', { json: { connection: 't-pw', command: 'ls; rm -rf /tmp/i18n-nothing' }, headers: EN });
  assert.equal(r.status, 403);
  assert.ok(!HAN.test(r.data.error), r.data.error);
});
await t('审计列表：英文下翻译网关写的文字，数据库里仍是中文，用户命令原样', async () => {
  const en = await api('GET', '/v1/admin/audit?limit=20&connection=t-pw', { headers: EN });
  const row = en.data.find((x) => x.action === 'exec' && String(x.detail).includes('rm -rf /tmp/i18n-nothing'));
  assert.ok(row, '找不到刚才被拒绝的那条');
  assert.ok(!HAN.test(row.outcome), row.outcome);
  assert.ok(row.detail.includes('ls; rm -rf /tmp/i18n-nothing'));
  const zh = await api('GET', '/v1/admin/audit?limit=20&connection=t-pw');
  const same = zh.data.find((x) => x.id === row.id);
  assert.ok(HAN.test(same.outcome), same.outcome);
});
await t('英文界面不改用户内容：含汉字和全角分号的命令原样显示；令牌的范围和次数按整句翻译', async () => {
  const cmd = `echo 好；true ${RUN}，经 x`;
  assert.equal((await api('POST', '/v1/exec', { json: { connection: 't-ed', command: cmd } })).status, 200);
  const tok = (await api('POST', '/v1/admin/tokens', { json: { name: `i18n-lim-${RUN}`, connections: ['t-ed'], maxUses: 5, expiresAt: Date.now() + DAY } })).data;
  assert.equal((await api('PATCH', `/v1/admin/tokens/${tok.id}`, { json: { connections: null, maxUses: null } })).status, 200);
  await new Promise((r) => setTimeout(r, 300));
  const en = await api('GET', `/v1/admin/audit?limit=5&connection=t-ed&action=exec&q=${encodeURIComponent(RUN)}`, { headers: EN });
  assert.equal(en.data[0].detail, cmd);
  const logs = (await api('GET', `/v1/admin/audit?limit=5&action=token.&q=${encodeURIComponent(tok.name)}`, { headers: EN })).data;
  const created = logs.find((x) => x.action === 'token.create');
  const updated = logs.find((x) => x.action === 'token.update');
  assert.match(created.detail, /… Machines: t-ed; expires \S+Z; max uses 5$/);
  assert.match(updated.detail, /… Machines: t-ed → all; max uses 5 → unlimited$/);
  assert.ok(!HAN.test(created.detail + updated.detail), created.detail + updated.detail);
  await api('DELETE', `/v1/admin/tokens/${tok.id}`);
});
await t('命令行和 MCP 不带语言，照旧是中文', async () => {
  assert.match(cli(['exec', 't-pw', 'ls; rm -rf /tmp/i18n-nothing']).stderr, /黑名单/);
});

// Workers VPC：本地开发配置里没有 vpc_networks 绑定，只测校验和字段；经隧道的真实连接要手动验证（见 docs/development.md）
await t('VPC 网络：没配绑定时列表为空，令牌不能查；机器列表带 network: null', async () => {
  const r = await api('GET', '/v1/admin/networks');
  assert.equal(r.status, 200);
  assert.deepEqual(r.data, { networks: [] });
  assert.equal((await api('GET', '/v1/admin/networks', { token: client.token })).status, 403);
  const list = (await api('GET', '/v1/admin/connections')).data;
  assert.equal(list.find((c) => c.name === 't-pw').network, null);
});
await t('VPC 网络：绑定不存在、名字不合规、和跳板同时设都拒绝，不留下记录', async () => {
  const name = `vpc-${RUN}`;
  const body = { ...base, password: 'testpass123' };
  const missing = await api('PUT', `/v1/admin/connections/${name}`, { json: { ...body, network: 'VPC_NOPE' } });
  assert.equal(missing.status, 400);
  assert.match(missing.data.error, /VPC_NOPE 没有配置/);
  const bad = await api('PUT', `/v1/admin/connections/${name}`, { json: { ...body, network: 'vpc_home' } });
  assert.equal(bad.status, 400);
  assert.match(bad.data.error, /network 必须是/);
  const both = await api('PUT', `/v1/admin/connections/${name}`, { json: { ...body, network: 'VPC', jumpHosts: ['t-ed'] } });
  assert.equal(both.status, 400);
  assert.match(both.data.error, /经跳板时不能再指定网络/);
  const draft = await api('POST', '/v1/admin/test-draft', { json: { name, ...body, network: 'VPC_NOPE' }, headers: EN });
  assert.equal(draft.status, 400);
  assert.match(draft.data.error, /Network VPC_NOPE is not configured/);
  assert.ok(!(await api('GET', '/v1/admin/connections')).data.some((c) => c.name === name));
});

// 在网页上配置 VPC 网络绑定：本地没配 Cloudflare Access，接口只读；真的改绑定要调 Cloudflare API，只能上线后实测（见 docs/development.md）
await t('VPC 绑定：没配 Access 时只读，blocked 是 no-access；令牌不能查', async () => {
  const r = await api('GET', '/v1/admin/vpc');
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.deepEqual(r.data, {
    editable: false,
    blocked: 'no-access',
    bindings: [],
    saved: null,
    drift: false,
    snippet: '"vpc_networks": []',
    readError: null,
    lastApplied: null,
  });
  assert.equal((await api('GET', '/v1/admin/vpc', { token: client.token })).status, 403);
});
await t('VPC 绑定：没配 Access 时 PUT 一律 403，只留下失败的审计；伪造的 Access 凭证、令牌都不行', async () => {
  const last = (await api('GET', '/v1/admin/audit?action=vpc.update&limit=1')).data[0]?.id ?? 0;
  const body = { bindings: [{ name: 'VPC', target: 'cf1:network' }], base: [] };
  const r = await api('PUT', '/v1/admin/vpc', { json: body });
  assert.equal(r.status, 403, JSON.stringify(r.data));
  assert.equal(r.data.blocked, 'no-access');
  assert.match(r.data.error, /没有启用 Cloudflare Access/);
  // 先看门槛再看请求体：内容不合法、缺 base 也是 403
  assert.equal((await api('PUT', '/v1/admin/vpc', { json: { bindings: 'x' } })).status, 403);
  // 带上管理网页的头（同源请求）也一样：门槛在前
  const web = await api('PUT', '/v1/admin/vpc', { json: body, headers: { 'X-CFSSH-Web': '1' } });
  assert.equal(web.status, 403);
  assert.equal(web.data.blocked, 'no-access');
  const en = await api('PUT', '/v1/admin/vpc', { json: body, headers: EN });
  assert.equal(en.status, 403);
  assert.equal(en.data.blocked, 'no-access');
  assert.ok(!HAN.test(en.data.error), en.data.error);
  // 没配 Access 时请求里自带的 Access 凭证不算数
  const forged = await api('PUT', '/v1/admin/vpc', {
    json: body,
    headers: { 'Cf-Access-Jwt-Assertion': 'eyJhbGciOiJSUzI1NiIsImtpZCI6IngifQ.eyJlbWFpbCI6ImFAYi5jb20ifQ.c2ln' },
  });
  assert.equal(forged.status, 403);
  assert.equal(forged.data.blocked, 'no-access');
  // 令牌进不了管理接口，也不会留下 vpc.update
  const tok = await api('PUT', '/v1/admin/vpc', { token: client.token, json: body });
  assert.equal(tok.status, 403);
  assert.equal(tok.data.blocked, undefined);
  assert.equal((await api('POST', '/v1/admin/vpc', { json: body })).status, 404);
  await new Promise((res) => setTimeout(res, 300));
  const rows = (await api('GET', '/v1/admin/audit?action=vpc.update&limit=50')).data.filter((x) => x.id > last);
  assert.equal(rows.length, 5, JSON.stringify(rows));
  assert.ok(rows.every((x) => x.actor === 'admin' && /^error 403: 没有启用 Cloudflare Access/.test(x.outcome)), JSON.stringify(rows));
  const enRows = (await api('GET', '/v1/admin/audit?action=vpc.update&limit=50', { headers: EN })).data.filter((x) => x.id > last);
  assert.ok(enRows.every((x) => !HAN.test(x.outcome)), JSON.stringify(enRows));
  // 什么都没改
  const after = (await api('GET', '/v1/admin/vpc')).data;
  assert.equal(after.saved, null);
  assert.equal(after.lastApplied, null);
  d1(`DELETE FROM audit WHERE action = 'vpc.update' AND id > ${Number(last)}`);
});

console.log('\nOAuth（claude.ai 连接器）');
const OAUTH_CLIENT = 'https://claude.ai/oauth/mcp-oauth-client-metadata';
const OAUTH_REDIRECT = 'https://claude.ai/api/mcp/auth_callback';
const MCP_URL = U + '/mcp';
const PRM_URL = `${U}/.well-known/oauth-protected-resource/mcp`;
const newPkce = () => {
  const verifier = crypto.randomBytes(32).toString('base64url');
  return { verifier, challenge: crypto.createHash('sha256').update(verifier).digest('base64url') };
};
/** 授权页交给网关的授权请求（字段名是驼峰，值是地址里的原样） */
const authzRequest = (challenge, over = {}) => ({
  clientId: OAUTH_CLIENT,
  redirectUri: OAUTH_REDIRECT,
  responseType: 'code',
  codeChallenge: challenge,
  codeChallengeMethod: 'S256',
  state: `st-${RUN}`,
  resource: MCP_URL,
  ...over,
});
const tokenPost = async (form, headers = { 'content-type': 'application/x-www-form-urlencoded' }) => {
  // 值是 undefined 的参数不带
  const body = typeof form === 'string' ? form : new URLSearchParams(Object.entries(form).filter(([, v]) => v !== undefined)).toString();
  const res = await fetch(U + '/oauth/token', { method: 'POST', headers, body });
  const text = await res.text();
  return { status: res.status, data: text ? JSON.parse(text) : null, headers: res.headers };
};
/** 管理员批准一次：返回授权 id、名字、回调地址里的授权码和 PKCE 校验串 */
const approveGrant = async (name, grant = {}) => {
  const pk = newPkce();
  const r = await api('POST', '/v1/admin/oauth/authorize', {
    json: { request: authzRequest(pk.challenge), grant: { name: `${name}-${RUN}`, connections: null, expiresAt: null, ...grant } },
  });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  const back = new URL(r.data.redirectTo);
  return { id: r.data.id, name: r.data.name, back, code: back.searchParams.get('code'), verifier: pk.verifier };
};
const codeForm = (g, over = {}) => ({
  grant_type: 'authorization_code',
  code: g.code,
  client_id: OAUTH_CLIENT,
  redirect_uri: OAUTH_REDIRECT,
  code_verifier: g.verifier,
  resource: MCP_URL,
  ...over,
});
const refreshForm = (refresh, over = {}) => ({ grant_type: 'refresh_token', refresh_token: refresh, client_id: OAUTH_CLIENT, resource: MCP_URL, ...over });
/** 批准并换到令牌 */
const connectGrant = async (name, grant) => {
  const g = await approveGrant(name, grant);
  const r = await tokenPost(codeForm(g));
  assert.equal(r.status, 200, JSON.stringify(r.data));
  return { ...g, access: r.data.access_token, refresh: r.data.refresh_token };
};
const grantRow = async (id) => (await api('GET', '/v1/admin/oauth/grants')).data.find((x) => x.id === id);
const oauthAudit = async (after, action) =>
  (await api('GET', `/v1/admin/audit?action=${action}&limit=50`)).data.filter((x) => x.id > after);
const lastAuditId = async () => (await api('GET', '/v1/admin/audit?limit=1')).data[0]?.id ?? 0;
const settle = () => new Promise((res) => setTimeout(res, 300));

await t('/mcp 没带凭据、或带的 OAuth 令牌无效时 401 指向受保护资源元数据；带别的令牌无效、/v1 的 401 照旧', async () => {
  const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
  const post = (auth) =>
    fetch(MCP_URL, { method: 'POST', headers: { 'content-type': 'application/json', ...(auth ? { Authorization: auth } : {}) }, body });
  const none = await post();
  assert.equal(none.status, 401);
  assert.equal(none.headers.get('www-authenticate'), `Bearer resource_metadata="${PRM_URL}"`);
  const oauth = await post('Bearer cfo_' + 'A'.repeat(43));
  assert.equal(oauth.status, 401);
  assert.equal(oauth.headers.get('www-authenticate'), `Bearer error="invalid_token", resource_metadata="${PRM_URL}"`);
  // 用 cfs_ 令牌或静态令牌的客户端（Claude Code）令牌失效时看到的还是原来的 401，不会被带去走 OAuth
  for (const auth of ['Bearer cfs_' + 'A'.repeat(43), 'Bearer nonsense', 'Bearercfs_' + 'A'.repeat(43), 'Basic abc']) {
    const res = await post(auth);
    assert.equal(res.status, 401, auth);
    assert.equal(res.headers.get('www-authenticate'), 'Bearer', auth);
  }
  const v1 = await fetch(U + '/v1/connections');
  assert.equal(v1.status, 401);
  assert.equal(v1.headers.get('www-authenticate'), 'Bearer');
});

await t('两份发现文档不用凭据就能取，内容指向网关自己，没有注册接口', async () => {
  for (const p of ['/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp']) {
    const res = await fetch(U + p);
    assert.equal(res.status, 200, p);
    assert.match(res.headers.get('content-type'), /application\/json/);
    assert.equal(res.headers.get('cache-control'), 'no-store');
    const d = await res.json();
    assert.equal(d.resource, MCP_URL);
    assert.deepEqual(d.authorization_servers, [U]);
  }
  const res = await fetch(U + '/.well-known/oauth-authorization-server');
  assert.equal(res.status, 200);
  const d = await res.json();
  assert.equal(d.issuer, U);
  assert.equal(d.authorization_endpoint, U + '/oauth/authorize');
  assert.equal(d.token_endpoint, U + '/oauth/token');
  assert.deepEqual(d.response_types_supported, ['code']);
  assert.deepEqual(d.grant_types_supported, ['authorization_code', 'refresh_token']);
  assert.deepEqual(d.code_challenge_methods_supported, ['S256']);
  assert.deepEqual(d.token_endpoint_auth_methods_supported, ['none']);
  assert.equal(d.client_id_metadata_document_supported, true);
  assert.equal(d.authorization_response_iss_parameter_supported, true);
  assert.equal(d.registration_endpoint, undefined);
  assert.equal((await fetch(U + '/.well-known/oauth-authorization-server', { method: 'POST' })).status, 405);
  // 没有动态注册
  const reg = await fetch(U + '/oauth/register', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
  assert.ok(reg.status === 404 || reg.status === 405, String(reg.status));
});

await t('授权页是管理网页的外壳：防嵌入的头都在，只是不带 COOP', async () => {
  const res = await fetch(U + '/oauth/authorize?client_id=x');
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-type'), /text\/html/);
  const csp = res.headers.get('content-security-policy');
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /script-src 'self'/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('cross-origin-opener-policy'), null);
  assert.equal(res.headers.get('cache-control'), 'no-store');
  assert.match(await res.text(), /<script type="module" src="\/app\/main\.js/);
  assert.equal((await fetch(U + '/')).headers.get('cross-origin-opener-policy'), 'same-origin');
  assert.equal((await fetch(U + '/oauth/authorize', { method: 'POST' })).status, 405);
});

await t('授权请求校验：客户端、回调地址、PKCE、resource 不对的一律 400，不给跳转地址，也不留授权', async () => {
  const pk = newPkce();
  const post = (p, over, grant) =>
    api('POST', p, { json: { request: authzRequest(pk.challenge, over), ...(grant ? { grant } : {}) } });
  const ok = await post('/v1/admin/oauth/authorize/check', {});
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  assert.deepEqual(ok.data.client, { id: OAUTH_CLIENT, host: 'claude.ai', name: 'Claude' });
  assert.deepEqual(ok.data.redirect, { uri: OAUTH_REDIRECT, host: 'claude.ai' });
  assert.equal(ok.data.resource, MCP_URL);
  assert.match(ok.data.suggestedName, /^claude-ai/);
  // 没带 resource 也行，照样绑定到网关自己的 MCP 地址
  assert.equal((await post('/v1/admin/oauth/authorize/check', { resource: undefined })).data.resource, MCP_URL);
  const bad = [
    { clientId: 'https://evil.example/oauth/mcp-oauth-client-metadata' },
    { clientId: 'https://claude.ai.evil.example/oauth/mcp-oauth-client-metadata' },
    { clientId: 'https://claude.ai/oauth/another-client' },
    { clientId: 'http://claude.ai/oauth/mcp-oauth-client-metadata' },
    { clientId: 'https://claude.ai:8443/oauth/mcp-oauth-client-metadata' },
    { clientId: 'claude-desktop' },
    { clientId: [OAUTH_CLIENT, OAUTH_CLIENT] },
    { redirectUri: OAUTH_REDIRECT + '/' },
    { redirectUri: OAUTH_REDIRECT + '?next=https://evil.example' },
    { redirectUri: 'https://evil.example/api/mcp/auth_callback' },
    { redirectUri: 'http://127.0.0.1:53682/callback' },
    { redirectUri: 'http://localhost/callback' },
    { redirectUri: [OAUTH_REDIRECT, 'https://evil.example/cb'] },
    { redirectUri: undefined },
    { responseType: 'token' },
    { codeChallengeMethod: 'plain' },
    { codeChallengeMethod: undefined },
    { codeChallenge: undefined },
    { codeChallenge: 'too-short' },
    { resource: 'https://other.example/mcp' },
    { resource: U + '/v1/exec' },
    { state: 'a\nb' },
  ];
  for (const over of bad) {
    for (const [p, grant] of [
      ['/v1/admin/oauth/authorize/check'],
      ['/v1/admin/oauth/authorize', { name: `og-bad-${RUN}` }],
      ['/v1/admin/oauth/authorize/deny'],
    ]) {
      const r = await post(p, over, grant);
      assert.equal(r.status, 400, `${p} ${JSON.stringify(over)} → ${JSON.stringify(r.data)}`);
      assert.equal(r.data.redirectTo, undefined);
    }
  }
  assert.ok(!(await api('GET', '/v1/admin/oauth/grants')).data.some((x) => x.name === `og-bad-${RUN}`));
  const en = await api('POST', '/v1/admin/oauth/authorize/check', { json: { request: authzRequest(pk.challenge, bad[0]) }, headers: EN });
  assert.equal(en.status, 400);
  assert.ok(!HAN.test(en.data.error), en.data.error);
});

await t('批准要管理身份：令牌和没带凭据的都不行，也看不到授权列表', async () => {
  const pk = newPkce();
  const body = { request: authzRequest(pk.challenge), grant: { name: `og-nope-${RUN}` } };
  for (const p of ['/v1/admin/oauth/authorize/check', '/v1/admin/oauth/authorize', '/v1/admin/oauth/authorize/deny']) {
    const r = await api('POST', p, { token: client.token, json: body });
    assert.equal(r.status, 403, p);
    assert.equal(r.data.redirectTo, undefined);
    const none = await fetch(U + p, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
    assert.equal(none.status, 401, p);
  }
  assert.equal((await api('GET', '/v1/admin/oauth/grants', { token: client.token })).status, 403);
  assert.equal((await api('DELETE', '/v1/admin/oauth/grants/og_AAAAAAAAAAAA', { token: client.token })).status, 403);
  assert.ok(!(await api('GET', '/v1/admin/oauth/grants')).data.some((x) => x.name === `og-nope-${RUN}`));
});

await t('批准的输入校验：名字、范围、有效期照令牌的规则，不支持次数上限', async () => {
  const pk = newPkce();
  const approve = (grant) => api('POST', '/v1/admin/oauth/authorize', { json: { request: authzRequest(pk.challenge), grant } });
  const full = { name: `og-x-${RUN}`, connections: null, expiresAt: null };
  for (const grant of [
    {},
    { ...full, name: '' },
    { ...full, name: 'a b' },
    { ...full, name: 'a/b' },
    { ...full, name: 'a@b' },
    { ...full, connections: ['no-such-machine'] },
    { ...full, connections: 't-ed' },
    { ...full, commandWhitelist: ['('] },
    { ...full, expiresAt: Date.now() - 1000 },
    { ...full, maxUses: 5 },
    // 范围和有效期必须写明：漏传不会变成「全部机器、永不过期」
    { name: full.name },
    { name: full.name, connections: null },
    { name: full.name, expiresAt: null },
    { name: full.name, connections: ['t-ed'] },
  ]) {
    const r = await approve(grant);
    assert.equal(r.status, 400, `${JSON.stringify(grant)} → ${JSON.stringify(r.data)}`);
  }
  assert.equal((await api('POST', '/v1/admin/oauth/authorize', { json: { request: authzRequest(pk.challenge) } })).status, 400);
  assert.ok(!(await api('GET', '/v1/admin/oauth/grants')).data.some((x) => x.name === `og-x-${RUN}`));
  // 令牌名、身份别名的显示名不能冒充 OAuth 身份
  const tok = await api('POST', '/v1/admin/tokens', { json: { name: `oauth:fake-${RUN}` } });
  assert.equal(tok.status, 400, JSON.stringify(tok.data));
  // 升级前就叫 oauth:xxx 的旧令牌还在的话，不能再批准一条会和它撞身份的授权
  const old = await api('POST', '/v1/admin/tokens', { json: { name: `og-legacy-${RUN}` } });
  assert.equal(old.status, 201, JSON.stringify(old.data));
  try {
    d1(`UPDATE api_tokens SET name = 'oauth:og-clash-${RUN}' WHERE id = '${old.data.id}'`);
    const clash = await approve({ name: `og-clash-${RUN}`, connections: null, expiresAt: null });
    assert.equal(clash.status, 409, JSON.stringify(clash.data));
    assert.equal((await approve({ name: `OG-Clash-${RUN}`, connections: null, expiresAt: null })).status, 409);
    assert.ok(!(await api('GET', '/v1/admin/oauth/grants')).data.some((x) => x.name.toLowerCase() === `og-clash-${RUN}`));
  } finally {
    await api('DELETE', `/v1/admin/tokens/${old.data.id}`);
    await api('POST', `/v1/admin/tokens/${old.data.id}/purge`);
  }
});

let og; // 下面几条用的同一条授权：只能访问 t-ed，带一条黑名单
await t('完整流程：批准 → 换令牌 → 用访问令牌调 MCP；范围外的机器和黑名单命令 403', async () => {
  const last = await lastAuditId();
  const g = await approveGrant('og-main', { connections: ['t-ed'], commandBlacklist: ['\\bshutdown\\b'] });
  assert.match(g.code, /^cfc_[A-Za-z0-9_-]{43}$/);
  assert.equal(g.back.origin + g.back.pathname, OAUTH_REDIRECT);
  assert.equal(g.back.searchParams.get('state'), `st-${RUN}`);
  assert.equal(g.back.searchParams.get('iss'), U);
  assert.deepEqual([...g.back.searchParams.keys()].sort(), ['code', 'iss', 'state']);
  const pending = await grantRow(g.id);
  assert.equal(pending.activatedAt, null);
  assert.equal(pending.actor, `oauth:${g.name}`);
  assert.equal(pending.createdBy, 'admin');
  assert.equal(pending.clientHost, 'claude.ai');
  assert.equal(pending.resource, MCP_URL);
  assert.deepEqual(pending.connections, ['t-ed']);
  assert.deepEqual(pending.commandBlacklist, ['\\bshutdown\\b']);
  assert.equal(pending.expiresAt, null);

  const r = await tokenPost(codeForm(g));
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal(r.data.token_type, 'Bearer');
  assert.equal(r.data.expires_in, 3600);
  assert.match(r.data.access_token, /^cfo_[A-Za-z0-9_-]{43}$/);
  assert.match(r.data.refresh_token, /^cfr_[A-Za-z0-9_-]{43}$/);
  og = { ...g, access: r.data.access_token, refresh: r.data.refresh_token };
  assert.ok((await grantRow(g.id)).activatedAt >= pending.createdAt);
  // 授权列表里没有任何令牌或哈希
  assert.ok(!JSON.stringify((await api('GET', '/v1/admin/oauth/grants')).data).match(/cf[cor]_|hash/i));

  const init = await api('POST', '/mcp', {
    token: og.access,
    json: { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'claude-ai', version: '1' } } },
  });
  assert.equal(init.status, 200, JSON.stringify(init.data));
  assert.ok(init.data.result.capabilities.tools);
  const list = await mcpAs(og.access, 'ssh_list_connections', {});
  assert.deepEqual(JSON.parse(list.data.result.content[0].text).map((c) => c.name), ['t-ed']);
  const ok = await mcpAs(og.access, 'ssh_exec', { connection: 't-ed', command: 'echo oauth-ok' });
  assert.equal(ok.data.result.isError, false, JSON.stringify(ok.data));
  assert.equal(JSON.parse(ok.data.result.content[0].text).stdout, 'oauth-ok\n');
  const out = await mcpAs(og.access, 'ssh_exec', { connection: 't-pw', command: 'echo no' });
  assert.equal(out.data.result.isError, true);
  assert.match(out.data.result.content[0].text, /^错误 403: /);
  const read = await mcpAs(og.access, 'ssh_read_file', { connection: 't-pw', path: '/etc/hostname' });
  assert.match(read.data.result.content[0].text, /^错误 403: /);
  const black = await mcpAs(og.access, 'ssh_exec', { connection: 't-ed', command: 'shutdown -h now' });
  assert.equal(black.data.result.isError, true);
  assert.match(black.data.result.content[0].text, /^错误 403: /);

  await settle();
  const authz = await oauthAudit(last, 'oauth.authorize');
  assert.equal(authz.length, 1, JSON.stringify(authz));
  assert.equal(authz[0].actor, 'admin');
  assert.equal(authz[0].outcome, 'ok');
  assert.ok(authz[0].detail.startsWith(`${g.name}（客户端 claude.ai）`), authz[0].detail);
  assert.ok(!/cf[cor]_/.test(authz[0].detail));
  const conn = await oauthAudit(last, 'oauth.connect');
  assert.equal(conn.length, 1, JSON.stringify(conn));
  assert.equal(conn[0].actor, `oauth:${g.name}`);
  const execs = (await api('GET', '/v1/admin/audit?action=exec&limit=20')).data.filter((x) => x.id > last);
  assert.ok(execs.length >= 2, JSON.stringify(execs));
  assert.ok(execs.every((x) => x.actor === `oauth:${g.name}/mcp`), JSON.stringify(execs.map((x) => x.actor)));
  // 审计页的筛选用得上：按 OAuth 这一类动作、按授权的身份名（连同它经 MCP 的调用）都找得到
  const cat = (await api('GET', '/v1/admin/audit?action=oauth.&limit=50')).data.filter((x) => x.id > last).map((x) => x.action);
  assert.ok(cat.includes('oauth.authorize') && cat.includes('oauth.connect'), JSON.stringify(cat));
  const mine = (await api('GET', `/v1/admin/audit?actor=${encodeURIComponent(`oauth:${g.name}`)}&limit=50`)).data.filter((x) => x.id > last);
  assert.ok(mine.some((x) => x.action === 'exec' && x.actor === `oauth:${g.name}/mcp`), JSON.stringify(mine.map((x) => [x.action, x.actor])));
  assert.ok(mine.some((x) => x.action === 'oauth.connect'), JSON.stringify(mine.map((x) => x.action)));
});

await t('OAuth 访问令牌只在 /mcp 上认：调 /v1、开终端、进管理接口都是 401', async () => {
  for (const [m, p, json] of [
    ['GET', '/v1/connections'],
    ['GET', '/v1/whoami'],
    ['POST', '/v1/exec', { connection: 't-ed', command: 'echo via-v1' }],
    ['POST', '/v1/admin/shell/ticket', { connection: 't-ed' }],
    ['GET', '/v1/admin/oauth/grants'],
    ['GET', '/v1/admin/tokens'],
  ]) {
    const r = await api(m, p, { token: og.access, json });
    assert.equal(r.status, 401, `${m} ${p} → ${r.status}`);
  }
  // 刷新令牌、授权码不能当访问令牌用
  assert.equal((await mcpAs(og.refresh, 'ssh_list_connections', {})).status, 401);
  assert.equal((await mcpAs(og.code, 'ssh_list_connections', {})).status, 401);
  // 访问令牌绑定批准时的连接地址：同一个网关换个主机名来调也不认
  if (U.includes('127.0.0.1')) {
    const other = await fetch(U.replace('127.0.0.1', 'localhost') + '/mcp', {
      method: 'POST',
      headers: { Authorization: `Bearer ${og.access}`, 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(other.status, 401);
  }
});

await t('吊销授权时停掉它开的后台命令；吊销后同名重新批准的授权碰不到旧的', async () => {
  const g = await connectGrant('og-job', { connections: ['t-ed'] });
  const st = await mcpAs(g.access, 'ssh_job_start', { connection: 't-ed', command: 'sleep 4391' });
  assert.equal(st.data.result.isError, false, JSON.stringify(st.data));
  const job = JSON.parse(st.data.result.content[0].text).jobId;
  assert.ok(job);
  assert.ok((await remoteHas('[s]leep 4391')) >= 1);
  const del = await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
  assert.deepEqual([del.status, del.data.stoppedJobs, del.data.jobsNotStopped], [200, 1, 0], JSON.stringify(del.data));
  assert.equal(await waitRemoteGone('[s]leep 4391'), 0, '远端进程被杀掉了');
  assert.equal(await execOutcome('sleep 4391'), 'abnormal');
  const [row] = (await api('GET', '/v1/admin/audit?limit=1&action=oauth.revoke')).data;
  assert.match(row.detail, /，停掉后台命令 1 条$/);
  // 名字放出来以后重新批准一条同名的：是另一个身份，查不到旧授权开的后台命令
  const again = await connectGrant('og-job', { connections: ['t-ed'] });
  const poll = await mcpAs(again.access, 'ssh_job_poll', { connection: 't-ed', jobId: job });
  assert.equal(poll.data.result.isError, true, JSON.stringify(poll.data));
  await api('DELETE', `/v1/admin/oauth/grants/${again.id}`);
});

await t('令牌接口：只收表单，参数缺了、重复了、类型不认的都按 OAuth 的格式报错', async () => {
  assert.equal((await fetch(U + '/oauth/token')).status, 405);
  const json = await tokenPost(JSON.stringify(refreshForm(og.refresh)), { 'content-type': 'application/json' });
  assert.equal(json.status, 400);
  assert.equal(json.data.error, 'invalid_request');
  const kind = await tokenPost({ grant_type: 'client_credentials', client_id: OAUTH_CLIENT });
  assert.equal(kind.data.error, 'unsupported_grant_type');
  const missing = await tokenPost({ grant_type: 'refresh_token', client_id: OAUTH_CLIENT });
  assert.equal(missing.data.error, 'invalid_request');
  const dup = await tokenPost(`grant_type=refresh_token&client_id=${encodeURIComponent(OAUTH_CLIENT)}&refresh_token=${og.refresh}&refresh_token=${og.refresh}`);
  assert.equal(dup.data.error, 'invalid_request');
  const unknown = await tokenPost(refreshForm('cfr_' + 'A'.repeat(43)));
  assert.equal(unknown.status, 400);
  assert.equal(unknown.data.error, 'invalid_grant');
  assert.equal(typeof unknown.data.error_description, 'string');
  const big = await tokenPost('grant_type=refresh_token&pad=' + 'x'.repeat(20_000));
  assert.equal(big.data.error, 'invalid_request');
  // 客户端或 resource 写错：拒绝，但不烧掉这个刷新令牌
  assert.equal((await tokenPost(refreshForm(og.refresh, { client_id: 'https://claude.ai/oauth/another-client' }))).data.error, 'invalid_grant');
  assert.equal((await tokenPost(refreshForm(og.refresh, { resource: 'https://other.example/mcp' }))).data.error, 'invalid_target');
  // 上面这些都没把授权弄坏
  assert.equal((await mcpAs(og.access, 'ssh_list_connections', {})).status, 200);
  assert.equal((await grantRow(og.id)).revokedAt, null);
});

await t('刷新：换出新的一对，旧刷新令牌作废', async () => {
  const r = await tokenPost(refreshForm(og.refresh));
  assert.equal(r.status, 200, JSON.stringify(r.data));
  assert.match(r.data.access_token, /^cfo_/);
  assert.match(r.data.refresh_token, /^cfr_/);
  assert.notEqual(r.data.access_token, og.access);
  assert.notEqual(r.data.refresh_token, og.refresh);
  assert.equal(r.data.expires_in, 3600);
  const ok = await mcpAs(r.data.access_token, 'ssh_exec', { connection: 't-ed', command: 'echo after-refresh' });
  assert.equal(JSON.parse(ok.data.result.content[0].text).stdout, 'after-refresh\n');
  // 没有 resource 参数也能刷新
  const again = await tokenPost(refreshForm(r.data.refresh_token, { resource: undefined }));
  assert.equal(again.status, 200, JSON.stringify(again.data));
  og = { ...og, access: again.data.access_token, refresh: again.data.refresh_token };
  assert.equal((await mcpAs(og.access, 'ssh_list_connections', {})).status, 200);
});

await t('授权到期：访问令牌和刷新令牌都不再认', async () => {
  const g = await connectGrant('og-exp', { connections: ['t-ed'], expiresAt: Date.now() + DAY });
  const row = await grantRow(g.id);
  assert.ok(Math.abs(row.expiresAt - (Date.now() + DAY)) < 60_000);
  assert.equal((await mcpAs(g.access, 'ssh_list_connections', {})).status, 200);
  d1(`UPDATE oauth_grants SET expires_at = ${Date.now() - 1000} WHERE id = '${g.id}'`);
  const res = await api('POST', '/mcp', { token: g.access, json: { jsonrpc: '2.0', id: 1, method: 'tools/list' }, raw: true });
  assert.equal(res.status, 401);
  assert.match(res.headers.get('www-authenticate'), /^Bearer error="invalid_token", resource_metadata=/);
  const r = await tokenPost(refreshForm(g.refresh));
  assert.equal(r.data.error, 'invalid_grant');
  await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
});

await t('授权码一次性：第二次出示吊销整条授权；PKCE 对不上的这次授权作废', async () => {
  const last = await lastAuditId();
  const g = await connectGrant('og-reuse', { connections: ['t-ed'] });
  assert.equal((await mcpAs(g.access, 'ssh_list_connections', {})).status, 200);
  const again = await tokenPost(codeForm(g));
  assert.equal(again.status, 400);
  assert.equal(again.data.error, 'invalid_grant');
  assert.equal((await mcpAs(g.access, 'ssh_list_connections', {})).status, 401);
  assert.equal((await tokenPost(refreshForm(g.refresh))).data.error, 'invalid_grant');
  assert.equal((await grantRow(g.id)).revokedReason, 'code-reuse');

  const p = await approveGrant('og-pkce', { connections: ['t-ed'] });
  const wrong = await tokenPost(codeForm(p, { code_verifier: newPkce().verifier }));
  assert.equal(wrong.data.error, 'invalid_grant');
  // 授权码已经废了，换成对的校验串也没用
  assert.equal((await tokenPost(codeForm(p))).data.error, 'invalid_grant');
  assert.equal((await grantRow(p.id)).revokedReason, 'code-failed');

  for (const over of [{ redirect_uri: OAUTH_REDIRECT + '/' }, { client_id: 'https://claude.ai/oauth/another-client' }, { resource: 'https://other.example/mcp' }]) {
    const q = await approveGrant('og-mis', { connections: ['t-ed'] });
    assert.equal((await tokenPost(codeForm(q, over))).data.error, 'invalid_grant', JSON.stringify(over));
    assert.equal((await grantRow(q.id)).revokedReason, 'code-failed');
    assert.equal((await api('POST', `/v1/admin/oauth/grants/${q.id}/purge`)).status, 200);
  }
  await settle();
  const auto = await oauthAudit(last, 'oauth.revoke');
  assert.ok(auto.length >= 5, JSON.stringify(auto));
  assert.ok(auto.every((x) => x.actor === 'system'), JSON.stringify(auto.map((x) => x.actor)));
  assert.ok(auto.some((x) => x.detail.includes(g.name) && x.detail.includes('授权码被用了第二次')));
});

await t('授权码过期后换不到令牌', async () => {
  const g = await approveGrant('og-late', { connections: ['t-ed'] });
  d1(`UPDATE oauth_codes SET expires_at = ${Date.now() - 1000} WHERE grant_id = '${g.id}'`);
  const r = await tokenPost(codeForm(g));
  assert.equal(r.status, 400);
  assert.equal(r.data.error, 'invalid_grant');
  assert.equal((await grantRow(g.id)).revokedReason, 'code-failed');
});

await t('换掉的刷新令牌又被拿来用：整条授权吊销，新旧令牌一起失效', async () => {
  const g = await connectGrant('og-rot', { connections: ['t-ed'] });
  const next = await tokenPost(refreshForm(g.refresh));
  assert.equal(next.status, 200, JSON.stringify(next.data));
  assert.equal((await mcpAs(next.data.access_token, 'ssh_list_connections', {})).status, 200);
  const replay = await tokenPost(refreshForm(g.refresh));
  assert.equal(replay.status, 400);
  assert.equal(replay.data.error, 'invalid_grant');
  assert.equal((await mcpAs(next.data.access_token, 'ssh_list_connections', {})).status, 401);
  assert.equal((await tokenPost(refreshForm(next.data.refresh_token))).data.error, 'invalid_grant');
  const row = await grantRow(g.id);
  assert.ok(row.revokedAt);
  assert.equal(row.revokedReason, 'refresh-reuse');
});

await t('同名：有效的授权不能重名，还没连上的旧授权被新的替换', async () => {
  const pk = newPkce();
  const dup = await api('POST', '/v1/admin/oauth/authorize', {
    json: { request: authzRequest(pk.challenge), grant: { name: og.name, connections: null, expiresAt: null } },
  });
  assert.equal(dup.status, 409, JSON.stringify(dup.data));
  assert.equal((await mcpAs(og.access, 'ssh_list_connections', {})).status, 200);
  const first = await approveGrant('og-pend', { connections: ['t-ed'] });
  const second = await approveGrant('og-pend', { connections: ['t-ed'] });
  assert.equal(await grantRow(first.id), undefined);
  // 被替换掉的那次的授权码换不到令牌
  assert.equal((await tokenPost(codeForm(first))).data.error, 'invalid_grant');
  assert.equal((await tokenPost(codeForm(second))).status, 200);
  await api('DELETE', `/v1/admin/oauth/grants/${second.id}`);
});

await t('带白名单的授权：只能执行命中的命令，文件工具关闭', async () => {
  const g = await connectGrant('og-wl', { connections: ['t-ed'], commandWhitelist: ['^echo\\s'] });
  const ok = await mcpAs(g.access, 'ssh_exec', { connection: 't-ed', command: 'echo wl-ok' });
  assert.equal(JSON.parse(ok.data.result.content[0].text).stdout, 'wl-ok\n');
  assert.match((await mcpAs(g.access, 'ssh_exec', { connection: 't-ed', command: 'id' })).data.result.content[0].text, /^错误 403: /);
  assert.match((await mcpAs(g.access, 'ssh_read_file', { connection: 't-ed', path: '/etc/hostname' })).data.result.content[0].text, /^错误 403: /);
  await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
});

await t('拒绝：只跳回允许的回调地址，带 access_denied 和 state，不留授权', async () => {
  const last = await lastAuditId();
  const before = (await api('GET', '/v1/admin/oauth/grants')).data.length;
  const r = await api('POST', '/v1/admin/oauth/authorize/deny', { json: { request: authzRequest(newPkce().challenge) } });
  assert.equal(r.status, 200, JSON.stringify(r.data));
  const back = new URL(r.data.redirectTo);
  assert.equal(back.origin + back.pathname, OAUTH_REDIRECT);
  assert.equal(back.searchParams.get('error'), 'access_denied');
  assert.equal(back.searchParams.get('state'), `st-${RUN}`);
  assert.equal(back.searchParams.get('iss'), U);
  assert.equal(back.searchParams.get('code'), null);
  assert.equal((await api('GET', '/v1/admin/oauth/grants')).data.length, before);
  await settle();
  assert.equal((await oauthAudit(last, 'oauth.deny')).length, 1);
});

await t('吊销：下一次请求就是 401，刷新也换不到；吊销后才能从列表删除', async () => {
  const last = await lastAuditId();
  assert.equal((await api('POST', `/v1/admin/oauth/grants/${og.id}/purge`)).status, 409);
  assert.equal((await mcpAs(og.access, 'ssh_list_connections', {})).status, 200);
  const del = await api('DELETE', `/v1/admin/oauth/grants/${og.id}`);
  assert.equal(del.status, 200, JSON.stringify(del.data));
  assert.deepEqual(del.data, { ok: true, stoppedJobs: 0, jobsNotStopped: 0 });
  const res = await api('POST', '/mcp', { token: og.access, json: { jsonrpc: '2.0', id: 1, method: 'tools/list' }, raw: true });
  assert.equal(res.status, 401);
  assert.equal(res.headers.get('www-authenticate'), `Bearer error="invalid_token", resource_metadata="${PRM_URL}"`);
  assert.equal((await mcpAs(og.access, 'ssh_exec', { connection: 't-ed', command: 'echo revoked' })).status, 401);
  assert.equal((await tokenPost(refreshForm(og.refresh))).data.error, 'invalid_grant');
  const row = await grantRow(og.id);
  assert.ok(row.revokedAt);
  assert.equal(row.revokedReason, 'admin');
  assert.equal((await api('DELETE', `/v1/admin/oauth/grants/${og.id}`)).status, 404);
  // 吊销后名字放出来，可以重新批准同名的
  const re = await approveGrant('og-main', { connections: ['t-ed'] });
  await api('DELETE', `/v1/admin/oauth/grants/${re.id}`);
  assert.equal((await api('POST', `/v1/admin/oauth/grants/${og.id}/purge`)).status, 200);
  assert.equal(await grantRow(og.id), undefined);
  assert.equal((await api('POST', `/v1/admin/oauth/grants/${og.id}/purge`)).status, 404);
  assert.equal((await api('DELETE', '/v1/admin/oauth/grants/not-an-id')).status, 400);
  await settle();
  const rev = await oauthAudit(last, 'oauth.revoke');
  assert.ok(rev.some((x) => x.actor === 'admin' && x.detail === og.name && x.outcome === 'ok'), JSON.stringify(rev));
  assert.ok((await oauthAudit(last, 'oauth.delete')).some((x) => x.detail === og.name));
});

await t('删掉机器时把它从授权范围里去掉', async () => {
  await putConn('t-og', { ...base, privateKey: key('id_ed25519') });
  const g = await connectGrant('og-conn', { connections: ['t-og', 't-ed'] });
  assert.equal((await api('DELETE', '/v1/admin/connections/t-og')).status, 200);
  assert.deepEqual((await grantRow(g.id)).connections, ['t-ed']);
  // 同名机器再加回来，这条授权也碰不到
  await putConn('t-og', { ...base, privateKey: key('id_ed25519') });
  assert.match((await mcpAs(g.access, 'ssh_exec', { connection: 't-og', command: 'echo x' })).data.result.content[0].text, /^错误 403: /);
  await api('DELETE', '/v1/admin/connections/t-og');
  await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
});

// 这一节建的授权全部吊销并从列表里删掉
for (const g of (await api('GET', '/v1/admin/oauth/grants')).data.filter((x) => x.name.endsWith(`-${RUN}`))) {
  if (!g.revokedAt) await api('DELETE', `/v1/admin/oauth/grants/${g.id}`);
  await api('POST', `/v1/admin/oauth/grants/${g.id}/purge`);
}

await api('DELETE', '/v1/admin/connections/t-jt');
remoteExec('t-ed', `rm -rf ${REMOTE}`); // t-ed 没有黑名单
fs.rmSync(TMP, { recursive: true, force: true });
console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
