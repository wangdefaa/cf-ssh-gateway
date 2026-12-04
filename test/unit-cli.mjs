// cfssh.py 命令行客户端单元测试：使用本地 127.0.0.1 模拟网关，不依赖真实网关、Docker 或 SSH。
// 用法：CFSSH_PYTHON=python3 node test/unit-cli.mjs
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI = path.join(ROOT, 'skills', 'cf-ssh-gateway', 'scripts', 'cfssh.py');
const PYTHON = process.env.CFSSH_PYTHON || 'python3';

const TOKEN = 'x'.repeat(43);
const ADMIN_TOKEN = 'y'.repeat(43);
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'cfssh-unit-cli-'));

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
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 8).join('\n    ')}`);
  }
}

// 模拟网关：记录收到的每个请求，并交给当前测试用例配置的 handler 处理
let recorded = [];
let currentHandler = (req, res) => {
  res.writeHead(404, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ error: 'unhandled mock request: ' + req.url }));
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  const query = {};
  for (const [k, v] of u.searchParams.entries()) query[k] = v;
  const body = await readBody(req);
  let json;
  if (body.length && (req.headers['content-type'] || '').includes('application/json')) {
    try {
      json = JSON.parse(body.toString('utf8'));
    } catch {}
  }
  const rec = {
    method: req.method,
    path: u.pathname,
    query,
    rawUrl: req.url,
    headers: { ...req.headers },
    body,
    json,
  };
  recorded.push(rec);
  try {
    await currentHandler(rec, req, res);
  } catch (e) {
    if (!res.headersSent) {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'mock handler error: ' + e.message }));
    }
  }
});

await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
const BASE_URL = `http://127.0.0.1:${server.address().port}`;

const DEFAULT_CFG = path.join(TMP, 'client.json');
fs.writeFileSync(DEFAULT_CFG, JSON.stringify({ url: BASE_URL, token: TOKEN, adminToken: ADMIN_TOKEN }, null, 2));

function resetMock(handler) {
  recorded = [];
  currentHandler = handler;
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, { 'content-type': 'application/json', ...extraHeaders });
  res.end(JSON.stringify(data));
}

function cleanEnv(extra = {}, { keepProxy = false } = {}) {
  const env = { ...process.env };
  for (const k of [
    'CFSSH_CONFIG',
    'CFSSH_URL',
    'CFSSH_TOKEN',
    'CFSSH_ADMIN_TOKEN',
    'CFSSH_ACCESS_CLIENT_ID',
    'CFSSH_ACCESS_CLIENT_SECRET',
  ]) {
    delete env[k];
  }
  // 不读写真实的 ~/.cf-ssh-gateway
  env.HOME = path.join(TMP, 'home');
  if (!keepProxy) {
    for (const k of ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy']) {
      delete env[k];
    }
    env.NO_PROXY = '*';
    env.no_proxy = '*';
  }
  for (const [k, v] of Object.entries(extra)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env;
}

function runCli(args, { config = DEFAULT_CFG, env = {}, keepProxy = false, input, cwd } = {}) {
  const fullArgs = config ? [CLI, '--config', config, ...args] : [CLI, ...args];
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON, fullArgs, {
      env: cleanEnv(env, { keepProxy }),
      cwd: cwd || ROOT,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const outChunks = [];
    const errChunks = [];
    child.stdout.on('data', (c) => outChunks.push(c));
    child.stderr.on('data', (c) => errChunks.push(c));
    child.on('error', reject);
    child.on('close', (code, signal) => {
      const stdoutBuf = Buffer.concat(outChunks);
      const stderrBuf = Buffer.concat(errChunks);
      const stdout = stdoutBuf.toString('utf8');
      const stderr = stderrBuf.toString('utf8');
      // 任何情况下令牌都不应出现在输出中
      assert.ok(!stdout.includes(TOKEN), `stdout 泄露了 token: ${stdout.slice(0, 200)}`);
      assert.ok(!stderr.includes(TOKEN), `stderr 泄露了 token: ${stderr.slice(0, 200)}`);
      assert.ok(!stdout.includes(ADMIN_TOKEN), `stdout 泄露了 adminToken: ${stdout.slice(0, 200)}`);
      assert.ok(!stderr.includes(ADMIN_TOKEN), `stderr 泄露了 adminToken: ${stderr.slice(0, 200)}`);
      resolve({ code, signal, stdout, stderr, stdoutBuf, stderrBuf });
    });
    if (input !== undefined) child.stdin.write(input);
    child.stdin.end();
  });
}

function writeTmpCfg(name, obj) {
  const p = path.join(TMP, name);
  fs.writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  return p;
}

try {
  console.log(`使用 ${PYTHON} 测试 ${path.relative(ROOT, CLI)}`);

  // ================================================================
  console.log('\n基础命令与帮助');
  // ================================================================
  await t('--version 与 -v 输出 0.5.0', async () => {
    for (const flag of ['--version', '-v']) {
      const r = await runCli([flag], { config: null });
      assert.equal(r.code, 0);
      assert.equal(r.stdout, '0.5.0\n');
      assert.equal(r.stderr, '');
    }
  });

  await t('--help、-h、help、无参数、exec --help 输出总帮助', async () => {
    const base = await runCli(['--help'], { config: null });
    assert.equal(base.code, 0);
    assert.ok(base.stdout.startsWith('cfssh 0.5.0 —— cf-ssh-gateway 命令行客户端\n'));
    assert.ok(base.stdout.includes('环境变量 CFSSH_URL / CFSSH_TOKEN'));
    assert.equal(base.stderr, '');
    for (const args of [['-h'], ['help'], [], ['exec', '--help'], ['upload', '--help']]) {
      const r = await runCli(args, { config: null });
      assert.equal(r.code, 0, JSON.stringify(args));
      assert.equal(r.stdout, base.stdout, JSON.stringify(args));
      assert.equal(r.stderr, '', JSON.stringify(args));
    }
  });

  await t('未知命令报错', async () => {
    const r = await runCli(['nope-cmd']);
    assert.equal(r.code, 1);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, '未知命令: nope-cmd，运行 cfssh --help 查看用法\n');
  });

  await t('--config 缺值与不存在文件', async () => {
    const r1 = await runCli(['--config'], { config: null });
    assert.equal(r1.code, 1);
    assert.equal(r1.stderr, '--config 缺少值\n');

    const missing = path.join(TMP, 'no-such.json');
    const r2 = await runCli(['list'], { config: missing });
    assert.equal(r2.code, 1);
    assert.equal(r2.stderr, `客户端配置不存在: ${missing}\n`);

    // --config 不在第一个位置时不当全局选项，被子命令当未知参数拒绝
    const r3 = await runCli(['list', '--config', DEFAULT_CFG]);
    assert.equal(r3.code, 1);
    assert.equal(r3.stderr, '不支持的参数: --config\n');
  });

  // ================================================================
  console.log('\n参数解析');
  // ================================================================
  await t('重复参数、不支持的参数、缺值、flag 带值', async () => {
    let r = await runCli(['exec', '--json', '--json', 's', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '参数重复: --json\n');

    r = await runCli(['exec', '-c', 's', '--connection', 's2', '--command', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '参数重复: --connection\n');

    r = await runCli(['exec', '--unknown', 's', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '不支持的参数: --unknown\n');

    // 短选项不支持 =value
    r = await runCli(['exec', '-t=5', 's', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '不支持的参数: -t=5\n');

    r = await runCli(['exec', '--timeout']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '参数 --timeout 缺少值\n');

    r = await runCli(['exec', '--json=true', 's', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '参数 --json 不接受值\n');

    r = await runCli(['exec', '--json=', 's', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '参数 --json 不接受值\n');
  });

  await t('--name=value、-c/-t/-d 别名、单横线长名 -connection', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: 'ok\n', stderr: '' }));
    let r = await runCli(['exec', '--timeout=5000', '--directory=/var/log', '-c', 'srv1', '--command=pwd']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded.length, 1);
    assert.deepEqual(recorded[0].json, {
      connection: 'srv1',
      command: 'pwd',
      directory: '/var/log',
      timeoutMs: 5000,
    });

    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: 'ok\n', stderr: '' }));
    r = await runCli(['exec', '-t', '8000', '-d', '/tmp', '-connection', 'srv2', '--command', 'ls']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, {
      connection: 'srv2',
      command: 'ls',
      directory: '/tmp',
      timeoutMs: 8000,
    });
  });

  await t('-- 之后全当位置参数，选项写在连接名之后不生效', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: 'done\n', stderr: '' }));
    let r = await runCli(['exec', '--', '--weird-conn', '--json', 'echo', 'hi']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, 'done\n');
    assert.equal(recorded[0].json.connection, '--weird-conn');
    assert.equal(recorded[0].json.command, '--json echo hi');

    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: '--json\n', stderr: '' }));
    r = await runCli(['exec', 'srv1', 'echo', '--json', '--timeout', '1']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, '--json\n');
    assert.equal(recorded[0].json.connection, 'srv1');
    assert.equal(recorded[0].json.command, 'echo --json --timeout 1');
    assert.equal(recorded[0].json.timeoutMs, 30000);
  });

  await t('用了 -c/--connection 后不能再用位置参数写命令（和原来的 Node 版一致）', async () => {
    const r = await runCli(['exec', '-c', 'srv1', 'echo', 'hi']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '连接名 不能同时用命名参数和位置参数\n');
  });

  await t('数值校验与选项冲突', async () => {
    for (const bad of ['0', '-10', '1.5', 'abc', '']) {
      const r = await runCli(['exec', `--timeout=${bad}`, 'srv', 'id']);
      assert.equal(r.code, 1, `timeout=${bad}`);
      assert.equal(r.stderr, '--timeout 必须是正整数毫秒值\n');
    }
    let r = await runCli(['exec', '--no-cache', '--cache-ttl', '5000', 'srv', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--no-cache 和 --cache-ttl 不能同时使用\n');

    r = await runCli(['exec', '--pty', '--no-pty', 'srv', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--pty 和 --no-pty 不能同时使用\n');
  });

  // ================================================================
  console.log('\n配置、请求头与代理');
  // ================================================================
  await t('环境变量覆盖配置文件，并校验 User-Agent', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, []));
    const badCfg = writeTmpCfg('override.json', { url: 'https://wrong.invalid', token: 'wrong-token' });
    const envToken = 'z'.repeat(43);
    const r = await runCli(['list'], {
      config: badCfg,
      env: { CFSSH_URL: BASE_URL + '///', CFSSH_TOKEN: envToken },
    });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded.length, 1);
    assert.equal(recorded[0].headers['authorization'], `Bearer ${envToken}`);
    assert.equal(recorded[0].headers['user-agent'], 'cfssh/0.5.0');
  });

  await t('缺 token / 配置文件 JSON 损坏', async () => {
    const noTok = writeTmpCfg('no-token.json', { url: BASE_URL });
    let r = await runCli(['list'], { config: noTok });
    assert.equal(r.code, 1);
    assert.match(r.stderr, /^缺少网关地址或 token/);

    const badJson = writeTmpCfg('bad.json', '{not json');
    r = await runCli(['list'], { config: badJson });
    assert.equal(r.code, 1);
    assert.match(r.stderr, /^读取客户端配置失败:/);
    assert.ok(!r.stderr.includes('Traceback'));
  });

  await t('非本机 http 地址被拒，无效地址报错', async () => {
    const httpRemote = writeTmpCfg('http-remote.json', { url: 'http://example.com', token: TOKEN });
    let r = await runCli(['list'], { config: httpRemote });
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '网关地址必须是 https（本机地址除外）: http://example.com\n');

    for (const badUrl of ['example.com', 'https://', 'http://127.0.0.1:notaport', 'http://bad host']) {
      const p = writeTmpCfg('bad-url.json', { url: badUrl, token: TOKEN });
      r = await runCli(['list'], { config: p });
      assert.equal(r.code, 1, badUrl);
      assert.equal(r.stderr, `网关地址无效: ${badUrl}\n`, badUrl);
    }
  });

  await t('http://[::1]:port 被接受并可正常请求', async () => {
    const v6srv = http.createServer((req, res) => sendJson(res, 200, [{ name: 'v6' }]));
    let v6ok = false;
    try {
      await new Promise((resolve, reject) => {
        v6srv.once('error', reject);
        v6srv.listen(0, '::1', () => {
          v6ok = true;
          resolve();
        });
      });
    } catch {
      v6ok = false;
    }
    if (v6ok) {
      try {
        const v6url = `http://[::1]:${v6srv.address().port}`;
        const p = writeTmpCfg('v6.json', { url: v6url, token: TOKEN });
        const r = await runCli(['list'], { config: p });
        assert.equal(r.code, 0, r.stderr);
        assert.deepEqual(JSON.parse(r.stdout), [{ name: 'v6' }]);
      } finally {
        v6srv.close();
      }
    } else {
      // 无 IPv6 loopback 时至少验证 URL 校验不会拒绝 [::1]
      const p = writeTmpCfg('v6.json', { url: 'http://[::1]:1', token: TOKEN });
      const r = await runCli(['list'], { config: p });
      assert.equal(r.code, 1);
      assert.match(r.stderr, /^请求网关失败:/);
    }
  });

  await t('Access 两个头只在两个都配置时才发送', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, []));
    let r = await runCli(['list'], { env: { CFSSH_ACCESS_CLIENT_ID: 'cid-only' } });
    assert.equal(r.code, 0);
    assert.equal(recorded[0].headers['cf-access-client-id'], undefined);
    assert.equal(recorded[0].headers['cf-access-client-secret'], undefined);

    resetMock((rec, _req, res) => sendJson(res, 200, []));
    r = await runCli(['list'], { env: { CFSSH_ACCESS_CLIENT_SECRET: 'csec-only' } });
    assert.equal(r.code, 0);
    assert.equal(recorded[0].headers['cf-access-client-id'], undefined);
    assert.equal(recorded[0].headers['cf-access-client-secret'], undefined);

    resetMock((rec, _req, res) => sendJson(res, 200, []));
    r = await runCli(['list'], {
      env: { CFSSH_ACCESS_CLIENT_ID: 'cid-123', CFSSH_ACCESS_CLIENT_SECRET: 'csec-456' },
    });
    assert.equal(r.code, 0);
    assert.equal(recorded[0].headers['cf-access-client-id'], 'cid-123');
    assert.equal(recorded[0].headers['cf-access-client-secret'], 'csec-456');
  });

  await t('admin 命令使用 adminToken，缺 adminToken 时报错', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, []));
    let r = await runCli(['admin', 'list']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].headers['authorization'], `Bearer ${ADMIN_TOKEN}`);

    const noAdmin = writeTmpCfg('no-admin.json', { url: BASE_URL, token: TOKEN });
    r = await runCli(['admin', 'list'], { config: noAdmin });
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '该操作需要管理 token：设置 CFSSH_ADMIN_TOKEN 或在客户端配置里写 adminToken\n');
  });

  await t('即使设了 HTTPS_PROXY / HTTP_PROXY=http://127.0.0.1:1，访问本机网关也不走代理', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, [{ name: 'local-direct' }]));
    const r = await runCli(['list'], {
      keepProxy: true,
      env: {
        HTTPS_PROXY: 'http://127.0.0.1:1',
        HTTP_PROXY: 'http://127.0.0.1:1',
        https_proxy: 'http://127.0.0.1:1',
        http_proxy: 'http://127.0.0.1:1',
        NO_PROXY: undefined,
        no_proxy: undefined,
      },
    });
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), [{ name: 'local-direct' }]);
  });

  // ================================================================
  console.log('\nlist');
  // ================================================================
  await t('list 查询参数、键序保持与位置参数报错', async () => {
    resetMock((rec, _req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('[{"z":1,"a":2,"name":"机器A"}]');
    });
    let r = await runCli(['list', '--group', 'prod', '--tag', 'web']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].method, 'GET');
    assert.equal(recorded[0].path, '/v1/connections');
    assert.deepEqual(recorded[0].query, { group: 'prod', tag: 'web' });
    assert.equal(r.stdout, '[\n  {\n    "z": 1,\n    "a": 2,\n    "name": "机器A"\n  }\n]\n');

    r = await runCli(['list', 'extra']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, 'list 不接受位置参数\n');
  });

  // ================================================================
  console.log('\nexec');
  // ================================================================
  await t('exec 请求体字段：None 去掉、pty: false 保留、privilege/noCache/cacheTtl/timeoutMs 默认 30000', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: 'ok\n', stderr: '' }));
    let r = await runCli(['exec', 'web', 'uname -a']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { connection: 'web', command: 'uname -a', timeoutMs: 30000 });
    assert.deepEqual(Object.keys(recorded[0].json).sort(), ['command', 'connection', 'timeoutMs']);

    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: '', stderr: '' }));
    r = await runCli(['exec', '--no-pty', '--sudo', '--no-cache', 'web', 'id']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, {
      connection: 'web',
      command: 'id',
      timeoutMs: 30000,
      pty: false,
      privilege: 'sudo',
      noCache: true,
    });

    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: '', stderr: '' }));
    r = await runCli(['exec', '--pty', '--su', '--cache-ttl', '60000', '-t', '12000', 'web', 'whoami']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, {
      connection: 'web',
      command: 'whoami',
      timeoutMs: 12000,
      pty: true,
      privilege: 'su',
      cacheTtl: 60000,
    });
  });

  await t('exec --command、--command-file（拒绝 CRLF）、来源冲突、--sudo/--su 冲突', async () => {
    const lfFile = path.join(TMP, 'cmd-lf.sh');
    fs.writeFileSync(lfFile, 'echo 1\necho 2\n');
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: '1\n2\n', stderr: '' }));
    let r = await runCli(['exec', '--connection', 'web', '--command-file', lfFile]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].json.command, 'echo 1\necho 2\n');

    const crlfFile = path.join(TMP, 'cmd-crlf.sh');
    fs.writeFileSync(crlfFile, 'echo 1\r\necho 2\r\n');
    r = await runCli(['exec', '--connection', 'web', '--command-file', crlfFile]);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--command-file 必须使用 LF 换行，检测到 CRLF\n');

    r = await runCli(['exec', '--command', 'id', 'web', 'uname']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--command、--command-file 和位置参数命令只能用一种\n');

    r = await runCli(['exec', '--connection', 'web', '--command', 'id', '--command-file', lfFile]);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--command、--command-file 和位置参数命令只能用一种\n');

    r = await runCli(['exec', '--sudo', '--su', 'web', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--sudo 和 --su 不能同时使用\n');
  });

  await t('exec 普通输出与 --json 输出：正常、非零退出、truncated、timedOut、signal、abnormal', async () => {
    // 1. 正常
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: 'out1\n', stderr: 'warn1\n' }));
    let r = await runCli(['exec', 'web', 'cmd']);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, 'out1\n');
    assert.equal(r.stderr, 'warn1\n');

    r = await runCli(['exec', '--json', 'web', 'cmd']);
    assert.equal(r.code, 0);
    assert.deepEqual(JSON.parse(r.stdout), { exitCode: 0, stdout: 'out1\n', stderr: 'warn1\n' });

    // 2. 非零退出码
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 7, stdout: 'o', stderr: 'e' }));
    r = await runCli(['exec', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.equal(r.stdout, 'o');
    assert.equal(r.stderr, 'e[remote] 命令退出码 7\n');

    r = await runCli(['exec', '--json', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), { exitCode: 7, stdout: 'o', stderr: 'e' });

    // 3. truncated
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: 'big', stderr: '', truncated: true }));
    r = await runCli(['exec', 'web', 'cmd']);
    assert.equal(r.code, 0);
    assert.equal(r.stdout, 'big');
    assert.equal(r.stderr, '[cfssh] 每路输出超过 2 MiB，已截断\n');

    r = await runCli(['exec', '--json', 'web', 'cmd']);
    assert.equal(r.code, 0);
    assert.deepEqual(JSON.parse(r.stdout), { exitCode: 0, stdout: 'big', stderr: '', truncated: true });

    // 4. timedOut
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: null, stdout: 'part', stderr: '', timedOut: true }));
    r = await runCli(['exec', '--timeout', '1500', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.equal(r.stdout, 'part');
    assert.equal(r.stderr, '命令执行超时（1500ms）\n');

    r = await runCli(['exec', '--json', '--timeout', '1500', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), {
      exitCode: 1,
      stdout: 'part',
      stderr: '',
      error: '命令执行超时（1500ms）',
    });

    // 5. signal
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: null, stdout: '', stderr: '', signal: 'KILL' }));
    r = await runCli(['exec', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '[remote] 命令被信号终止: KILL\n');

    r = await runCli(['exec', '--json', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), {
      exitCode: 1,
      stdout: '',
      stderr: '',
      error: '[remote] 命令被信号终止: KILL',
    });

    // 6. abnormal
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: null, stdout: '', stderr: '', abnormal: true }));
    r = await runCli(['exec', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '[remote] 会话异常终止（无退出状态）\n');

    r = await runCli(['exec', '--json', 'web', 'cmd']);
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), {
      exitCode: 1,
      stdout: '',
      stderr: '',
      error: '[remote] 会话异常终止（无退出状态）',
    });
  });

  await t('exec 网关报错带 fingerprint / hop / host / port（含 hop: null）', async () => {
    const fp = 'SHA256:TestFingerprint1234567890';
    // hop 为 null（目标机未登记）
    resetMock((rec, _req, res) =>
      sendJson(res, 412, {
        error: '主机公钥未登记',
        fingerprint: fp,
        keyType: 'ssh-ed25519',
        hop: null,
        host: 'target.internal',
        port: 22,
      }),
    );
    let r = await runCli(['exec', '--json', 'web', 'id']);
    assert.equal(r.code, 1);
    const j1 = JSON.parse(r.stdout);
    assert.deepEqual(j1, {
      exitCode: 1,
      stdout: '',
      stderr: '主机公钥未登记',
      fingerprint: fp,
      hop: null,
      host: 'target.internal',
      port: 22,
    });
    assert.ok(Object.prototype.hasOwnProperty.call(j1, 'hop'));

    // 非 --json 输出第二行「收到的指纹」
    r = await runCli(['exec', 'web', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr, `主机公钥未登记\n收到的指纹: ${fp}（ssh-ed25519）\n`);

    // hop 为跳板机且无 keyType
    resetMock((rec, _req, res) =>
      sendJson(res, 412, {
        error: '跳板 bastion 未登记',
        fingerprint: fp,
        hop: 'bastion',
        host: '10.0.0.1',
        port: 2222,
      }),
    );
    r = await runCli(['exec', '--json', 'web', 'id']);
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.stdout), {
      exitCode: 1,
      stdout: '',
      stderr: '跳板 bastion 未登记',
      fingerprint: fp,
      hop: 'bastion',
      host: '10.0.0.1',
      port: 2222,
    });

    r = await runCli(['exec', 'web', 'id']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, `跳板 bastion 未登记\n收到的指纹: ${fp}\n`);
  });

  // ================================================================
  console.log('\nHTTP 错误、非 JSON 响应体与重定向');
  // ================================================================
  await t('非 JSON 错误体截断至 500 字符、空错误体回退 HTTP 状态、403 无 error、5xx', async () => {
    const longHtml = '<html>' + 'E'.repeat(700) + '</html>';
    resetMock((rec, _req, res) => {
      res.writeHead(502, { 'content-type': 'text/html' });
      res.end(longHtml);
    });
    let r = await runCli(['list']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, longHtml.slice(0, 500) + '\n');

    resetMock((rec, _req, res) => {
      res.writeHead(503);
      res.end('');
    });
    r = await runCli(['list']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, 'HTTP 503\n');

    resetMock((rec, _req, res) => {
      res.writeHead(403, { 'content-type': 'application/json' });
      res.end('{}');
    });
    r = await runCli(['list']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '被 Cloudflare Access 拒绝\n');

    resetMock((rec, _req, res) => sendJson(res, 500, { error: '内部故障' }));
    r = await runCli(['list']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '内部故障\n');
  });

  await t('302 重定向不跟随，目标端口收不到请求，报错文字正确', async () => {
    let targetHits = 0;
    const other = http.createServer((req, res) => {
      targetHits++;
      sendJson(res, 200, { leaked: true });
    });
    await new Promise((resolve) => other.listen(0, '127.0.0.1', resolve));
    const otherUrl = `http://127.0.0.1:${other.address().port}/stolen`;
    try {
      resetMock((rec, _req, res) => {
        res.writeHead(302, { location: otherUrl });
        res.end();
      });
      const r = await runCli(['list']);
      assert.equal(r.code, 1);
      assert.equal(r.stderr, '请求网关失败: 网关返回了重定向，已拒绝跟随\n');
      assert.equal(targetHits, 0);
    } finally {
      other.close();
    }
  });

  // ================================================================
  console.log('\n上传');
  // ================================================================
  await t('单文件上传：fileId 算法一致、整数 mtime、查询参数、Content-Type 与内容', async () => {
    const f = path.join(TMP, 'up-single.bin');
    const content = Buffer.from('hello 上传 🚀\n', 'utf8');
    fs.writeFileSync(f, content);
    const st = fs.statSync(f);
    const expectedMtime = Math.floor(st.mtimeMs);
    const expectedFileId = crypto
      .createHash('sha256')
      .update([os.hostname(), fs.realpathSync(f), st.size, expectedMtime, st.ino].join('\0'))
      .digest('base64url')
      .slice(0, 32);

    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') return sendJson(res, 200, { offset: rec.body.length });
      return sendJson(res, 404, { error: 'unexpected' });
    });
    const r = await runCli(['upload', '--no-cache', 'web', f, '/remote/up-single.bin']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, 'File uploaded successfully\n');
    assert.equal(recorded.length, 2);

    const prep = recorded[0];
    assert.equal(prep.method, 'POST');
    assert.equal(prep.path, '/v1/upload/prepare');
    assert.equal(prep.json.connection, 'web');
    assert.equal(prep.json.noCache, true);
    assert.equal(prep.json.path, '/remote/up-single.bin');
    assert.equal(prep.json.size, content.length);
    assert.equal(prep.json.mtime, expectedMtime);
    assert.ok(Number.isInteger(prep.json.mtime));
    assert.equal(prep.json.fileId.length, 32);
    assert.equal(prep.json.fileId, expectedFileId);

    const put = recorded[1];
    assert.equal(put.method, 'PUT');
    assert.equal(put.path, '/v1/upload');
    assert.equal(put.headers['content-type'], 'application/octet-stream');
    assert.equal(put.query.connection, 'web');
    assert.equal(put.query.noCache, 'true');
    assert.equal(put.query.offset, '0');
    assert.equal(put.query.final, '1');
    assert.equal(put.query.fileId, expectedFileId);
    assert.ok(put.body.equals(content));
  });

  await t('超过 32 MiB 文件分两块上传', async () => {
    const CHUNK = 32 * 1024 * 1024;
    const f = path.join(TMP, 'big-upload.bin');
    const tail = Buffer.from('tail-marker-1234567890');
    const bigBuf = Buffer.alloc(CHUNK + tail.length, 0x41);
    tail.copy(bigBuf, CHUNK);
    fs.writeFileSync(f, bigBuf);

    let received = [];
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') {
        const off = Number(rec.query.offset);
        received.push({ off, final: rec.query.final, len: rec.body.length, endSlice: rec.body.subarray(-tail.length) });
        return sendJson(res, 200, { offset: off + rec.body.length });
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    const r = await runCli(['upload', 'web', f, '/remote/big.bin']);
    fs.unlinkSync(f);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(received.length, 2);
    assert.equal(received[0].off, 0);
    assert.equal(received[0].final, '0');
    assert.equal(received[0].len, CHUNK);
    assert.equal(received[1].off, CHUNK);
    assert.equal(received[1].final, '1');
    assert.equal(received[1].len, tail.length);
    assert.ok(received[1].endSlice.equals(tail));
  });

  await t('0 字节文件发送一次 PUT（offset=0&final=1，空体，Content-Length: 0）', async () => {
    const f = path.join(TMP, 'empty-up.bin');
    fs.writeFileSync(f, '');
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') return sendJson(res, 200, { offset: 0 });
      return sendJson(res, 404, { error: 'unexpected' });
    });
    const r = await runCli(['upload', 'web', f, '/remote/empty']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded.length, 2);
    const put = recorded[1];
    assert.equal(put.method, 'PUT');
    assert.equal(put.query.offset, '0');
    assert.equal(put.query.final, '1');
    assert.equal(put.headers['content-type'], 'application/octet-stream');
    assert.equal(put.headers['content-length'], '0');
    assert.equal(put.body.length, 0);
  });

  await t('上传 409 expectedOffset > 0 跳过偏移重传，expectedOffset=0 重新 prepare', async () => {
    const f = path.join(TMP, 'conflict-up.bin');
    fs.writeFileSync(f, '0123456789');

    // expectedOffset = 4：不重新 prepare，直接从 offset=4 续传
    let putCount = 0;
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') {
        putCount++;
        if (putCount === 1) return sendJson(res, 409, { error: 'offset mismatch', expectedOffset: 4 });
        return sendJson(res, 200, { offset: 10 });
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    let r = await runCli(['upload', 'web', f, '/remote/c1']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(
      recorded.map((x) => `${x.method} ${x.path}${x.query.offset !== undefined ? '@' + x.query.offset : ''}`),
      ['POST /v1/upload/prepare', 'PUT /v1/upload@0', 'PUT /v1/upload@4'],
    );
    assert.equal(recorded[2].body.toString('utf8'), '456789');

    // expectedOffset = 0：重新 prepare
    putCount = 0;
    let prepCount = 0;
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') {
        prepCount++;
        return sendJson(res, 200, { offset: prepCount === 1 ? 3 : 0 });
      }
      if (rec.path === '/v1/upload') {
        putCount++;
        if (putCount === 1) return sendJson(res, 409, { error: 'reset', expectedOffset: 0 });
        return sendJson(res, 200, { offset: 10 });
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    r = await runCli(['upload', 'web', f, '/remote/c2']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(
      recorded.map((x) => `${x.method} ${x.path}${x.query.offset !== undefined ? '@' + x.query.offset : ''}`),
      ['POST /v1/upload/prepare', 'PUT /v1/upload@3', 'POST /v1/upload/prepare', 'PUT /v1/upload@0'],
    );
    assert.equal(recorded[3].body.toString('utf8'), '0123456789');
  });

  await t('上传遇到 5xx 后等待并重新 prepare 续传；超过重试次数报错', async () => {
    const f = path.join(TMP, 'retry-up.bin');
    fs.writeFileSync(f, 'abcdef');

    // 失败一次 502 后成功
    let putAttempt = 0;
    let prepAttempt = 0;
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') {
        prepAttempt++;
        return sendJson(res, 200, { offset: prepAttempt === 1 ? 0 : 2 });
      }
      if (rec.path === '/v1/upload') {
        putAttempt++;
        if (putAttempt === 1) return sendJson(res, 502, { error: 'bad gateway' });
        return sendJson(res, 200, { offset: 6 });
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    let r = await runCli(['upload', 'web', f, '/remote/retry1']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(prepAttempt, 2);
    assert.equal(putAttempt, 2);
    assert.equal(recorded[3].query.offset, '2');
    assert.equal(recorded[3].body.toString('utf8'), 'cdef');

    // 持续 502 超过 RETRIES (3) 次重试后报错
    let failPuts = 0;
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') {
        failPuts++;
        return sendJson(res, 502, { error: 'still down' });
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    r = await runCli(['upload', 'web', f, '/remote/retry-fail']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, 'still down\n');
    assert.equal(failPuts, 4); // 初次 + 3 次重试
  });

  await t('递归上传：mkdirp 顺序、指向文件的符号链接上传、指向目录的跳过；本地类型错误', async () => {
    const tree = path.join(TMP, 'up-tree');
    fs.mkdirSync(path.join(tree, 'b_dir', 'deep'), { recursive: true });
    fs.mkdirSync(path.join(tree, 'a_dir'), { recursive: true });
    fs.writeFileSync(path.join(tree, 'root.txt'), 'R');
    fs.writeFileSync(path.join(tree, 'a_dir', '1.txt'), 'A1');
    fs.writeFileSync(path.join(tree, 'b_dir', 'deep', '2.txt'), 'B2');
    fs.symlinkSync(path.join(tree, 'root.txt'), path.join(tree, 'link-file'));
    fs.symlinkSync(path.join(tree, 'b_dir'), path.join(tree, 'link-dir'));

    const mkdirs = [];
    const uploaded = {};
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/fs/mkdirp') {
        mkdirs.push(rec.json.path);
        return sendJson(res, 200, { ok: true });
      }
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') {
        uploaded[rec.query.path] = rec.body.toString('utf8');
        return sendJson(res, 200, { offset: rec.body.length });
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    let r = await runCli(['upload', '--recursive', 'web', tree, '/dst/tree/']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, 'Directory uploaded successfully (4 files)\n');
    assert.deepEqual(mkdirs, ['/dst/tree/', '/dst/tree/a_dir', '/dst/tree/b_dir', '/dst/tree/b_dir/deep']);
    assert.deepEqual(uploaded, {
      '/dst/tree/a_dir/1.txt': 'A1',
      '/dst/tree/b_dir/deep/2.txt': 'B2',
      '/dst/tree/link-file': 'R',
      '/dst/tree/root.txt': 'R',
    });

    // 本地不是文件 / 不是目录
    r = await runCli(['upload', 'web', tree, '/dst/x']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, `本地文件不存在或不是普通文件: ${tree}\n`);

    const singleFile = path.join(tree, 'root.txt');
    r = await runCli(['upload', '--recursive', 'web', singleFile, '/dst/x']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, `本地路径不是目录: ${singleFile}\n`);

    r = await runCli(['upload', '--json', 'web', path.join(TMP, 'missing-up'), '/dst/x']);
    assert.equal(r.code, 1);
    assert.equal(JSON.parse(r.stdout).exitCode, 1);
    assert.match(JSON.parse(r.stdout).stderr, /本地文件不存在或不是普通文件/);
  });

  // ================================================================
  console.log('\n下载');
  // ================================================================
  await t('单文件下载（含无目录相对路径 dirname="."）与临时文件清理', async () => {
    const dlDir = path.join(TMP, 'dl-basic');
    fs.mkdirSync(dlDir, { recursive: true });
    const payload = Buffer.from('downloaded 内容 🎉\n', 'utf8');
    resetMock((rec, _req, res) => {
      assert.equal(rec.path, '/v1/download');
      assert.equal(rec.query.offset, '0');
      res.writeHead(200, {
        'content-length': String(payload.length),
        'x-file-size': String(payload.length),
        'x-file-mtime': '1700000000123',
      });
      res.end(payload);
    });
    const r = await runCli(['download', 'web', '/r/a.txt', 'rel-file.txt'], { cwd: dlDir });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, 'File downloaded successfully\n');
    assert.ok(fs.readFileSync(path.join(dlDir, 'rel-file.txt')).equals(payload));
    assert.ok(!fs.existsSync(path.join(dlDir, '.rel-file.txt.cfssh-part')));
    assert.ok(!fs.existsSync(path.join(dlDir, '.rel-file.txt.cfssh-meta')));
  });

  await t('下载断点续传（已有 .cfssh-part + .cfssh-meta）', async () => {
    const dlDir = path.join(TMP, 'dl-resume');
    fs.mkdirSync(dlDir, { recursive: true });
    const full = Buffer.from('0123456789abcdefghij');
    const dst = path.join(dlDir, 'resumed.bin');
    fs.writeFileSync(path.join(dlDir, '.resumed.bin.cfssh-part'), full.subarray(0, 8));
    fs.writeFileSync(
      path.join(dlDir, '.resumed.bin.cfssh-meta'),
      JSON.stringify({ remote: '/r/resumed.bin', size: full.length, mtime: 1700000111222 }),
    );
    resetMock((rec, _req, res) => {
      const off = Number(rec.query.offset);
      const slice = full.subarray(off);
      res.writeHead(200, {
        'content-length': String(slice.length),
        'x-file-size': String(full.length),
        'x-file-mtime': '1700000111222',
      });
      res.end(slice);
    });
    const r = await runCli(['download', 'web', '/r/resumed.bin', dst]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded.length, 1);
    assert.equal(recorded[0].query.offset, '8');
    assert.ok(fs.readFileSync(dst).equals(full));
    assert.ok(!fs.existsSync(path.join(dlDir, '.resumed.bin.cfssh-part')));
    assert.ok(!fs.existsSync(path.join(dlDir, '.resumed.bin.cfssh-meta')));
  });

  await t('远端 size/mtime 变更或返回 416 时丢弃旧临时文件从头下载', async () => {
    const dlDir = path.join(TMP, 'dl-reset');
    fs.mkdirSync(dlDir, { recursive: true });
    const newData = Buffer.from('NEW-CONTENT-12345');

    // 1. mtime 改变
    const dst1 = path.join(dlDir, 'changed.bin');
    fs.writeFileSync(path.join(dlDir, '.changed.bin.cfssh-part'), 'OLD');
    fs.writeFileSync(
      path.join(dlDir, '.changed.bin.cfssh-meta'),
      JSON.stringify({ remote: '/r/changed', size: newData.length, mtime: 1000 }),
    );
    resetMock((rec, _req, res) => {
      const off = Number(rec.query.offset);
      const slice = newData.subarray(off);
      res.writeHead(200, {
        'content-length': String(slice.length),
        'x-file-size': String(newData.length),
        'x-file-mtime': '2000',
      });
      res.end(slice);
    });
    let r = await runCli(['download', 'web', '/r/changed', dst1]);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(
      recorded.map((x) => x.query.offset),
      ['3', '0'],
    );
    assert.ok(fs.readFileSync(dst1).equals(newData));

    // 2. 416 清理后从头下载
    const dst2 = path.join(dlDir, 'r416.bin');
    fs.writeFileSync(path.join(dlDir, '.r416.bin.cfssh-part'), 'TOO-LONG-PART-DATA-XXXXXX');
    fs.writeFileSync(
      path.join(dlDir, '.r416.bin.cfssh-meta'),
      JSON.stringify({ remote: '/r/416', size: 100, mtime: 2000 }),
    );
    resetMock((rec, _req, res) => {
      const off = Number(rec.query.offset);
      if (off > 0) return sendJson(res, 416, { error: 'range not satisfiable' });
      res.writeHead(200, {
        'content-length': String(newData.length),
        'x-file-size': String(newData.length),
        'x-file-mtime': '2000',
      });
      res.end(newData);
    });
    r = await runCli(['download', 'web', '/r/416', dst2]);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(
      recorded.map((x) => x.query.offset),
      ['25', '0'],
    );
    assert.ok(fs.readFileSync(dst2).equals(newData));
  });

  await t('下载中途断开连接后自动续传；大小校验失败；本地目录/目标校验', async () => {
    const dlDir = path.join(TMP, 'dl-drop');
    fs.mkdirSync(dlDir, { recursive: true });
    const full = Buffer.alloc(128 * 1024, 0x62);
    Buffer.from('END-MARKER').copy(full, full.length - 10);
    const dst = path.join(dlDir, 'dropped.bin');
    let attempt = 0;
    resetMock((rec, req, res) => {
      attempt++;
      const off = Number(rec.query.offset);
      const rest = full.subarray(off);
      res.writeHead(200, {
        'content-length': String(rest.length),
        'x-file-size': String(full.length),
        'x-file-mtime': '1700000222333',
      });
      if (attempt === 1) {
        res.write(rest.subarray(0, 40000), () => {
          req.socket.destroy();
        });
        return;
      }
      res.end(rest);
    });
    let r = await runCli(['download', 'web', '/r/drop', dst]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded.length, 2);
    assert.equal(recorded[0].query.offset, '0');
    assert.equal(Number(recorded[1].query.offset), 40000);
    assert.ok(fs.readFileSync(dst).equals(full));

    // 大小校验失败：服务端干净返回不足的数据，重试后报错
    const dstBad = path.join(dlDir, 'badsize.bin');
    resetMock((rec, _req, res) => {
      const off = Number(rec.query.offset);
      const body = off === 0 ? Buffer.from('1234') : Buffer.alloc(0);
      res.writeHead(200, {
        'content-length': String(body.length),
        'x-file-size': '100',
        'x-file-mtime': '1700000333444',
      });
      res.end(body);
    });
    r = await runCli(['download', 'web', '/r/badsize', dstBad]);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '下载大小校验失败: 4/100\n');

    // 本地目录不存在
    const noDir = path.join(TMP, 'no-such-dir', 'f.txt');
    r = await runCli(['download', 'web', '/r/x', noDir]);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, `本地目录不存在: ${path.dirname(noDir)}\n`);

    // 本地目标是目录
    r = await runCli(['download', 'web', '/r/x', dlDir]);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, `本地目标是目录: ${dlDir}\n`);
  });

  await t('下载总超时限制（慢响应滴流超时触发下载中断）', async () => {
    const dlDir = path.join(TMP, 'dl-timeout');
    fs.mkdirSync(dlDir, { recursive: true });
    const timers = [];
    resetMock((rec, req, res) => {
      res.writeHead(200, {
        'x-file-size': '10000',
        'x-file-mtime': '1700000444555',
      });
      let sent = 0;
      const iv = setInterval(() => {
        if (res.destroyed || req.socket.destroyed || sent >= 20) {
          clearInterval(iv);
          return;
        }
        res.write('ab');
        sent++;
      }, 250);
      timers.push(iv);
      req.on('close', () => clearInterval(iv));
    });
    const t0 = Date.now();
    const r = await runCli(['download', '--timeout', '1000', 'web', '/r/slow', path.join(dlDir, 'slow.bin')]);
    for (const iv of timers) clearInterval(iv);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /^下载中断: /);
    assert.ok(Date.now() - t0 < 5000, '总超时应很快中止，不应无限等待');
  });

  await t('递归下载正常情况与非法路径防护（../x、a/../../x、a\\b、空段、绝对路径、NUL）', async () => {
    const dst = path.join(TMP, 'dl-tree');
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/fs/walk') {
        return sendJson(res, 200, {
          dirs: ['sub', 'sub/deep'],
          files: [
            { path: 'top.txt', size: 3, mtime: 1 },
            { path: 'sub/deep/leaf.txt', size: 4, mtime: 2 },
          ],
        });
      }
      if (rec.path === '/v1/download') {
        const content = rec.query.path.endsWith('top.txt') ? 'TOP' : 'LEAF';
        res.writeHead(200, {
          'content-length': String(content.length),
          'x-file-size': String(content.length),
          'x-file-mtime': '10',
        });
        return res.end(content);
      }
      return sendJson(res, 404, { error: 'unexpected' });
    });
    let r = await runCli(['download', '--recursive', 'web', '/remote/tree/', dst]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, 'Directory downloaded successfully (2 files)\n');
    assert.equal(fs.readFileSync(path.join(dst, 'top.txt'), 'utf8'), 'TOP');
    assert.equal(fs.readFileSync(path.join(dst, 'sub', 'deep', 'leaf.txt'), 'utf8'), 'LEAF');

    // 非法路径测试
    const badPaths = ['../x', 'a/../../x', 'a\\b', 'a//b', '', '/etc/passwd', '.', 'a\0b'];
    for (let i = 0; i < badPaths.length; i++) {
      const bad = badPaths[i];
      const box = path.join(TMP, `dl-escape-${i}`);
      fs.mkdirSync(box, { recursive: true });
      const targetDir = path.join(box, 'out');
      resetMock((rec, _req, res) => {
        if (rec.path === '/v1/fs/walk') {
          return sendJson(res, 200, { dirs: [], files: [{ path: bad, size: 1, mtime: 1 }] });
        }
        return sendJson(res, 500, { error: 'should never download' });
      });
      r = await runCli(['download', '--recursive', 'web', '/r', targetDir]);
      assert.equal(r.code, 1, `bad=${JSON.stringify(bad)}`);
      assert.match(r.stderr, /远端返回了非法路径，已中止:|远端路径会写到目标目录之外，已中止:/, `bad=${JSON.stringify(bad)}`);
      assert.equal(recorded.length, 1, '不应发出下载请求');
      assert.deepEqual(fs.readdirSync(box), [], '目标目录外与目标目录本身都不应创建任何文件');
    }
  });

  // ================================================================
  console.log('\ntrust-host 与 stop-daemon');
  // ================================================================
  await t('trust-host added / exists 两种输出及参数校验', async () => {
    const fp = 'SHA256:AbCdEf123456';
    resetMock((rec, _req, res) => sendJson(res, 200, { result: 'added', keyType: 'ssh-ed25519', fingerprint: fp }));
    let r = await runCli(['trust-host', '--fingerprint', fp, '--key-type', 'ssh-ed25519', 'web']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, `已登记 ssh-ed25519 ${fp}\n`);
    assert.deepEqual(recorded[0].json, { connection: 'web', fingerprint: fp, keyType: 'ssh-ed25519' });

    resetMock((rec, _req, res) => sendJson(res, 200, { result: 'exists', keyType: 'ssh-ed25519', fingerprint: fp }));
    r = await runCli(['trust-host', '--fingerprint', fp, 'web']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, `该公钥已登记，无需重复（ssh-ed25519 ${fp}）\n`);
    assert.deepEqual(recorded[0].json, { connection: 'web', fingerprint: fp });

    r = await runCli(['trust-host', 'web']);
    assert.equal(r.code, 1);
    assert.equal(r.stderr, '--fingerprint 必填，且必须放在连接名之前\n');
  });

  await t('stop-daemon 两种输出与可选连接名', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, { closed: ['web-1', 'web-2'] }));
    let r = await runCli(['stop-daemon']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, {});
    assert.equal(r.stdout, '已关闭网关上的缓存连接: web-1, web-2\n');

    resetMock((rec, _req, res) => sendJson(res, 200, { closed: [] }));
    r = await runCli(['stop-daemon', 'web-1']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { connection: 'web-1' });
    assert.equal(r.stdout, '网关上没有缓存连接\n');

    // 有后台命令在跑的机器不断开：单独说明，不说成「没有缓存连接」
    resetMock((rec, _req, res) => sendJson(res, 200, { closed: ['web-1'], busy: ['web-2'] }));
    r = await runCli(['stop-daemon']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, '已关闭网关上的缓存连接: web-1\n有后台命令在跑，没有断开: web-2\n');
    resetMock((rec, _req, res) => sendJson(res, 200, { closed: [], busy: ['web-1'] }));
    r = await runCli(['stop-daemon', 'web-1']);
    assert.equal(r.stdout, '有后台命令在跑，没有断开: web-1\n');
  });

  // ================================================================
  console.log('\nadmin 管理命令');
  // ================================================================
  await t('admin list / known-hosts / probe / rm', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, [{ name: 'a' }]));
    let r = await runCli(['admin', 'list']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].path, '/v1/admin/connections');
    assert.deepEqual(JSON.parse(r.stdout), [{ name: 'a' }]);

    resetMock((rec, _req, res) => sendJson(res, 200, [{ host: '1.2.3.4', port: 22 }]));
    r = await runCli(['admin', 'known-hosts']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].path, '/v1/admin/known-hosts');
    assert.deepEqual(JSON.parse(r.stdout), [{ host: '1.2.3.4', port: 22 }]);

    resetMock((rec, _req, res) => sendJson(res, 200, { ok: true, fingerprint: 'SHA256:xyz' }));
    r = await runCli(['admin', 'probe', 'srv']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].path, '/v1/admin/probe');
    assert.deepEqual(recorded[0].json, { connection: 'srv' });
    assert.deepEqual(JSON.parse(r.stdout), { ok: true, fingerprint: 'SHA256:xyz' });

    resetMock((rec, _req, res) => sendJson(res, 200, { ok: true }));
    r = await runCli(['admin', 'rm', 'a/b c']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].method, 'DELETE');
    assert.equal(recorded[0].rawUrl, '/v1/admin/connections/a%2Fb%20c');
    assert.equal(r.stdout, '已删除 a/b c\n');
  });

  await t('admin put --file（读取 privateKeyPath、连接名 URL 编码、保留显式 null、新建/更新输出）', async () => {
    const keyFile = path.join(TMP, 'fake_id_ed25519');
    fs.writeFileSync(keyFile, '-----BEGIN KEY-----\nLINE2\n-----END KEY-----\n');
    const connFile = path.join(TMP, 'conn.json');
    fs.writeFileSync(
      connFile,
      JSON.stringify({
        host: '10.0.0.2',
        port: 22,
        username: 'ops',
        privateKeyPath: keyFile,
        expectedUpdatedAt: null,
      }),
    );

    resetMock((rec, _req, res) => sendJson(res, 200, { created: true }));
    let r = await runCli(['admin', 'put', '--file', connFile, "prod/web 1!*'()"]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, "已新建 prod/web 1!*'()\n");
    assert.equal(recorded[0].method, 'PUT');
    assert.equal(recorded[0].rawUrl, "/v1/admin/connections/prod%2Fweb%201!*'()");
    assert.equal(recorded[0].json.privateKeyPath, undefined);
    assert.equal(recorded[0].json.privateKey, '-----BEGIN KEY-----\nLINE2\n-----END KEY-----\n');
    assert.strictEqual(recorded[0].json.expectedUpdatedAt, null);

    resetMock((rec, _req, res) => sendJson(res, 200, { created: false }));
    r = await runCli(['admin', 'put', '--file', connFile, 'prod']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, '已更新 prod\n');
  });

  await t('admin forget-host（默认端口 22、数字端口、无法解析的端口发 null）', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, { deleted: 2 }));
    let r = await runCli(['admin', 'forget-host', '--host', '10.0.0.5']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { host: '10.0.0.5', port: 22 });
    assert.equal(r.stdout, '已删除 2 条主机公钥记录\n');

    resetMock((rec, _req, res) => sendJson(res, 200, { deleted: 1 }));
    r = await runCli(['admin', 'forget-host', '--host', '10.0.0.5', '--port', '2222', '--key-type', 'ssh-ed25519']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { host: '10.0.0.5', port: 2222, keyType: 'ssh-ed25519' });

    resetMock((rec, _req, res) => sendJson(res, 200, { deleted: 0 }));
    r = await runCli(['admin', 'forget-host', '--host', '10.0.0.5', '--port', 'not-a-num']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { host: '10.0.0.5', port: null });
    assert.ok(Object.prototype.hasOwnProperty.call(recorded[0].json, 'port'));
  });

  await t('admin audit（时间格式、倒序输出、终端命令缩进、hidden 与截断提示）', async () => {
    resetMock((rec, _req, res) =>
      sendJson(res, 200, [
        {
          ts: 1700000000123,
          actor: 'admin',
          action: 'terminal',
          connection: 'web-1',
          outcome: 'closed',
          detail: '12s',
          command_count: 5,
          commands: [
            { ts: 1700000001005, outcome: 'ok', detail: 'ls -la' },
            { ts: 1700000002050, outcome: 'hidden', detail: 'Password:' },
          ],
        },
        {
          ts: 1700000000000,
          actor: 'tok:ci',
          action: 'list',
          connection: null,
          outcome: 'ok',
          detail: null,
        },
      ]),
    );
    const r = await runCli(['admin', 'audit', '--limit', '10', '--connection', 'web-1']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].query, { limit: '10', connection: 'web-1' });
    const expected = [
      '2023-11-14T22:13:20.000Z  tok:ci  list  -  ok  ',
      '2023-11-14T22:13:20.123Z  admin  terminal  web-1  closed  12s',
      '    2023-11-14T22:13:21.005Z  ls -la',
      '    2023-11-14T22:13:22.050Z  （不回显输入，未记录）Password:',
      '    …共 5 条命令，这里只列最近 2 条',
      '',
    ].join('\n');
    assert.equal(r.stdout, expected);
  });

  // ================================================================
  console.log('\ninit 初始化配置');
  // ================================================================
  await t('init 管道读 token、权限 0700/0600、太短报错、已存在需 --force 且覆盖时修正权限、必须 --token-stdin', async () => {
    const initDir = path.join(TMP, 'init-new-dir', 'nested');
    const cfgFile = path.join(initDir, 'client.json');
    const initToken = 't'.repeat(40);

    // 缺少 --token-stdin
    let r = await runCli(['init', '--url', 'https://gw.example.com', '--config', cfgFile], { config: null });
    assert.equal(r.code, 1);
    assert.equal(r.stderr, 'token 只从标准输入读取（--token-stdin），避免出现在命令历史里\n');

    // token 太短
    r = await runCli(['init', '--url', 'https://gw.example.com', '--token-stdin', '--config', cfgFile], {
      config: null,
      input: 'short-token\n',
    });
    assert.equal(r.code, 1);
    assert.equal(r.stderr, 'token 太短\n');

    // 正常写入（全局 --config 会被 init 忽略，使用自己的 --config）
    r = await runCli(
      ['--config', path.join(TMP, 'ignored.json'), 'init', '--url', 'https://gw.example.com///', '--token-stdin', '--config', cfgFile],
      { config: null, input: `  ${initToken}\n  ` },
    );
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout, `已写入 ${cfgFile}\n`);
    assert.ok(!r.stdout.includes(initToken) && !r.stderr.includes(initToken));
    assert.deepEqual(JSON.parse(fs.readFileSync(cfgFile, 'utf8')), {
      url: 'https://gw.example.com',
      token: initToken,
    });
    assert.equal(fs.statSync(initDir).mode & 0o777, 0o700);
    assert.equal(fs.statSync(path.dirname(initDir)).mode & 0o777, 0o700);
    assert.equal(fs.statSync(cfgFile).mode & 0o777, 0o600);

    // 已存在不加 --force 报错
    r = await runCli(['init', '--url', 'https://gw2.example.com', '--token-stdin', '--config', cfgFile], {
      config: null,
      input: initToken + '\n',
    });
    assert.equal(r.code, 1);
    assert.equal(r.stderr, `配置已存在: ${cfgFile}（覆盖请加 --force）\n`);

    // 故意改松权限为 0644，再 --force 覆盖，权限应恢复为 0600；网关地址没变（只差结尾的 /）时，
    // 文件里手工加的别的设置照旧，只换 token
    const manual = { adminToken: 'a'.repeat(40), accessClientId: 'id.access', accessClientSecret: 's'.repeat(40), note: 'keep-me' };
    fs.chmodSync(cfgFile, 0o644);
    fs.writeFileSync(cfgFile, JSON.stringify({ url: 'https://gw.example.com', token: initToken, ...manual }));
    const initToken2 = 'u'.repeat(40);
    r = await runCli(['init', '--url', 'https://gw.example.com/', '--token-stdin', '--force', '--config', cfgFile], {
      config: null,
      input: initToken2,
    });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stderr, '');
    assert.equal(fs.statSync(cfgFile).mode & 0o777, 0o600);
    assert.deepEqual(JSON.parse(fs.readFileSync(cfgFile, 'utf8')), { url: 'https://gw.example.com', token: initToken2, ...manual });

    // 换了网关地址：旧网关的管理 token 和 Access 服务令牌不能跟着发给新地址，去掉并说明；别的设置照旧
    r = await runCli(['init', '--url', 'https://gw2.example.com', '--token-stdin', '--force', '--config', cfgFile], {
      config: null,
      input: initToken2,
    });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(
      r.stderr,
      '网关地址变了，没有保留旧配置里的 adminToken、accessClientId、accessClientSecret（它们是旧网关的凭据）；新网关需要的话请重新填写\n',
    );
    assert.deepEqual(JSON.parse(fs.readFileSync(cfgFile, 'utf8')), { url: 'https://gw2.example.com', token: initToken2, note: 'keep-me' });
    assert.ok(!r.stdout.includes('a'.repeat(40)) && !r.stderr.includes('s'.repeat(40)), '提示里不带凭据的值');

    // 原文件不是合法 JSON：--force 照样能写，当成没有旧设置
    fs.writeFileSync(cfgFile, '{ not json');
    r = await runCli(['init', '--url', 'https://gw2.example.com', '--token-stdin', '--force', '--config', cfgFile], {
      config: null,
      input: initToken2,
    });
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(JSON.parse(fs.readFileSync(cfgFile, 'utf8')), { url: 'https://gw2.example.com', token: initToken2 });
  });

  // ================================================================
  console.log('\n编码与非 CliError 处理');
  // ================================================================
  await t('LANG=C / LC_ALL=C 下中文和 emoji 仍正确按 UTF-8 输出', async () => {
    const outText = '中文输出 🚀 终端日志 ✅\n';
    const errText = '错误提示 ⚠️ 中文\n';
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: outText, stderr: errText }));
    const r = await runCli(['exec', 'web', 'echo'], {
      env: { LANG: 'C', LC_ALL: 'C', PYTHONCOERCECLOCALE: '0' },
    });
    assert.equal(r.code, 0);
    assert.ok(r.stdoutBuf.equals(Buffer.from(outText, 'utf8')));
    assert.ok(r.stderrBuf.equals(Buffer.from(errText, 'utf8')));
  });

  await t('非 CliError（OS / JSON 异常）输出 [cfssh] 前缀，不打印 traceback', async () => {
    const r = await runCli(['admin', 'put', '--file', path.join(TMP, 'missing-conn.json'), 'srv']);
    assert.equal(r.code, 1);
    assert.ok(r.stderr.startsWith('[cfssh] '), r.stderr);
    assert.ok(!r.stderr.includes('Traceback'), r.stderr);
  });

  await t('下载临时文件预置符号链接时不会覆写目标，且 0 字节文件下载正常', async () => {
    const dlDir = path.join(TMP, 'dl-symlink');
    fs.mkdirSync(dlDir, { recursive: true });
    const victim = path.join(dlDir, 'victim.txt');
    fs.writeFileSync(victim, 'DO-NOT-TOUCH');
    fs.symlinkSync(victim, path.join(dlDir, '.target.bin.cfssh-part'));
    fs.symlinkSync(victim, path.join(dlDir, '.target.bin.cfssh-meta'));

    resetMock((rec, _req, res) => {
      assert.equal(rec.query.offset, '0');
      res.writeHead(200, { 'content-length': '5', 'x-file-size': '5', 'x-file-mtime': '100' });
      res.end('hello');
    });
    let r = await runCli(['download', '-c', 'web', '-r', '/r/t', '-l', path.join(dlDir, 'target.bin')]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(fs.readFileSync(path.join(dlDir, 'target.bin'), 'utf8'), 'hello');
    assert.equal(fs.readFileSync(victim, 'utf8'), 'DO-NOT-TOUCH');

    // 0 字节文件下载
    resetMock((rec, _req, res) => {
      res.writeHead(200, { 'content-length': '0', 'x-file-size': '0', 'x-file-mtime': '101' });
      res.end();
    });
    const emptyDst = path.join(dlDir, 'empty.bin');
    r = await runCli(['download', 'web', '/r/empty', emptyDst]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(fs.statSync(emptyDst).size, 0);
  });

  await t('302 重定向带 network: true，可触发下载重试并在恢复后成功', async () => {
    const dlDir = path.join(TMP, 'dl-redir-retry');
    fs.mkdirSync(dlDir, { recursive: true });
    let hits = 0;
    resetMock((rec, _req, res) => {
      hits++;
      if (hits === 1) {
        res.writeHead(302, { location: 'http://127.0.0.1:1/never' });
        res.end();
        return;
      }
      res.writeHead(200, { 'content-length': '2', 'x-file-size': '2', 'x-file-mtime': '50' });
      res.end('ok');
    });
    const dst = path.join(dlDir, 'ok.txt');
    const r = await runCli(['download', 'web', '/r/ok', dst]);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(hits, 2);
    assert.equal(fs.readFileSync(dst, 'utf8'), 'ok');
  });

  await t('证书校验失败附加 python.org 安装提示', async () => {
    const probe = `
import importlib.util, ssl, urllib.error, sys
spec = importlib.util.spec_from_file_location('cfssh_mod', sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
err1 = mod._network_error(urllib.error.URLError(ssl.SSLCertVerificationError(1, 'cert fail')))
assert err1.extra.get('network') is True
assert 'Install Certificates.command' in err1.message, err1.message
assert err1.message.startswith('请求网关失败: '), err1.message
err2 = mod._network_error(urllib.error.URLError(ConnectionRefusedError('refused')))
assert 'Install Certificates.command' not in err2.message, err2.message
print('CERT_HINT_OK')
`;
    const r = await new Promise((resolve, reject) => {
      const child = spawn(PYTHON, ['-c', probe, CLI], { env: cleanEnv() });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (c) => (stdout += c));
      child.stderr.on('data', (c) => (stderr += c));
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stdout, stderr }));
    });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stdout.trim(), 'CERT_HINT_OK');
  });

  await t('下游管道关闭（BrokenPipeError）安静退出，不打印 traceback', async () => {
    const bigList = Array.from({ length: 4000 }, (_, i) => ({ name: `srv-${i}`, desc: 'x'.repeat(200) }));
    resetMock((rec, _req, res) => sendJson(res, 200, bigList));
    const r = await new Promise((resolve, reject) => {
      const child = spawn(PYTHON, [CLI, '--config', DEFAULT_CFG, 'list'], { env: cleanEnv() });
      let stderr = '';
      child.stdout.once('data', () => {
        child.stdout.destroy();
      });
      child.stderr.on('data', (c) => (stderr += c));
      child.on('error', reject);
      child.on('close', (code) => resolve({ code, stderr }));
    });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(r.stderr, '');
  });

  await t('SIGINT 中断返回 130，不打印 traceback', async () => {
    let release;
    resetMock((rec, req, res) => {
      release = () => {
        if (!res.writableEnded) res.end('{}');
      };
      req.on('close', () => {
        release = null;
      });
    });
    const r = await new Promise((resolve, reject) => {
      const child = spawn(PYTHON, [CLI, '--config', DEFAULT_CFG, 'list'], { env: cleanEnv() });
      let stderr = '';
      child.stderr.on('data', (c) => (stderr += c));
      const iv = setInterval(() => {
        if (recorded.length >= 1) {
          clearInterval(iv);
          child.kill('SIGINT');
        }
      }, 20);
      child.on('error', reject);
      child.on('close', (code, signal) => {
        clearInterval(iv);
        if (release) release();
        resolve({ code, signal, stderr });
      });
    });
    assert.equal(r.code, 130, `code=${r.code} signal=${r.signal} stderr=${r.stderr}`);
    assert.equal(r.stderr, '');
  });

  // ================================================================
  console.log('\n任务');
  // ================================================================
  await t('run start / end：请求体和输出；目的可以是多个词或 --purpose；用法错误', async () => {
    resetMock((rec, _req, res) => sendJson(res, 201, { run: 42, idleTimeoutMs: 900000, maxDurationMs: 14400000, maxSteps: 500 }));
    let r = await runCli(['run', 'start', 'web', '升级', 'nginx']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].method, 'POST');
    assert.equal(recorded[0].path, '/v1/runs');
    assert.deepEqual(recorded[0].json, { connection: 'web', purpose: '升级 nginx' });
    assert.equal(JSON.parse(r.stdout).run, 42);

    resetMock((rec, _req, res) => sendJson(res, 201, { run: 43 }));
    r = await runCli(['run', 'start', '-c', 'web', '--purpose', '查日志']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { connection: 'web', purpose: '查日志' });

    resetMock((rec, _req, res) => sendJson(res, 201, { run: 44 }));
    r = await runCli(['run', 'start', 'web']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { connection: 'web' });

    resetMock((rec, _req, res) => sendJson(res, 200, { run: 42, steps: 3, failed: 1, denied: 0, reason: 'end', durationMs: 1200 }));
    r = await runCli(['run', 'end', '42']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].path, '/v1/runs/end');
    assert.deepEqual(recorded[0].json, { run: 42 });
    assert.equal(JSON.parse(r.stdout).failed, 1);

    resetMock((rec, _req, res) => sendJson(res, 200, {}));
    for (const argv of [['run'], ['run', 'start'], ['run', 'end'], ['run', 'end', 'abc'], ['run', 'end', '0'], ['run', 'stop', '1']]) {
      r = await runCli(argv);
      assert.equal(r.code, 1, argv.join(' '));
    }
    assert.equal(recorded.length, 0, '用法错误时不发请求');
  });

  await t('--run：exec 请求体、上传的准备和分块、下载都带上任务 id；不是正整数时报错', async () => {
    resetMock((rec, _req, res) => sendJson(res, 200, { exitCode: 0, stdout: '', stderr: '' }));
    let r = await runCli(['exec', '--run', '42', 'web', 'uptime']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(recorded[0].json, { connection: 'web', command: 'uptime', timeoutMs: 30000, run: 42 });

    r = await runCli(['exec', '--run', 'x1', 'web', 'uptime']);
    assert.equal(r.code, 1);
    assert.match(r.stderr, /任务 id 必须是/);

    const f = path.join(TMP, 'up-run.txt');
    fs.writeFileSync(f, 'run');
    resetMock((rec, _req, res) => {
      if (rec.path === '/v1/upload/prepare') return sendJson(res, 200, { offset: 0 });
      if (rec.path === '/v1/upload') return sendJson(res, 200, { offset: rec.body.length });
      return sendJson(res, 404, { error: 'unexpected' });
    });
    r = await runCli(['upload', '--run', '42', 'web', f, '/r/up-run.txt']);
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].json.run, 42);
    assert.equal(recorded[1].query.run, '42');

    const dlDir = path.join(TMP, 'dl-run');
    fs.mkdirSync(dlDir, { recursive: true });
    const payload = Buffer.from('run');
    resetMock((rec, _req, res) => {
      res.writeHead(200, { 'content-length': String(payload.length), 'x-file-size': String(payload.length), 'x-file-mtime': '1700000000123' });
      res.end(payload);
    });
    r = await runCli(['download', '--run', '42', 'web', '/r/a.txt', 'a.txt'], { cwd: dlDir });
    assert.equal(r.code, 0, r.stderr);
    assert.equal(recorded[0].query.run, '42');
  });

  // ================================================================
  console.log('\n令牌有效期和次数');
  // ================================================================
  await t('whoami 输出网关返回的名字、有效期和次数', async () => {
    const me = { name: 'laptop', admin: false, sso: false, version: '0.3.0', expiresAt: 1764500000000, maxUses: 100, useCount: 12 };
    resetMock((rec, req, res) => sendJson(res, 200, me));
    const r = await runCli(['whoami']);
    assert.equal(r.code, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), me);
    assert.equal(recorded.length, 1);
    assert.equal(recorded[0].method, 'GET');
    assert.equal(recorded[0].path, '/v1/whoami');
    assert.equal(recorded[0].headers.authorization, `Bearer ${TOKEN}`);
    const bad = await runCli(['whoami', 'extra']);
    assert.equal(bad.code, 1);
    assert.equal(bad.stderr, '用法: cfssh whoami\n');
  });

  await t('令牌过期：报错原样显示，再提示去管理网页处理', async () => {
    resetMock((rec, req, res) => sendJson(res, 401, { error: 'token 已过期' }));
    const r = await runCli(['list']);
    assert.equal(r.code, 1);
    const lines = r.stderr.split('\n');
    assert.equal(lines[0], 'token 已过期');
    assert.match(lines[1], /^令牌已过期：请在管理网页.*重试没有用$/);
  });

  await t('次数用完：exec 和 --json 都带提示；其他 401 / 403 不带', async () => {
    resetMock((rec, req, res) => sendJson(res, 403, { error: 'token 的使用次数已用完' }));
    const plain = await runCli(['exec', 'web', 'uptime']);
    assert.equal(plain.code, 1);
    assert.match(plain.stderr, /^token 的使用次数已用完\n令牌的使用次数已用完：请在管理网页/);
    const js = await runCli(['exec', '--json', 'web', 'uptime']);
    assert.equal(js.code, 1);
    const j = JSON.parse(js.stdout);
    assert.equal(j.stderr, 'token 的使用次数已用完');
    assert.match(j.hint, /调高次数上限/);
    const up = await runCli(['download', '--json', 'web', '/etc/hostname', path.join(TMP, 'never-written')]);
    assert.equal(up.code, 1);
    assert.match(JSON.parse(up.stdout).hint, /次数/);
    for (const [status, error] of [
      [401, 'token 无效'],
      [403, '命令命中黑名单，拒绝执行'],
    ]) {
      resetMock((rec, req, res) => sendJson(res, status, { error }));
      const r = await runCli(['exec', '--json', 'web', 'uptime']);
      assert.equal(JSON.parse(r.stdout).hint, undefined, error);
      const p = await runCli(['exec', 'web', 'uptime']);
      assert.equal(p.stderr, `${error}\n`);
    }
  });
} finally {
  server.close();
  fs.rmSync(TMP, { recursive: true, force: true });
}

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
