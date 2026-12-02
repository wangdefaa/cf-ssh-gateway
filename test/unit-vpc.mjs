// 在网页上配置 VPC 网络绑定的单元测试：Cloudflare API 客户端（假的 fetch）、校验、门槛、
// inherit 拼装、在用检查、漂移、wrangler.jsonc 片段、修改流程的先后顺序。不需要启动网关，不会调真的 Cloudflare API。
// 用法：node test/unit-vpc.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import {
  CF_API_BASE,
  CfApiError,
  cfErrorText,
  listDeployments,
  patchWorkerBindings,
  readWorkerBindings,
  scrubSecrets,
} from '../src/cfapi.ts';
import {
  VPC_MAX,
  applyVpcUpdate,
  bindingsText,
  buildVpcView,
  currentVpc,
  deploymentsInclude,
  gateMessage,
  inUseMessage,
  isDrift,
  normalizeTarget,
  parseApplied,
  planBindings,
  removedInUse,
  sameBindings,
  toCfBinding,
  topVersionId,
  validateVpcBase,
  validateVpcBindings,
  vpcGate,
  vpcPutDenied,
  vpcSnippet,
} from '../src/vpc.ts';
import { isNetworkName } from '../src/network.ts';
import { isAccessUser, isSameOriginWebRequest } from '../src/access.ts';
import { makeLocalizer } from '../src/i18n-core.ts';
import en from '../src/locales/en.ts';

let passed = 0;
const failures = [];
async function t(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 5).join('\n    ')}`);
  }
}

const L = (s) => makeLocalizer(en)(s, 'en');
const HAN = /[㐀-䶿一-鿿]/;

// 假的 Token：只在本文件里用，专门拿来检查它不会出现在报错里
const TOKEN = 'unit-test-token-' + 'x'.repeat(24);
const ACCOUNT = '0123456789abcdef0123456789abcdef';
const TUNNEL = '2f0c7a1e-3b4d-4c5e-8f90-a1b2c3d4e5f6';
const VNET = 'cf1:vnet:9a8b7c6d-1234-4abc-9def-0123456789ab';

/** 假的 Cloudflare API：按顺序吐出预设的响应，记下每次请求 */
function fakeCf(...responses) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const r = responses.shift();
    if (!r) throw new Error('没有预设更多响应');
    if (r instanceof Error) throw r;
    if (r instanceof Response) return r;
    return new Response(JSON.stringify(r.body), { status: r.status ?? 200, headers: { 'content-type': 'application/json' } });
  };
  return { calls, cfg: { accountId: ACCOUNT, scriptName: 'cf-ssh-gateway', token: TOKEN, fetch } };
}
const ok = (result) => ({ body: { success: true, errors: [], messages: [], result } });
const cfErr = (status, ...errors) => ({ status, body: { success: false, errors, messages: [], result: null } });

// 一个 Worker 上各种类型的绑定：Secret 带着值，用来确认值不会被带进 PATCH
const EXISTING = [
  { type: 'd1', name: 'DB', id: '2a88d498-4152-447d-8399-799dd2149199' },
  { type: 'durable_object_namespace', name: 'SESSIONS', class_name: 'SshSession' },
  { type: 'durable_object_namespace', name: 'ARCHIVER', class_name: 'AuditArchiver' },
  { type: 'r2_bucket', name: 'ARCHIVE', bucket_name: 'cf-ssh-gateway-audit' },
  { type: 'assets', name: 'ASSETS' },
  { type: 'secret_text', name: 'MASTER_KEY', text: 'SECRET-VALUE-MUST-NOT-LEAK' },
  { type: 'secret_text', name: 'ADMIN_TOKEN' },
  { type: 'secret_text', name: 'CF_API_TOKEN' },
  { type: 'plain_text', name: 'CF_ACCOUNT_ID', text: ACCOUNT },
  { type: 'json', name: 'SOME_JSON', json: { a: 1 } },
  { type: 'kv_namespace', name: 'KV', namespace_id: 'abc' },
  { type: 'service', name: 'SVC', service: 'other-worker' },
  { type: 'version_metadata', name: 'CF_VERSION_METADATA' },
  { type: 'vpc_service', name: 'VPC_SVC', service_id: 'svc-1' },
  { type: 'vpc_network', name: 'MY_NET', network_id: 'cf1:network' },
  { type: 'vpc_network', name: 'VPC', network_id: 'cf1:network' },
  { type: 'vpc_network', name: 'VPC_HOME', tunnel_id: TUNNEL.toUpperCase() },
];

console.log('Cloudflare API 客户端');

await t('读 settings：地址、方法、Authorization 头、不跟随重定向', async () => {
  const { calls, cfg } = fakeCf(ok({ bindings: EXISTING, compatibility_date: '2026-11-15' }));
  const got = await readWorkerBindings(cfg);
  assert.deepEqual(got, EXISTING);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${CF_API_BASE}/accounts/${ACCOUNT}/workers/scripts/cf-ssh-gateway/settings`);
  assert.equal(CF_API_BASE, 'https://api.cloudflare.com/client/v4');
  assert.equal(calls[0].init.method, 'GET');
  assert.deepEqual(calls[0].init.headers, { Authorization: `Bearer ${TOKEN}` });
  assert.equal(calls[0].init.redirect, 'manual');
  assert.ok(calls[0].init.signal instanceof AbortSignal);
  assert.equal(calls[0].init.body, undefined);
});

await t('API 地址可以注入；账号 id 和脚本名做 URL 编码', async () => {
  const { calls, cfg } = fakeCf(ok({ bindings: [] }));
  await readWorkerBindings({ ...cfg, base: 'http://fake.test/v4/', accountId: 'a/b', scriptName: '../x y' });
  assert.equal(calls[0].url, 'http://fake.test/v4/accounts/a%2Fb/workers/scripts/..%2Fx%20y/settings');
});

await t('PATCH settings：multipart，只有一个 settings 部分（application/json 的文件部分），内容是 { bindings }', async () => {
  const { calls, cfg } = fakeCf(ok({ bindings: [] }));
  const list = [{ type: 'inherit', name: 'DB' }, { type: 'vpc_network', name: 'VPC', network_id: 'cf1:network' }];
  await patchWorkerBindings(cfg, list);
  const { url, init } = calls[0];
  assert.equal(url, `${CF_API_BASE}/accounts/${ACCOUNT}/workers/scripts/cf-ssh-gateway/settings`);
  assert.equal(init.method, 'PATCH');
  // Content-Type 交给 fetch 按 FormData 生成（带 boundary），自己不设
  assert.deepEqual(init.headers, { Authorization: `Bearer ${TOKEN}` });
  assert.equal(init.redirect, 'manual');
  assert.ok(init.body instanceof FormData);
  assert.deepEqual([...init.body.keys()], ['settings']);
  // 和官方 SDK 一样：带文件名和 application/json 类型的部分
  const part = init.body.get('settings');
  assert.ok(part instanceof Blob);
  assert.equal(part.type, 'application/json');
  assert.equal(part.name, 'settings');
  assert.deepEqual(JSON.parse(await part.text()), { bindings: list });
  // 真的按 multipart 编码出来看一眼
  const encoded = new Request('http://x.test/', { method: 'PATCH', body: init.body });
  assert.match(encoded.headers.get('content-type'), /^multipart\/form-data; boundary=/);
  const wire = await encoded.text();
  assert.match(wire, /Content-Disposition: form-data; name="settings"; filename="settings"/i);
  assert.match(wire, /Content-Type: application\/json/i);
});

await t('Cloudflare 报错：转述状态码、错误码和消息，最多 3 条', async () => {
  const { cfg } = fakeCf(
    cfErr(403, { code: 10000, message: 'Authentication error' }),
    cfErr(400, { code: 1, message: 'a' }, { code: 2, message: 'b' }, { message: 'c' }, { code: 4, message: 'd' }),
  );
  const e1 = await readWorkerBindings(cfg).catch((e) => e);
  assert.ok(e1 instanceof CfApiError);
  assert.equal(e1.httpStatus, 403);
  assert.equal(e1.message, 'Cloudflare API 报错（HTTP 403）：10000 Authentication error');
  assert.equal(L(e1.message), 'Cloudflare API error (HTTP 403): 10000 Authentication error');
  const e2 = await patchWorkerBindings(cfg, []).catch((e) => e);
  assert.equal(e2.message, 'Cloudflare API 报错（HTTP 400）：1 a; 2 b; c');
  assert.equal(e2.errors.length, 3);
});

await t('报错里不带 Token：Cloudflare 回显了也盖掉，超长截断', async () => {
  const { cfg } = fakeCf(
    cfErr(
      400,
      { code: 10001, message: `bad header Authorization: Bearer ${TOKEN} rejected` },
      { code: 10002, message: `token ${TOKEN} is invalid` },
      { code: 10003, message: 'x '.repeat(1000) },
    ),
  );
  const e = await readWorkerBindings(cfg).catch((x) => x);
  assert.ok(e instanceof CfApiError);
  assert.ok(!e.message.includes(TOKEN), e.message);
  assert.ok(!JSON.stringify(e.errors).includes(TOKEN));
  assert.ok(!/unit-test-token/.test(e.message + JSON.stringify(e.errors)));
  assert.match(e.message, /Authorization: \*\*\*/);
  assert.ok(e.message.length < 1000, String(e.message.length));
  assert.ok(!e.stack.includes(TOKEN));
});

await t('连不上：报错不带 Token，httpStatus 是 null', async () => {
  const { cfg } = fakeCf(new Error(`connect failed, headers: {"Authorization":"Bearer ${TOKEN}"}`));
  const e = await readWorkerBindings(cfg).catch((x) => x);
  assert.ok(e instanceof CfApiError);
  assert.equal(e.httpStatus, null);
  assert.match(e.message, /^连不上 Cloudflare API：/);
  assert.ok(!e.message.includes(TOKEN), e.message);
  assert.match(L(e.message), /^Cannot reach the Cloudflare API: /);
});

await t('看不懂的响应都算失败：不是 JSON、success 不是 true、重定向', async () => {
  const { cfg } = fakeCf(
    new Response('<html>502 Bad Gateway</html>', { status: 502 }),
    { status: 200, body: { success: false, errors: [], result: { bindings: [] } } },
    new Response('not json', { status: 200 }),
    new Response(null, { status: 302, headers: { location: 'https://evil.test/' } }),
  );
  assert.equal((await readWorkerBindings(cfg).catch((e) => e)).message, 'Cloudflare API 报错（HTTP 502）');
  assert.equal((await readWorkerBindings(cfg).catch((e) => e)).message, 'Cloudflare API 返回的内容不是预期的格式（HTTP 200）');
  assert.equal((await readWorkerBindings(cfg).catch((e) => e)).message, 'Cloudflare API 返回的内容不是预期的格式（HTTP 200）');
  const redirected = await patchWorkerBindings(cfg, []).catch((e) => e);
  assert.ok(redirected instanceof CfApiError);
  assert.equal(redirected.httpStatus, 302);
});

await t('读绑定宁可失败也不读漏：没有 bindings、不是数组、缺 type 或 name 都抛错', async () => {
  for (const result of [
    {},
    null,
    { bindings: null },
    { bindings: {} },
    { bindings: [{ type: 'd1' }] },
    { bindings: [{ name: 'DB' }] },
    { bindings: [{ type: 'd1', name: '' }] },
    { bindings: ['DB'] },
  ]) {
    const { cfg } = fakeCf(ok(result));
    const e = await readWorkerBindings(cfg).catch((x) => x);
    assert.ok(e instanceof CfApiError, JSON.stringify(result));
  }
});

await t('部署列表：每次部署带上各个版本和比例；版本 id 不像样的丢掉；格式不对抛错', async () => {
  const v1 = '11111111-1111-4111-8111-111111111111';
  const v2 = '22222222-2222-4222-8222-222222222222';
  const { calls, cfg } = fakeCf(
    ok({
      deployments: [
        { id: 'dep-2', created_on: '2026-12-01T03:00:00.000Z', versions: [{ version_id: v1, percentage: 10 }, { version_id: v2.toUpperCase(), percentage: 90 }] },
        { id: 'dep-1', created_on: 'not a date', versions: [{ version_id: v1, percentage: 100 }, { version_id: 'ok version=1 <script>', percentage: 0 }] },
        'junk',
        { versions: 'junk' },
      ],
    }),
    ok({ deployments: [] }),
    ok({}),
    cfErr(403, { code: 10000, message: 'Authentication error' }),
  );
  const list = await listDeployments(cfg);
  assert.deepEqual(list, [
    { id: 'dep-2', createdOn: Date.parse('2026-12-01T03:00:00.000Z'), versions: [{ versionId: v1, percentage: 10 }, { versionId: v2, percentage: 90 }] },
    { id: 'dep-1', createdOn: null, versions: [{ versionId: v1, percentage: 100 }] },
    { id: null, createdOn: null, versions: [] },
  ]);
  assert.equal(calls[0].url, `${CF_API_BASE}/accounts/${ACCOUNT}/workers/scripts/cf-ssh-gateway/deployments`);
  assert.equal(calls[0].init.method, 'GET');
  // 第一项是最新的部署，取比例最大的版本
  assert.equal(topVersionId(list[0]), v2);
  assert.equal(topVersionId(list[2]), null);
  assert.equal(topVersionId(undefined), null);
  assert.equal(deploymentsInclude(list, v1.toUpperCase()), true);
  assert.equal(deploymentsInclude(list, '33333333-3333-4333-8333-333333333333'), false);
  assert.deepEqual(await listDeployments(cfg), []);
  assert.equal(deploymentsInclude([], v1), false);
  await assert.rejects(listDeployments(cfg), CfApiError);
  await assert.rejects(listDeployments(cfg), CfApiError);
});

await t('错误转述：10214 / 10215 说成「有还没部署的版本或正在灰度」；10196 说缺哪项 VPC 权限；别的照原样；不是 CfApiError 的也盖掉 Token', async () => {
  for (const code of [10214, 10215]) {
    const { cfg } = fakeCf(cfErr(400, { code, message: 'latest version is not deployed' }));
    const e = await patchWorkerBindings(cfg, []).catch((x) => x);
    const text = cfErrorText(e, TOKEN);
    assert.equal(text, `有还没部署的版本或正在灰度，先部署再改（Cloudflare API 报错（HTTP 400）：${code} latest version is not deployed）`);
    assert.ok(!HAN.test(L(text)), L(text));
    assert.match(L(text), new RegExp(`\\(Cloudflare API error \\(HTTP 400\\): ${code} latest version is not deployed\\)$`));
  }
  {
    const { cfg } = fakeCf(cfErr(403, { code: 10196, message: 'Workers VPC binding configuration failed' }));
    const e = await patchWorkerBindings(cfg, []).catch((x) => x);
    const text = cfErrorText(e, TOKEN);
    assert.match(text, /^Token 缺少 Workers VPC 的权限：.*Connectivity Directory → Bind.*Connectivity Directory Admin（Cloudflare API 报错（HTTP 403）：10196 /);
    assert.ok(!HAN.test(L(text)), L(text));
  }
  const { cfg } = fakeCf(cfErr(403, { code: 10000, message: 'Authentication error' }));
  const other = await readWorkerBindings(cfg).catch((x) => x);
  assert.equal(cfErrorText(other, TOKEN), 'Cloudflare API 报错（HTTP 403）：10000 Authentication error');
  const odd = cfErrorText(new TypeError(`boom Bearer ${TOKEN}`), TOKEN);
  assert.match(odd, /^调用 Cloudflare API 失败：/);
  assert.ok(!odd.includes(TOKEN), odd);
});

await t('scrubSecrets：盖掉 Token 原文、Bearer、各种头、长 token 串，去掉控制字符', () => {
  assert.equal(scrubSecrets(`a ${TOKEN} b`, [TOKEN]), 'a *** b');
  assert.equal(scrubSecrets('Authorization: Bearer abcdefgh12345678'), 'Authorization: ***');
  assert.equal(scrubSecrets('authorization=abcdefgh'), 'authorization: ***');
  assert.equal(scrubSecrets('got bearer abcdefgh12345678.'), 'got Bearer ***');
  assert.equal(scrubSecrets('X-Auth-Key: 0123456789abcdef and more'), 'X-Auth-Key: *** and more');
  assert.equal(scrubSecrets('key ' + 'A1b2_-'.repeat(7) + ' end'), 'key *** end');
  assert.equal(scrubSecrets('line1\nline2\u0000\u001b[31m'), 'line1 line2 [31m');
  // 账号 id（32 位十六进制）和 UUID 这类排查要用的信息留着
  assert.equal(scrubSecrets(`account ${ACCOUNT} tunnel ${TUNNEL}`), `account ${ACCOUNT} tunnel ${TUNNEL}`);
  assert.equal(scrubSecrets('短的不动', ['abc']), '短的不动');
  assert.equal(scrubSecrets(undefined), '');
  assert.equal(scrubSecrets('y'.repeat(500).replace(/(.{30})/g, '$1 ')).length, 301);
});

console.log('\n校验');

await t('target：cf1:network、cf1:vnet:<uuid>、隧道 UUID，大小写都收，存小写', () => {
  assert.equal(normalizeTarget('cf1:network'), 'cf1:network');
  assert.equal(normalizeTarget('CF1:Network'), 'cf1:network');
  assert.equal(normalizeTarget(VNET.toUpperCase()), VNET);
  assert.equal(normalizeTarget(TUNNEL.toUpperCase()), TUNNEL);
  assert.equal(normalizeTarget(` ${TUNNEL}\n`), TUNNEL);
  for (const bad of ['', 'cf1:', 'cf1:vnet:', 'cf1:vnet:abc', 'cf1:other', 'cf1:network:x', TUNNEL.slice(1), TUNNEL + '0', `${TUNNEL},${TUNNEL}`, '10.0.0.0/8', 'home', null, undefined, 1, {}, [TUNNEL]]) {
    assert.equal(normalizeTarget(bad), null, JSON.stringify(bad));
  }
});

await t('列表：合法的按名字排序，忽略多余字段；空列表可以', () => {
  const got = validateVpcBindings(
    [
      { name: 'VPC_HOME', target: TUNNEL.toUpperCase(), machines: ['a'], live: true },
      { name: 'VPC', target: 'cf1:network' },
      { name: 'VPC_B', target: VNET },
    ],
    isNetworkName,
  );
  assert.deepEqual(got, [
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_B', target: VNET },
    { name: 'VPC_HOME', target: TUNNEL },
  ]);
  assert.deepEqual(validateVpcBindings([], isNetworkName), []);
});

await t('列表：不是数组、超过上限、名字不合规、重名、target 不对都拒绝，报错有英文', () => {
  const bad = (v) => {
    const r = validateVpcBindings(v, isNetworkName);
    assert.equal(typeof r, 'string', JSON.stringify(v));
    assert.ok(!HAN.test(L(r)), `没翻译：${r}`);
    return r;
  };
  assert.match(bad(undefined), /必须是数组/);
  assert.match(bad({ name: 'VPC', target: 'cf1:network' }), /必须是数组/);
  assert.match(bad(['VPC']), /必须是对象/);
  assert.match(bad([null]), /必须是对象/);
  assert.match(bad([[]]), /必须是对象/);
  for (const name of ['vpc', 'VPC_', 'DB', 'MASTER_KEY', 'VPC-HOME', 'XVPC', '', 1, null, undefined]) {
    assert.match(bad([{ name, target: 'cf1:network' }]), /name 必须是/);
  }
  assert.match(bad([{ name: 'VPC', target: 'cf1:network' }, { name: 'VPC', target: TUNNEL }]), /绑定名重复: VPC/);
  assert.match(bad([{ name: 'VPC_HOME', target: 'nope' }]), /VPC_HOME 的 target 必须是/);
  assert.match(bad([{ name: 'VPC_HOME' }]), /target 必须是/);
  const many = Array.from({ length: VPC_MAX + 1 }, (_, i) => ({ name: `VPC_${i}`, target: 'cf1:network' }));
  assert.match(bad(many), new RegExp(`最多 ${VPC_MAX} 个`));
  assert.equal(validateVpcBindings(many.slice(0, VPC_MAX), isNetworkName).length, VPC_MAX);
  assert.equal(VPC_MAX, 20);
});

console.log('\n门槛');

const GATE_OK = { accessConfigured: true, accessUser: true, admin: true, apiToken: true, accountId: true };

await t('门槛按顺序取第一个原因：没配 Access → 不是经 Access 登录的人 → 不是管理身份 → 没配 Token 或账号', () => {
  assert.equal(vpcGate(GATE_OK), null);
  assert.equal(vpcGate({ accessConfigured: false, accessUser: false, admin: false, apiToken: false, accountId: false }), 'no-access');
  assert.equal(vpcGate({ ...GATE_OK, accessConfigured: false }), 'no-access');
  assert.equal(vpcGate({ ...GATE_OK, accessUser: false, admin: false, apiToken: false }), 'no-access-user');
  assert.equal(vpcGate({ ...GATE_OK, accessUser: false }), 'no-access-user');
  assert.equal(vpcGate({ ...GATE_OK, admin: false, apiToken: false }), 'not-admin');
  assert.equal(vpcGate({ ...GATE_OK, admin: false }), 'not-admin');
  assert.equal(vpcGate({ ...GATE_OK, apiToken: false }), 'no-api-token');
  assert.equal(vpcGate({ ...GATE_OK, accountId: false }), 'no-api-token');
  const texts = ['no-access', 'no-access-user', 'not-admin', 'no-api-token'].map((b) => gateMessage(b));
  assert.equal(new Set(texts).size, 4);
  for (const text of texts) {
    assert.ok(HAN.test(text));
    assert.ok(!HAN.test(L(text)), text);
  }
  assert.match(gateMessage('no-access'), /没有启用 Cloudflare Access/);
  assert.match(gateMessage('no-access-user'), /服务令牌/);
  assert.match(gateMessage('no-api-token'), /CF_API_TOKEN/);
});

await t('经 Access 登录的人：只认 JWT 里非空的 email；服务令牌的 claims 没有 email，算 no-access-user', () => {
  assert.equal(isAccessUser({ email: 'a@b.com', sub: 'u1' }), true);
  // Access 服务令牌的 JWT：只有 common_name（Client ID），没有 email
  const service = { common_name: 'abc123.access', sub: '', type: 'app' };
  for (const claims of [service, { ...service, email: '' }, { ...service, email: '   ' }, { email: 42 }, { email: ['a@b.com'] }, {}, null, undefined]) {
    assert.equal(isAccessUser(claims), false, JSON.stringify(claims));
  }
  // 配了 Access、JWT 也验过了，但不是人：其余条件都满足也不行
  assert.equal(vpcGate({ ...GATE_OK, accessUser: isAccessUser(service) }), 'no-access-user');
  assert.equal(vpcGate({ ...GATE_OK, accessUser: isAccessUser({ email: 'a@b.com' }) }), null);
  assert.deepEqual(vpcPutDenied({ ...GATE_OK, accessUser: isAccessUser(service), sameOrigin: true }), {
    status: 403,
    error: gateMessage('no-access-user'),
    blocked: 'no-access-user',
  });
});

await t('PUT 只能从管理网页发：不是同源请求 403；门槛的原因排在前面', () => {
  const put = (headers) => new Request('https://gw.example.com/v1/admin/vpc', { method: 'PUT', headers, body: '{}' });
  const denied = (headers, gate = GATE_OK) => vpcPutDenied({ ...gate, sameOrigin: isSameOriginWebRequest(put(headers)) });
  // 管理网页自己发的：带 X-CFSSH-Web，Origin 和 Sec-Fetch-Site 都是同源
  assert.equal(denied({ 'X-CFSSH-Web': '1', Origin: 'https://gw.example.com', 'Sec-Fetch-Site': 'same-origin' }), null);
  assert.equal(denied({ 'X-CFSSH-Web': '1' }), null);
  // 命令行、脚本直接调（不带 X-CFSSH-Web），别的网站借浏览器发的
  for (const headers of [
    {},
    { Authorization: 'Bearer x' },
    { 'X-CFSSH-Web': '1', Origin: 'https://evil.example.com' },
    { 'X-CFSSH-Web': '1', 'Sec-Fetch-Site': 'cross-site' },
    { 'X-CFSSH-Web': '1', 'Sec-Fetch-Site': 'same-site' },
    { Origin: 'https://gw.example.com', 'Sec-Fetch-Site': 'same-origin' },
  ]) {
    const r = denied(headers);
    assert.deepEqual(r, { status: 403, error: '只能从管理网页修改 VPC 网络绑定' }, JSON.stringify(headers));
    assert.ok(!HAN.test(L(r.error)));
  }
  // 门槛不过时先报门槛的原因
  assert.equal(denied({}, { ...GATE_OK, accessConfigured: false }).blocked, 'no-access');
  assert.equal(denied({ 'X-CFSSH-Web': '1' }, { ...GATE_OK, apiToken: false }).blocked, 'no-api-token');
});

await t('base：客户端上次看到的绑定，只取 name 和 target；和现有的比不看顺序、不分大小写', () => {
  const got = validateVpcBase([
    { name: 'VPC_HOME', target: TUNNEL.toUpperCase(), machines: ['a'], live: true },
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_ODD', target: null },
  ]);
  assert.deepEqual(got, [
    { name: 'VPC_HOME', target: TUNNEL },
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_ODD', target: null },
  ]);
  assert.deepEqual(validateVpcBase([]), []);
  for (const bad of [undefined, null, 'x', {}, [null], ['VPC'], [[]], [{ target: 'cf1:network' }], [{ name: '', target: 'x' }], [{ name: 'VPC' }], [{ name: 'VPC', target: 1 }], Array.from({ length: 201 }, () => ({ name: 'VPC', target: null }))]) {
    const r = validateVpcBase(bad);
    assert.equal(typeof r, 'string', JSON.stringify(bad)?.slice(0, 60));
    assert.match(r, /^base /);
    assert.ok(!HAN.test(L(r)), r);
  }
  const a = [{ name: 'VPC', target: 'cf1:network' }, { name: 'VPC_HOME', target: TUNNEL }];
  assert.equal(sameBindings(a, [...a].reverse()), true);
  assert.equal(sameBindings(a, [a[0], { name: 'VPC_HOME', target: TUNNEL.toUpperCase() }]), true);
  assert.equal(sameBindings([], []), true);
  assert.equal(sameBindings(a, [a[0]]), false);
  assert.equal(sameBindings(a, [a[0], { name: 'VPC_HOME', target: 'cf1:network' }]), false);
  assert.equal(sameBindings(a, [a[0], { name: 'VPC_OTHER', target: TUNNEL }]), false);
  assert.equal(sameBindings(a, [a[0], { name: 'VPC_HOME', target: null }]), false);
  assert.equal(sameBindings([{ name: 'VPC', target: null }], [{ name: 'VPC', target: null }]), true);
  assert.equal(sameBindings([a[0], a[0]], a), false);
});

console.log('\n拼绑定列表');

await t('从全部绑定里只认 vpc_network 而且名字合规的，目标转成小写', () => {
  assert.deepEqual(currentVpc(EXISTING, isNetworkName), [
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_HOME', target: TUNNEL },
  ]);
  assert.deepEqual(currentVpc([], isNetworkName), []);
  // 两个字段都没有、或者带了奇怪的字符：目标认不出来
  assert.deepEqual(
    currentVpc(
      [
        { type: 'vpc_network', name: 'VPC_A' },
        { type: 'vpc_network', name: 'VPC_B', network_id: 'cf1:future-thing' },
        { type: 'vpc_network', name: 'VPC_C', tunnel_id: '<script>' },
        { type: 'vpc_network', name: 'VPC_D', tunnel_id: 7 },
      ],
      isNetworkName,
    ),
    [
      { name: 'VPC_A', target: null },
      { name: 'VPC_B', target: 'cf1:future-thing' },
      { name: 'VPC_C', target: null },
      { name: 'VPC_D', target: null },
    ],
  );
});

await t('toCfBinding：cf1: 开头的写 network_id，隧道写 tunnel_id', () => {
  assert.deepEqual(toCfBinding({ name: 'VPC', target: 'cf1:network' }), { type: 'vpc_network', name: 'VPC', network_id: 'cf1:network' });
  assert.deepEqual(toCfBinding({ name: 'VPC_V', target: VNET }), { type: 'vpc_network', name: 'VPC_V', network_id: VNET });
  assert.deepEqual(toCfBinding({ name: 'VPC_HOME', target: TUNNEL }), { type: 'vpc_network', name: 'VPC_HOME', tunnel_id: TUNNEL });
});

await t('inherit 拼装：各类绑定都只带 type 和 name 原样继承，只替换网页管的 vpc_network', () => {
  const next = [
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_OFFICE', target: TUNNEL },
  ];
  const plan = planBindings(EXISTING, next, isNetworkName);
  assert.ok(!('conflict' in plan));
  const inherited = plan.bindings.filter((b) => b.type === 'inherit');
  // 除了 VPC、VPC_HOME 以外的每一条都在，顺序不变；名字不合规的 vpc_network（MY_NET）和 vpc_service 也原样继承
  assert.deepEqual(
    inherited.map((b) => b.name),
    EXISTING.filter((b) => b.name !== 'VPC' && b.name !== 'VPC_HOME').map((b) => b.name),
  );
  for (const b of inherited) assert.deepEqual(Object.keys(b).sort(), ['name', 'type'], b.name);
  assert.deepEqual(
    plan.bindings.filter((b) => b.type !== 'inherit'),
    [
      { type: 'vpc_network', name: 'VPC', network_id: 'cf1:network' },
      { type: 'vpc_network', name: 'VPC_OFFICE', tunnel_id: TUNNEL },
    ],
  );
  // 一条不多一条不少，名字不重复
  assert.equal(plan.bindings.length, EXISTING.length - 2 + next.length);
  assert.equal(new Set(plan.bindings.map((b) => b.name)).size, plan.bindings.length);
  // Secret 的值、别的字段都不带
  const sent = JSON.stringify(plan.bindings);
  assert.ok(!sent.includes('SECRET-VALUE-MUST-NOT-LEAK'));
  assert.ok(!sent.includes('database_id') && !sent.includes('2a88d498') && !sent.includes('class_name'));
  // 原来的 VPC_HOME 不在新列表里：既不继承也不重建，就是删掉
  assert.ok(!plan.bindings.some((b) => b.name === 'VPC_HOME'));
});

await t('inherit 拼装：清空列表只删网页管的；没有别的绑定时只剩新的', () => {
  const cleared = planBindings(EXISTING, [], isNetworkName);
  assert.ok(cleared.bindings.every((b) => b.type === 'inherit'));
  assert.equal(cleared.bindings.length, EXISTING.length - 2);
  assert.deepEqual(planBindings([], [{ name: 'VPC', target: 'cf1:network' }], isNetworkName), {
    bindings: [{ type: 'vpc_network', name: 'VPC', network_id: 'cf1:network' }],
  });
  // 输入不被改动
  assert.equal(EXISTING.length, 17);
  assert.equal(EXISTING[5].text, 'SECRET-VALUE-MUST-NOT-LEAK');
});

await t('新名字撞上不归网页管的绑定：不发', () => {
  // VPC_SVC 是 vpc_service，名字虽然以 VPC 开头，但不是网页管的类型
  const plan = planBindings(EXISTING, [{ name: 'VPC_SVC', target: 'cf1:network' }], isNetworkName);
  assert.deepEqual(plan, { conflict: 'VPC_SVC' });
});

console.log('\n在用的网络不能删');

const usage = new Map([
  ['VPC_HOME', ['web-2', 'db-ro', 'web-1']],
  ['VPC', ['m1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7']],
  ['VPC_GONE', ['old-1']],
]);
const CURRENT = [
  { name: 'VPC', target: 'cf1:network' },
  { name: 'VPC_HOME', target: TUNNEL },
  { name: 'VPC_IDLE', target: VNET },
];

await t('去掉在用的报出来（机器名排序）；没人用的、改目标的、本来就不存在的不算', () => {
  assert.deepEqual(removedInUse(CURRENT, [{ name: 'VPC', target: 'cf1:network' }], usage), [
    { name: 'VPC_HOME', machines: ['db-ro', 'web-1', 'web-2'] },
  ]);
  // 只去掉没人用的
  assert.deepEqual(removedInUse(CURRENT, CURRENT.slice(0, 2), usage), []);
  // 改目标不算删
  assert.deepEqual(removedInUse(CURRENT, [{ name: 'VPC', target: VNET }, { name: 'VPC_HOME', target: 'cf1:network' }, CURRENT[2]], usage), []);
  // VPC_GONE 有机器在用，但现在本来就没有这个绑定，不是这次删的
  assert.deepEqual(removedInUse(CURRENT, CURRENT, usage), []);
  // 全删：两个在用的都报，按名字排序
  assert.deepEqual(removedInUse(CURRENT, [], usage).map((u) => u.name), ['VPC', 'VPC_HOME']);
  assert.deepEqual(removedInUse(CURRENT, [], new Map()), []);
});

await t('报错列机器名：最多 5 个，多了写「等 N 台」；英文也通', () => {
  const few = inUseMessage({ name: 'VPC_HOME', machines: ['db-ro', 'web-1', 'web-2'] });
  assert.equal(few, '网络 VPC_HOME 还有机器在用，不能删除：db-ro、web-1、web-2');
  assert.equal(L(few), 'Network VPC_HOME is still used by machines and cannot be removed: db-ro, web-1, web-2');
  const many = inUseMessage({ name: 'VPC', machines: usage.get('VPC') });
  assert.equal(many, '网络 VPC 还有机器在用，不能删除：m1、m2、m3、m4、m5 等 7 台');
  assert.equal(L(many), 'Network VPC is still used by machines and cannot be removed: m1, m2, m3, m4, m5, … (7 machines)');
  const five = inUseMessage({ name: 'VPC', machines: ['a', 'b', 'c', 'd', 'e'] });
  assert.equal(five, '网络 VPC 还有机器在用，不能删除：a、b、c、d、e');
});

console.log('\n漂移和片段');

await t('drift：没应用过不算；名字或目标对不上才算；读不到目标时只比名字', () => {
  const saved = [
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_HOME', target: TUNNEL },
  ];
  assert.equal(isDrift(null, CURRENT), false);
  assert.equal(isDrift(saved, saved), false);
  assert.equal(isDrift(saved, [...saved].reverse()), false);
  assert.equal(isDrift(saved, [saved[0], { name: 'VPC_HOME', target: TUNNEL.toUpperCase() }]), false);
  // 被 wrangler deploy 覆盖：少了一个、多了一个、目标变了
  assert.equal(isDrift(saved, [saved[0]]), true);
  assert.equal(isDrift(saved, [...saved, { name: 'VPC_X', target: 'cf1:network' }]), true);
  assert.equal(isDrift(saved, [saved[0], { name: 'VPC_HOME', target: 'cf1:network' }]), true);
  assert.equal(isDrift(saved, [saved[0], { name: 'VPC_OTHER', target: TUNNEL }]), true);
  // 读不到目标（没 Token、没 Access）：名字一样就当没变，名字不一样照样算
  assert.equal(isDrift(saved, [{ name: 'VPC', target: null }, { name: 'VPC_HOME', target: null }]), false);
  assert.equal(isDrift(saved, [{ name: 'VPC', target: null }]), true);
  assert.equal(isDrift(saved, []), true);
  // 网页上清空过，后来又被部署加回来
  assert.equal(isDrift([], []), false);
  assert.equal(isDrift([], [{ name: 'VPC', target: null }]), true);
});

await t('snippet：能直接贴进 wrangler.jsonc', () => {
  assert.equal(vpcSnippet([{ name: 'VPC', target: 'cf1:network' }]), '"vpc_networks": [\n  { "binding": "VPC", "network_id": "cf1:network" }\n]');
  const text = vpcSnippet([
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_HOME', target: TUNNEL },
    { name: 'VPC_V', target: VNET },
  ]);
  assert.deepEqual(JSON.parse(`{${text}}`), {
    vpc_networks: [
      { binding: 'VPC', network_id: 'cf1:network' },
      { binding: 'VPC_HOME', tunnel_id: TUNNEL },
      { binding: 'VPC_V', network_id: VNET },
    ],
  });
  assert.equal(text.split('\n').length, 5);
  assert.equal(vpcSnippet([]), '"vpc_networks": []');
});

await t('审计里写绑定：名字=目标，顿号隔开；空的写「无」，读不到目标写 ?', () => {
  assert.equal(bindingsText([]), '无');
  assert.equal(bindingsText([{ name: 'VPC', target: 'cf1:network' }, { name: 'VPC_HOME', target: TUNNEL }]), `VPC=cf1:network、VPC_HOME=${TUNNEL}`);
  assert.equal(bindingsText([{ name: 'VPC', target: null }]), 'VPC=?');
  assert.equal(L(`修改 VPC 网络绑定：${bindingsText([])} → VPC=cf1:network、VPC_HOME=${TUNNEL}`), `Update VPC network bindings: none → VPC=cf1:network, VPC_HOME=${TUNNEL}`);
});

console.log('\n接口返回');

const APPLIED = {
  bindings: [
    { name: 'VPC', target: 'cf1:network' },
    { name: 'VPC_HOME', target: TUNNEL },
  ],
  at: 1764560000000,
  by: 'admin(a@b.com)',
  versionId: '11111111-1111-4111-8111-111111111111',
  fromVersionId: '00000000-0000-4000-8000-000000000000',
};

await t('能改时：以 Cloudflare 返回的为准，带机器、是否生效、上次应用', () => {
  const v = buildVpcView({
    blocked: null,
    current: [CURRENT[1], CURRENT[0]],
    liveNames: ['VPC'],
    usage,
    applied: APPLIED,
    readError: null,
  });
  assert.deepEqual(v, {
    editable: true,
    blocked: null,
    bindings: [
      { name: 'VPC', target: 'cf1:network', machines: ['m1', 'm2', 'm3', 'm4', 'm5', 'm6', 'm7'], live: true },
      { name: 'VPC_HOME', target: TUNNEL, machines: ['db-ro', 'web-1', 'web-2'], live: false },
    ],
    saved: APPLIED.bindings,
    drift: false,
    snippet: vpcSnippet(APPLIED.bindings),
    readError: null,
    lastApplied: { at: APPLIED.at, by: APPLIED.by, versionId: APPLIED.versionId, fromVersionId: APPLIED.fromVersionId },
  });
});

await t('不能改时：只有 env 里的名字，target 是 null；没应用过 saved、lastApplied 是 null', () => {
  const v = buildVpcView({
    blocked: 'no-access',
    current: [{ name: 'VPC_HOME', target: null }],
    liveNames: ['VPC_HOME'],
    usage: new Map(),
    applied: null,
    readError: null,
  });
  assert.deepEqual(v, {
    editable: false,
    blocked: 'no-access',
    bindings: [{ name: 'VPC_HOME', target: null, machines: [], live: true }],
    saved: null,
    drift: false,
    // 读不到目标，拼不出能用的配置
    snippet: '',
    readError: null,
    lastApplied: null,
  });
  const empty = buildVpcView({ blocked: 'no-access', current: [], liveNames: [], usage: new Map(), applied: null, readError: null });
  assert.deepEqual(empty.bindings, []);
  assert.equal(empty.snippet, '"vpc_networks": []');
});

await t('被部署覆盖：drift 为真，snippet 按上次应用的给；读失败带 readError', () => {
  const v = buildVpcView({
    blocked: 'read-failed',
    current: [{ name: 'VPC', target: null }],
    liveNames: ['VPC'],
    usage,
    applied: APPLIED,
    readError: 'Cloudflare API 报错（HTTP 403）：10000 Authentication error',
  });
  assert.equal(v.editable, false);
  assert.equal(v.blocked, 'read-failed');
  assert.equal(v.drift, true);
  assert.equal(v.snippet, vpcSnippet(APPLIED.bindings));
  assert.match(v.readError, /10000/);
  // 没应用过、目标都读得到时，snippet 按现在生效的给
  const fresh = buildVpcView({ blocked: null, current: CURRENT, liveNames: [], usage: new Map(), applied: null, readError: null });
  assert.equal(fresh.snippet, vpcSnippet(CURRENT));
  assert.equal(fresh.drift, false);
});

await t('settings 里存的上次应用结果：内容不对一律当没有', () => {
  assert.deepEqual(parseApplied(JSON.stringify(APPLIED), isNetworkName), APPLIED);
  assert.deepEqual(parseApplied(JSON.stringify({ ...APPLIED, versionId: null }), isNetworkName), { ...APPLIED, versionId: null });
  // 版本 id 没查到、或者是没有 fromVersionId 的旧记录：按 null
  assert.deepEqual(parseApplied(JSON.stringify({ ...APPLIED, fromVersionId: undefined }), isNetworkName), { ...APPLIED, fromVersionId: null });
  assert.deepEqual(parseApplied(JSON.stringify({ ...APPLIED, versionId: 7, fromVersionId: '' }), isNetworkName), { ...APPLIED, versionId: null, fromVersionId: null });
  assert.deepEqual(parseApplied(JSON.stringify({ ...APPLIED, bindings: [] }), isNetworkName).bindings, []);
  for (const raw of [
    null,
    undefined,
    '',
    'not json',
    '[]',
    '"x"',
    JSON.stringify({ ...APPLIED, bindings: [{ name: 'DB', target: 'cf1:network' }] }),
    JSON.stringify({ ...APPLIED, bindings: [{ name: 'VPC', target: 'x' }] }),
    JSON.stringify({ ...APPLIED, bindings: undefined }),
    JSON.stringify({ ...APPLIED, at: 'now' }),
    JSON.stringify({ ...APPLIED, by: 1 }),
  ]) {
    assert.equal(parseApplied(raw, isNetworkName), null, String(raw));
  }
});

console.log('\n修改流程（先审计再执行）');

const V_CUR = '22222222-2222-4222-8222-222222222222';
const V_NEW = '33333333-3333-4333-8333-333333333333';
const T0 = 1764560000000;
const dep = (...ids) => ({ versions: ids.map((versionId, i) => ({ versionId, percentage: i === 0 ? 100 : 0 })) });

const NEXT = [
  { name: 'VPC', target: 'cf1:network' },
  { name: 'VPC_HOME', target: TUNNEL },
  { name: 'VPC_OFFICE', target: VNET },
];
// 客户端上次 GET 看到的，和 EXISTING 里的一致
const BASE = [
  { name: 'VPC_HOME', target: TUNNEL },
  { name: 'VPC', target: 'cf1:network' },
];
// 改成功以后 Cloudflare 上的全部绑定
const AFTER = [...EXISTING.filter((b) => b.name !== 'VPC' && b.name !== 'VPC_HOME'), ...NEXT.map(toCfBinding)];

/** 假的外部动作：记下发生的顺序，可以让某一步失败。reads / deployments 按调用次数依次给 */
function fakeDeps(over = {}) {
  const events = [];
  const state = { patched: null, patches: 0, saved: null, finished: null, detail: null, logged: [] };
  const reads = over.reads ?? [EXISTING, AFTER];
  const deploys = over.deploys ?? [[dep(V_CUR)], [dep(V_NEW), dep(V_CUR)]];
  const next = (list, what) => {
    const v = list.shift();
    if (v === undefined) throw new Error(`测试没有预设更多的 ${what}`);
    if (v instanceof Error) throw v;
    return v;
  };
  const deps = {
    isName: isNetworkName,
    by: 'admin(a@b.com)',
    currentVersionId: V_CUR,
    now: () => T0,
    deployments: async () => {
      events.push('deployments');
      return next(deploys, 'deployments');
    },
    readBindings: async () => {
      events.push('read');
      return next(reads, 'reads');
    },
    patchBindings: async (bindings) => {
      events.push('patch');
      state.patches++;
      state.patched = bindings;
    },
    usage: async () => {
      events.push('usage');
      return new Map([['VPC_HOME', ['db-ro']]]);
    },
    audited: async (detail, fn, outcome) => {
      events.push('audit-start');
      state.detail = detail;
      const r = await fn();
      events.push('audit-finish');
      state.finished = outcome(r);
      return r;
    },
    log: (detail, outcome) => {
      events.push('log');
      state.logged.push({ detail, outcome });
    },
    saveApplied: async (applied) => {
      events.push('save');
      state.saved = applied;
    },
    errorText: (e) => cfErrorText(e, TOKEN),
    ...over,
  };
  delete deps.reads;
  delete deps.deploys;
  return { deps, events, state };
}
const timeout = () => new CfApiError('连不上 Cloudflare API：The operation was aborted due to timeout', null);

await t('成功：查部署 → 读绑定 → 查在用 → 审计 started → PATCH → 查新版本 → 存设置 → 审计结果', async () => {
  const { deps, events, state } = fakeDeps();
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start', 'patch', 'deployments', 'save', 'audit-finish']);
  assert.equal(r.ok, true);
  assert.deepEqual(r.applied, { bindings: NEXT, at: T0, by: 'admin(a@b.com)', versionId: V_NEW, fromVersionId: V_CUR });
  assert.deepEqual(state.saved, r.applied);
  // 审计结果里新版本、改前的版本都有：要退回去就回滚到 from
  assert.equal(state.finished, `ok version=${V_NEW} from=${V_CUR}`);
  assert.equal(state.detail, `修改 VPC 网络绑定：VPC=cf1:network、VPC_HOME=${TUNNEL} → VPC=cf1:network、VPC_HOME=${TUNNEL}、VPC_OFFICE=${VNET}`);
  assert.ok(!HAN.test(L(state.detail)), L(state.detail));
  // 发出去的列表：别的绑定 inherit，VPC 的换成新的
  assert.deepEqual(state.patched, planBindings(EXISTING, NEXT, isNetworkName).bindings);
  assert.equal(state.patched.filter((b) => b.type === 'vpc_network').length, 3);
  assert.equal(state.patches, 1);
  assert.deepEqual(state.logged, []);
});

await t('审计写不进去：不 PATCH，不存设置', async () => {
  const { deps, events, state } = fakeDeps({
    audited: async () => {
      events.push('audit-start-failed');
      throw new Error('审计日志写入失败，已拒绝执行');
    },
  });
  await assert.rejects(applyVpcUpdate(NEXT, BASE, deps), /审计日志写入失败/);
  assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start-failed']);
  assert.equal(state.patches, 0);
  assert.equal(state.saved, null);
});

await t('脚本名防打错：当前版本不在目标脚本的部署里，409，连绑定都不读；没有 version_metadata 绑定也不改', async () => {
  // CF_SCRIPT_NAME 指到了别的 Worker：它的部署里没有正在运行的这个版本
  const other = fakeDeps({ deploys: [[dep('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'), dep('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb')]] });
  const r = await applyVpcUpdate(NEXT, BASE, other.deps);
  assert.equal(r.ok, false);
  assert.equal(r.status, 409);
  assert.match(r.error, /^CF_SCRIPT_NAME 指向的不是当前这个 Worker/);
  assert.match(r.error, /--env/);
  assert.ok(!HAN.test(L(r.error)), L(r.error));
  assert.equal(r.stale, undefined);
  assert.deepEqual(other.events, ['deployments']);
  assert.equal(other.state.patches, 0);
  // 目标脚本一次部署都没有
  const none = fakeDeps({ deploys: [[]] });
  assert.equal((await applyVpcUpdate(NEXT, BASE, none.deps)).status, 409);
  assert.deepEqual(none.events, ['deployments']);
  // 没有 version_metadata 绑定：没法确认，什么都不调
  for (const currentVersionId of [null, '']) {
    const blind = fakeDeps({ currentVersionId });
    const b = await applyVpcUpdate(NEXT, BASE, blind.deps);
    assert.equal(b.status, 409);
    assert.match(b.error, /version_metadata/);
    assert.ok(!HAN.test(L(b.error)), L(b.error));
    assert.deepEqual(blind.events, []);
  }
});

await t('刚有人部署过：当前版本在第二项里也算同一个 Worker，改前的版本取最新那次部署的', async () => {
  const V_MID = '44444444-4444-4444-8444-444444444444';
  const { deps, state } = fakeDeps({ deploys: [[dep(V_MID), dep(V_CUR)], [dep(V_NEW), dep(V_MID), dep(V_CUR)]] });
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  assert.equal(r.ok, true);
  assert.equal(r.applied.fromVersionId, V_MID);
  assert.equal(r.applied.versionId, V_NEW);
  assert.equal(state.finished, `ok version=${V_NEW} from=${V_MID}`);
  // 大小写不一样的版本 id 也认
  const upper = fakeDeps({ currentVersionId: V_CUR.toUpperCase() });
  assert.equal((await applyVpcUpdate(NEXT, BASE, upper.deps)).ok, true);
});

await t('查部署、读现有绑定失败：502，记一条失败的审计，不 PATCH', async () => {
  const denied = new CfApiError('Cloudflare API 报错（HTTP 403）：10000 Authentication error', 403);
  for (const [over, events] of [
    [{ deploys: [denied] }, ['deployments', 'log']],
    [{ reads: [denied] }, ['deployments', 'read', 'log']],
  ]) {
    const f = fakeDeps(over);
    const r = await applyVpcUpdate(NEXT, BASE, f.deps);
    assert.deepEqual(r, { ok: false, status: 502, error: 'Cloudflare API 报错（HTTP 403）：10000 Authentication error' });
    assert.deepEqual(f.events, events);
    assert.equal(f.state.logged[0].outcome, 'error 502: Cloudflare API 报错（HTTP 403）：10000 Authentication error');
    assert.match(f.state.logged[0].detail, /^修改 VPC 网络绑定为 VPC=cf1:network、.*（没读到现有绑定）$/);
    assert.ok(!HAN.test(L(f.state.logged[0].detail)), L(f.state.logged[0].detail));
    assert.ok(!HAN.test(L(f.state.logged[0].outcome)), L(f.state.logged[0].outcome));
    assert.equal(f.state.patches, 0);
  }
});

await t('并发：现有绑定和 base 对不上，409 stale，不写审计，不 PATCH', async () => {
  for (const base of [
    [],
    [BASE[1]],
    [BASE[1], { name: 'VPC_HOME', target: 'cf1:network' }],
    [...BASE, { name: 'VPC_OFFICE', target: VNET }],
    [BASE[1], { name: 'VPC_HOME', target: null }],
  ]) {
    const { deps, events, state } = fakeDeps();
    const r = await applyVpcUpdate(NEXT, base, deps);
    assert.deepEqual(r, { ok: false, status: 409, error: 'VPC 网络绑定已经被改过，请刷新后再改', stale: true }, JSON.stringify(base));
    assert.deepEqual(events, ['deployments', 'read']);
    assert.equal(state.patches, 0);
  }
  assert.ok(!HAN.test(L('VPC 网络绑定已经被改过，请刷新后再改')));
  // 顺序、大小写不一样不算改过
  const same = fakeDeps();
  assert.equal((await applyVpcUpdate(NEXT, [BASE[1], { name: 'VPC_HOME', target: TUNNEL.toUpperCase() }], same.deps)).ok, true);
});

await t('要删的网络还有机器在用：409，不写审计，不 PATCH', async () => {
  const { deps, events, state } = fakeDeps();
  const r = await applyVpcUpdate([{ name: 'VPC', target: 'cf1:network' }], BASE, deps);
  assert.equal(r.ok, false);
  assert.equal(r.status, 409);
  assert.equal(r.error, '网络 VPC_HOME 还有机器在用，不能删除：db-ro');
  assert.deepEqual(r.inUse, [{ name: 'VPC_HOME', machines: ['db-ro'] }]);
  assert.equal(r.stale, undefined);
  assert.deepEqual(events, ['deployments', 'read', 'usage']);
  assert.equal(state.patches, 0);
});

await t('名字撞了别的绑定：409，不 PATCH', async () => {
  const { deps, events, state } = fakeDeps();
  const r = await applyVpcUpdate([...NEXT, { name: 'VPC_SVC', target: 'cf1:network' }], BASE, deps);
  assert.deepEqual(r, { ok: false, status: 409, error: '绑定名 VPC_SVC 已经被别的绑定占用' });
  assert.deepEqual(events, ['deployments', 'read']);
  assert.equal(state.patches, 0);
});

await t('Cloudflare 明确拒绝 PATCH（4xx、重定向）：502，审计记失败，不重读，不存设置，不重试', async () => {
  for (const status of [400, 403, 302]) {
    const { deps, events, state } = fakeDeps({
      patchBindings: async () => {
        events.push('patch');
        state.patches++;
        throw new CfApiError(`Cloudflare API 报错（HTTP ${status}）：10021 binding VPC_OFFICE is invalid`, status);
      },
    });
    const r = await applyVpcUpdate(NEXT, BASE, deps);
    assert.deepEqual(r, { ok: false, status: 502, error: `Cloudflare API 报错（HTTP ${status}）：10021 binding VPC_OFFICE is invalid` });
    assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start', 'patch', 'audit-finish']);
    assert.equal(state.patches, 1);
    assert.equal(state.finished, `error 502: Cloudflare API 报错（HTTP ${status}）：10021 binding VPC_OFFICE is invalid`);
    assert.equal(state.saved, null);
  }
});

await t('PATCH 没收到结果（超时、断连、5xx）：不重发，重读一次；已经生效就按成功，照样存设置', async () => {
  for (const err of [timeout(), new CfApiError('Cloudflare API 报错（HTTP 504）', 504), new TypeError('socket hang up')]) {
    const { deps, events, state } = fakeDeps({
      patchBindings: async () => {
        events.push('patch');
        state.patches++;
        throw err;
      },
    });
    const r = await applyVpcUpdate(NEXT, BASE, deps);
    assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start', 'patch', 'read', 'deployments', 'save', 'audit-finish']);
    assert.equal(state.patches, 1);
    assert.equal(r.ok, true);
    assert.deepEqual(r.applied, { bindings: NEXT, at: T0, by: 'admin(a@b.com)', versionId: V_NEW, fromVersionId: V_CUR });
    assert.deepEqual(state.saved, r.applied);
    assert.equal(state.finished, `ok version=${V_NEW} from=${V_CUR} rechecked`);
  }
});

await t('PATCH 没收到结果，重读发现没改成（没变，或者成了别的样子）：502，审计记失败，不存设置', async () => {
  const { deps, events, state } = fakeDeps({
    reads: [EXISTING, EXISTING],
    patchBindings: async () => {
      events.push('patch');
      state.patches++;
      throw timeout();
    },
  });
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  const error = '修改请求没有收到 Cloudflare 的结果（连不上 Cloudflare API：The operation was aborted due to timeout），重读发现绑定没有变成要改的样子，请刷新后再试';
  assert.deepEqual(r, { ok: false, status: 502, error });
  assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start', 'patch', 'read', 'audit-finish']);
  assert.equal(state.patches, 1);
  assert.equal(state.finished, `error 502: ${error}`);
  assert.equal(L(state.finished), 'error 502: No result came back from Cloudflare for the change (Cannot reach the Cloudflare API: The operation was aborted due to timeout); a re-read shows the bindings did not become what was requested. Refresh and try again.');
  assert.equal(state.saved, null);
  // 重读到的既不是原来的、也不是要改成的（别人同时改了）：同样按失败，不存设置
  const odd = fakeDeps({
    reads: [EXISTING, [...EXISTING, { type: 'vpc_network', name: 'VPC_ELSE', network_id: 'cf1:network' }]],
    patchBindings: async () => {
      throw timeout();
    },
  });
  const o = await applyVpcUpdate(NEXT, BASE, odd.deps);
  assert.equal(o.status, 502);
  assert.equal(o.unknown, undefined);
  assert.equal(odd.state.saved, null);
});

await t('PATCH 没收到结果，重读也失败：504 unknown，审计照实写结果未知，不存设置', async () => {
  const { deps, events, state } = fakeDeps({
    reads: [EXISTING, new CfApiError('Cloudflare API 报错（HTTP 500）', 500)],
    patchBindings: async () => {
      events.push('patch');
      state.patches++;
      throw timeout();
    },
  });
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  assert.equal(r.ok, false);
  assert.equal(r.status, 504);
  assert.equal(r.unknown, true);
  assert.equal(
    r.error,
    '修改请求没有收到 Cloudflare 的结果（连不上 Cloudflare API：The operation was aborted due to timeout），重读也失败了（Cloudflare API 报错（HTTP 500））：结果未知，请刷新确认',
  );
  assert.match(r.error, /结果未知，请刷新确认$/);
  assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start', 'patch', 'read', 'audit-finish']);
  assert.equal(state.patches, 1);
  assert.equal(state.finished, `error 504: ${r.error}`);
  assert.equal(
    L(r.error),
    'No result came back from Cloudflare for the change (Cannot reach the Cloudflare API: The operation was aborted due to timeout), and re-reading also failed (Cloudflare API error (HTTP 500)): the outcome is unknown. Refresh to check.',
  );
  assert.equal(state.saved, null);
});

await t('新版本 id 查不到、最新部署还是改前那个：照样成功，只记改前的版本', async () => {
  for (const second of [[dep(V_CUR)], [], new CfApiError('Cloudflare API 报错（HTTP 500）', 500)]) {
    const { deps, state } = fakeDeps({ deploys: [[dep(V_CUR)], second] });
    const r = await applyVpcUpdate(NEXT, BASE, deps);
    assert.equal(r.ok, true);
    assert.equal(r.applied.versionId, null);
    assert.equal(r.applied.fromVersionId, V_CUR);
    assert.equal(state.finished, `ok from=${V_CUR}`);
    assert.equal(state.saved.versionId, null);
  }
});

await t('改好了但设置没存上：接口不报成功，审计结果仍以 ok 开头并标 settings-not-saved', async () => {
  const { deps, events, state } = fakeDeps({
    saveApplied: async () => {
      events.push('save');
      throw new Error('D1_ERROR');
    },
  });
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  assert.deepEqual(r, { ok: false, status: 500, error: '绑定已经改好，但结果没记进设置。刷新页面后把现在的列表再保存一次' });
  assert.ok(!HAN.test(L(r.error)), L(r.error));
  assert.deepEqual(events, ['deployments', 'read', 'usage', 'audit-start', 'patch', 'deployments', 'save', 'audit-finish']);
  // 绑定确实改了：审计不能算成失败
  assert.equal(state.finished, `ok version=${V_NEW} from=${V_CUR} settings-not-saved`);
  assert.ok(!/^error/.test(state.finished));
});

await t('整条链路接上假的 Cloudflare API：请求顺序和内容都对，Token 不进结果', async () => {
  const deployments = (...ids) => ok({ deployments: ids.map((id) => ({ id: `dep-${id}`, created_on: new Date(T0).toISOString(), versions: [{ version_id: id, percentage: 100 }] })) });
  const { calls, cfg } = fakeCf(deployments(V_CUR), ok({ bindings: EXISTING }), ok({ bindings: [] }), deployments(V_NEW, V_CUR));
  const { deps, state } = fakeDeps({
    deployments: () => listDeployments(cfg),
    readBindings: () => readWorkerBindings(cfg),
    patchBindings: (b) => patchWorkerBindings(cfg, b),
  });
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  assert.equal(r.ok, true);
  assert.deepEqual(calls.map((c) => `${c.init.method} ${c.url.split('/').pop()}`), ['GET deployments', 'GET settings', 'PATCH settings', 'GET deployments']);
  const sentText = await calls[2].init.body.get('settings').text();
  const sent = JSON.parse(sentText);
  assert.deepEqual(Object.keys(sent), ['bindings']);
  assert.equal(sent.bindings.length, EXISTING.length + 1);
  assert.ok(!sentText.includes('SECRET-VALUE-MUST-NOT-LEAK'));
  assert.equal(state.finished, `ok version=${V_NEW} from=${V_CUR}`);
  assert.ok(!JSON.stringify([r, state]).includes(TOKEN));
});

await t('整条链路：PATCH 超时后重读，Cloudflare 其实已经改了', async () => {
  const deployments = (...ids) => ok({ deployments: ids.map((id) => ({ versions: [{ version_id: id, percentage: 100 }] })) });
  const { calls, cfg } = fakeCf(
    deployments(V_CUR),
    ok({ bindings: EXISTING }),
    new Error(`The operation was aborted due to timeout (Authorization: Bearer ${TOKEN})`),
    ok({ bindings: AFTER }),
    deployments(V_NEW, V_CUR),
  );
  const { deps, state } = fakeDeps({
    deployments: () => listDeployments(cfg),
    readBindings: () => readWorkerBindings(cfg),
    patchBindings: (b) => patchWorkerBindings(cfg, b),
  });
  const r = await applyVpcUpdate(NEXT, BASE, deps);
  assert.equal(r.ok, true);
  assert.deepEqual(calls.map((c) => `${c.init.method} ${c.url.split('/').pop()}`), ['GET deployments', 'GET settings', 'PATCH settings', 'GET settings', 'GET deployments']);
  assert.equal(state.finished, `ok version=${V_NEW} from=${V_CUR} rechecked`);
  assert.ok(!JSON.stringify([r, state]).includes(TOKEN));
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
if (failures.length) process.exit(1);
