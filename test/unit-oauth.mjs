// OAuth 授权服务器的单元测试：PKCE、授权请求和回调地址、客户端元数据文档、授权码、刷新轮换、范围。
// 存储部分用 node:sqlite 跑真正的迁移和 SQL（D1 也是 SQLite），不需要启动网关。
// 用法：node test/unit-oauth.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import {
  ACCESS_TOKEN_RE,
  ACCESS_TTL_MS,
  AUTH_CODE_RE,
  CODE_TTL_MS,
  OAUTH_CLIENTS,
  OAuthError,
  REFRESH_TOKEN_RE,
  REFRESH_TTL_MS,
  activeTokenNamed,
  authorizationServerMetadata,
  bearerChallenge,
  canonicalUrl,
  cleanupOAuth,
  createGrantWithCode,
  deleteRevokedGrant,
  exchangeCode,
  fetchClientMetadata,
  findAccess,
  getGrant,
  grantActive,
  listGrants,
  oauthActorName,
  oauthHash,
  parseAuthorizeRequest,
  parseTokenForm,
  pkceChallenge,
  pkceMatches,
  protectedResourceMetadata,
  redirectWith,
  refreshTokens,
  revokeGrant,
  sameResource,
} from '../src/oauth.ts';
import { checkCommandPolicies, fileAccessDenied, filterByScope, scopeAllows, scopeFromRow } from '../src/scope.ts';
import { redactCommand } from '../src/redact.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
let passed = 0;
const failures = [];
async function t(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  }
}

const CLIENT = OAUTH_CLIENTS[0].clientId;
const CALLBACK = OAUTH_CLIENTS[0].redirectUris[0];
const ORIGIN = 'https://gw.example.com';
const RESOURCE = `${ORIGIN}/mcp`;
// RFC 7636 附录 B 的例子
const VERIFIER = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
const CHALLENGE = 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM';

const request = (over = {}) => ({
  responseType: 'code',
  clientId: CLIENT,
  redirectUri: CALLBACK,
  codeChallenge: CHALLENGE,
  codeChallengeMethod: 'S256',
  state: 'st-1',
  resource: RESOURCE,
  ...over,
});

function rejects(fn, re) {
  assert.throws(fn, (e) => e instanceof OAuthError && re.test(e.message), `应该被拒绝: ${re}`);
}

// ---------- PKCE ----------
console.log('PKCE');
await t('S256：RFC 7636 的例子能对上', async () => {
  assert.equal(await pkceChallenge(VERIFIER), CHALLENGE);
  assert.equal(await pkceMatches(VERIFIER, CHALLENGE), true);
});
await t('verifier 不对、太短、太长、有非法字符、不是字符串都不通过', async () => {
  assert.equal(await pkceMatches(VERIFIER.slice(0, -1) + 'x', CHALLENGE), false);
  assert.equal(await pkceMatches('short', CHALLENGE), false);
  assert.equal(await pkceMatches('a'.repeat(129), await pkceChallenge('a'.repeat(129))), false);
  assert.equal(await pkceMatches(`${'a'.repeat(42)}+`, await pkceChallenge(`${'a'.repeat(42)}+`)), false);
  assert.equal(await pkceMatches(undefined, CHALLENGE), false);
  assert.equal(await pkceMatches(['x'], CHALLENGE), false);
});
await t('拿 challenge 本身当 verifier（plain 的做法）不通过', async () => {
  assert.equal(await pkceMatches(CHALLENGE, CHALLENGE), false);
});
await t('授权请求只收 S256：plain、没写方法、challenge 格式不对都拒绝', () => {
  rejects(() => parseAuthorizeRequest(request({ codeChallengeMethod: 'plain' }), RESOURCE), /S256/);
  rejects(() => parseAuthorizeRequest(request({ codeChallengeMethod: undefined }), RESOURCE), /S256/);
  rejects(() => parseAuthorizeRequest(request({ codeChallenge: undefined }), RESOURCE), /code_challenge/);
  rejects(() => parseAuthorizeRequest(request({ codeChallenge: 'abc' }), RESOURCE), /code_challenge/);
  rejects(() => parseAuthorizeRequest(request({ codeChallenge: `${CHALLENGE}=` }), RESOURCE), /code_challenge/);
});

// ---------- 授权请求、回调地址 ----------
console.log('\n授权请求');
await t('合规的请求通过，resource 记成网关自己的地址', () => {
  const r = parseAuthorizeRequest(request(), RESOURCE);
  assert.deepEqual(r, { clientId: CLIENT, redirectUri: CALLBACK, codeChallenge: CHALLENGE, state: 'st-1', resource: RESOURCE });
  assert.equal(parseAuthorizeRequest(request({ state: undefined, resource: undefined }), RESOURCE).state, null);
});
await t('redirect_uri 整串精确匹配', () => {
  for (const bad of [
    `${CALLBACK}/`,
    `${CALLBACK}?x=1`,
    `${CALLBACK}#f`,
    CALLBACK.replace('https:', 'http:'),
    CALLBACK.replace('claude.ai', 'CLAUDE.AI'),
    CALLBACK.replace('claude.ai', 'www.claude.ai'),
    CALLBACK.replace('claude.ai', 'claude.ai.evil.example'),
    CALLBACK.replace('claude.ai', 'claude.ai:443'),
    CALLBACK.replace('auth_callback', 'auth_callback/../x'),
    'https://evil.example/api/mcp/auth_callback',
    'http://localhost/callback',
    'http://127.0.0.1:3118/callback',
    '',
    undefined,
    [CALLBACK],
  ]) {
    rejects(() => parseAuthorizeRequest(request({ redirectUri: bad }), RESOURCE), /redirect_uri/);
  }
});
await t('client_id 只认允许列表里写死的那一个', () => {
  for (const [bad, re] of [
    ['http://claude.ai/oauth/mcp-oauth-client-metadata', /https/],
    ['https://evil.example/oauth/mcp-oauth-client-metadata', /不在允许列表/],
    ['https://claude.ai.evil.example/oauth/mcp-oauth-client-metadata', /不在允许列表/],
    ['https://claude.ai@evil.example/oauth/mcp-oauth-client-metadata', /用户名|不在允许列表/],
    ['https://claude.ai:8443/oauth/mcp-oauth-client-metadata', /不在允许列表/],
    ['https://claude.ai/oauth/mcp-oauth-client-metadata#x', /片段/],
    // Claude Code 的那份：主机对，但回调在本机，不在允许列表
    ['https://claude.ai/oauth/claude-code-client-metadata', /不在允许列表/],
    ['https://claude.ai/oauth/mcp-oauth-client-metadata/', /不在允许列表/],
    ['https://claude.ai/oauth/mcp-oauth-client-metadata?x=1', /不在允许列表/],
    ['claude', /https/],
    [undefined, /https/],
    [{ toString: () => CLIENT }, /https/],
  ]) {
    rejects(() => parseAuthorizeRequest(request({ clientId: bad }), RESOURCE), re);
  }
});
await t('response_type 只收 code；state 过长或带控制字符拒绝', () => {
  rejects(() => parseAuthorizeRequest(request({ responseType: 'token' }), RESOURCE), /response_type/);
  rejects(() => parseAuthorizeRequest(request({ state: 'x'.repeat(4097) }), RESOURCE), /state/);
  rejects(() => parseAuthorizeRequest(request({ state: 'a\nb' }), RESOURCE), /state/);
  rejects(() => parseAuthorizeRequest(request({ state: 5 }), RESOURCE), /state/);
});
await t('resource 带了就必须是网关的 MCP 地址（规范写法算同一个）', () => {
  assert.equal(parseAuthorizeRequest(request({ resource: 'HTTPS://GW.Example.com:443/mcp/' }), RESOURCE).resource, RESOURCE);
  for (const bad of [`${ORIGIN}/mcp/x`, ORIGIN, 'https://other.example/mcp', `${RESOURCE}?a=1`, `${RESOURCE}#f`, 'not a url', 7]) {
    rejects(() => parseAuthorizeRequest(request({ resource: bad }), RESOURCE), /resource/);
  }
});
await t('canonicalUrl / sameResource', () => {
  assert.equal(canonicalUrl('HTTPS://A.example:443/mcp/'), 'https://a.example/mcp');
  assert.equal(canonicalUrl('http://127.0.0.1:8787/mcp'), 'http://127.0.0.1:8787/mcp');
  assert.equal(canonicalUrl('https://u:p@a.example/mcp'), null);
  assert.equal(canonicalUrl('ftp://a.example/mcp'), null);
  assert.equal(sameResource('https://a.example/MCP', 'https://a.example/mcp'), false);
});
await t('redirectWith 只往回调地址上加参数，值会转义', () => {
  const u = new URL(redirectWith(CALLBACK, { code: 'c&d=1', state: 'a b#c', skip: null }));
  assert.equal(u.origin + u.pathname, CALLBACK);
  assert.equal(u.searchParams.get('code'), 'c&d=1');
  assert.equal(u.searchParams.get('state'), 'a b#c');
  assert.equal(u.searchParams.has('skip'), false);
  assert.equal(u.hash, '');
});

// ---------- 发现文档 ----------
console.log('\n发现文档');
await t('受保护资源元数据：resource 是 MCP 地址，授权服务器是网关自己', () => {
  const d = protectedResourceMetadata(ORIGIN);
  assert.equal(d.resource, RESOURCE);
  assert.deepEqual(d.authorization_servers, [ORIGIN]);
});
await t('授权服务器元数据：S256、CIMD 和 none 同时声明，不给注册接口', () => {
  const d = authorizationServerMetadata(ORIGIN);
  assert.equal(d.issuer, ORIGIN);
  assert.equal(d.authorization_endpoint, `${ORIGIN}/oauth/authorize`);
  assert.equal(d.token_endpoint, `${ORIGIN}/oauth/token`);
  assert.deepEqual(d.code_challenge_methods_supported, ['S256']);
  assert.equal(d.client_id_metadata_document_supported, true);
  assert.deepEqual(d.token_endpoint_auth_methods_supported, ['none']);
  assert.deepEqual(d.grant_types_supported, ['authorization_code', 'refresh_token']);
  assert.equal('registration_endpoint' in d, false);
});
await t('401 的 WWW-Authenticate 带 resource_metadata', () => {
  assert.equal(bearerChallenge(ORIGIN), `Bearer resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`);
  assert.equal(
    bearerChallenge(ORIGIN, 'invalid_token'),
    `Bearer error="invalid_token", resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource/mcp"`,
  );
});

// ---------- 客户端元数据文档 ----------
console.log('\n客户端元数据文档（CIMD）');
const DOC = {
  client_id: CLIENT,
  client_name: 'Claude',
  redirect_uris: [CALLBACK],
  grant_types: ['authorization_code', 'refresh_token'],
  response_types: ['code'],
  token_endpoint_auth_method: 'none',
};
const jsonRes = (doc, init = {}) => new Response(typeof doc === 'string' ? doc : JSON.stringify(doc), { headers: { 'content-type': 'application/json' }, ...init });
function fetcher(make) {
  const calls = [];
  const f = async (url, init) => {
    calls.push({ url, init });
    return make(url, init);
  };
  f.calls = calls;
  return f;
}
async function cimdRejects(opts, re, { clientId = CLIENT, redirectUri = CALLBACK } = {}) {
  await assert.rejects(
    () => fetchClientMetadata(clientId, redirectUri, opts),
    (e) => e instanceof OAuthError && re.test(e.message),
    `应该被拒绝: ${re}`,
  );
}

await t('文档合规：通过，请求只发往写死的地址，不跟随跳转', async () => {
  const f = fetcher(() => jsonRes(DOC));
  const m = await fetchClientMetadata(CLIENT, CALLBACK, { fetch: f });
  assert.deepEqual(m, { clientId: CLIENT, clientName: 'Claude', redirectUris: [CALLBACK] });
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].url, CLIENT);
  assert.equal(f.calls[0].init.redirect, 'manual');
  assert.equal(f.calls[0].init.method, 'GET');
  assert.ok(f.calls[0].init.signal instanceof AbortSignal);
});
await t('文档里的 client_id 和地址不一致：拒绝', async () => {
  await cimdRejects({ fetch: fetcher(() => jsonRes({ ...DOC, client_id: 'https://claude.ai/oauth/other' })) }, /client_id 和它的地址不一致/);
  await cimdRejects({ fetch: fetcher(() => jsonRes({ ...DOC, client_id: undefined })) }, /client_id 和它的地址不一致/);
});
await t('回调地址不在文档的 redirect_uris 里：拒绝', async () => {
  await cimdRejects({ fetch: fetcher(() => jsonRes({ ...DOC, redirect_uris: ['https://claude.ai/other'] })) }, /redirect_uris/);
  await cimdRejects({ fetch: fetcher(() => jsonRes({ ...DOC, redirect_uris: CALLBACK })) }, /redirect_uris/);
  await cimdRejects({ fetch: fetcher(() => jsonRes({ ...DOC, redirect_uris: [`${CALLBACK}/`] })) }, /redirect_uris/);
});
await t('回调地址在文档里、但不在网关自己的允许列表里：不发请求就拒绝', async () => {
  const f = fetcher(() => jsonRes({ ...DOC, redirect_uris: [CALLBACK, 'https://claude.ai/evil'] }));
  await cimdRejects({ fetch: f }, /不在允许列表/, { redirectUri: 'https://claude.ai/evil' });
  assert.equal(f.calls.length, 0);
});
await t('非白名单主机、非 https、不在列表里的地址：不发请求就拒绝', async () => {
  const f = fetcher(() => jsonRes(DOC));
  for (const id of [
    'https://evil.example/oauth/mcp-oauth-client-metadata',
    'http://claude.ai/oauth/mcp-oauth-client-metadata',
    'https://169.254.169.254/latest/meta-data',
    'https://localhost/x',
    'https://claude.ai:8443/oauth/mcp-oauth-client-metadata',
    'https://claude.ai/oauth/claude-code-client-metadata',
  ]) {
    await cimdRejects({ fetch: f }, /https|不在允许列表/, { clientId: id });
  }
  assert.equal(f.calls.length, 0);
});
await t('超时：响应头一直不来', async () => {
  const f = fetcher((_u, init) => new Promise((_res, rej) => init.signal.addEventListener('abort', () => rej(new Error('aborted')))));
  const t0 = Date.now();
  await cimdRejects({ fetch: f, timeoutMs: 40 }, /超时/);
  assert.ok(Date.now() - t0 < 2000);
});
await t('超时：响应体一直不结束', async () => {
  const f = fetcher(() => new Response(new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{"client_id":')); } })));
  await cimdRejects({ fetch: f, timeoutMs: 40 }, /超时/);
});
await t('超大：Content-Length 超限、或者读着读着超限', async () => {
  await cimdRejects({ fetch: fetcher(() => jsonRes(DOC, { headers: { 'content-length': '999999' } })), maxBytes: 1024 }, /过大/);
  const big = JSON.stringify({ ...DOC, pad: 'x'.repeat(5000) });
  const stream = () =>
    new Response(
      new ReadableStream({
        start(c) {
          for (let i = 0; i < big.length; i += 500) c.enqueue(new TextEncoder().encode(big.slice(i, i + 500)));
          c.close();
        },
      }),
    );
  await cimdRejects({ fetch: fetcher(stream), maxBytes: 1024 }, /过大/);
  // 同一份内容，上限够大时能通过
  assert.equal((await fetchClientMetadata(CLIENT, CALLBACK, { fetch: fetcher(stream), maxBytes: 64 * 1024 })).clientId, CLIENT);
});
await t('跳转：3xx 一律拒绝，不去跟', async () => {
  for (const status of [301, 302, 303, 307, 308]) {
    const f = fetcher(() => new Response(null, { status, headers: { location: 'https://evil.example/doc' } }));
    await cimdRejects({ fetch: f }, /跳转/);
    assert.equal(f.calls.length, 1);
  }
});
await t('非 200、不是 JSON 对象、取不到：拒绝', async () => {
  await cimdRejects({ fetch: fetcher(() => new Response('nope', { status: 404 })) }, /HTTP 404/);
  await cimdRejects({ fetch: fetcher(() => jsonRes('<html>')) }, /不是 JSON 对象/);
  await cimdRejects({ fetch: fetcher(() => jsonRes('[]')) }, /不是 JSON 对象/);
  await cimdRejects({ fetch: fetcher(() => Promise.reject(new Error('dns'))) }, /读不到/);
});
await t('要客户端密钥的客户端（非公开客户端）：拒绝', async () => {
  await cimdRejects({ fetch: fetcher(() => jsonRes({ ...DOC, token_endpoint_auth_method: 'private_key_jwt' })) }, /公开客户端/);
});
await t('文档里的名字只当参考：去掉控制字符并截短', async () => {
  const m = await fetchClientMetadata(CLIENT, CALLBACK, { fetch: fetcher(() => jsonRes({ ...DOC, client_name: `a\u0000b\n${'x'.repeat(300)}` })) });
  assert.equal(m.clientName.length, 100);
  assert.ok(!/[\u0000-\u001f]/.test(m.clientName));
});

// ---------- 存储：node:sqlite 上的 D1 替身 ----------
function makeDb() {
  const db = new DatabaseSync(':memory:');
  db.exec('PRAGMA foreign_keys = ON');
  db.exec('CREATE TABLE connections (name TEXT PRIMARY KEY)');
  db.exec('CREATE TABLE api_tokens (id TEXT PRIMARY KEY, name TEXT NOT NULL, revoked_at INTEGER)');
  db.exec(fs.readFileSync(path.join(ROOT, 'migrations', '0014_oauth.sql'), 'utf8'));
  for (const n of ['web-1', 'web-2', 'db-1']) db.prepare('INSERT INTO connections (name) VALUES (?)').run(n);
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    exec() {
      const s = db.prepare(sql);
      if (/^\s*SELECT\b/i.test(sql) || /\bRETURNING\b/i.test(sql)) {
        const results = s.all(...args);
        return { results, meta: { changes: results.length } };
      }
      return { results: [], meta: { changes: Number(s.run(...args).changes) } };
    },
    async first() {
      return this.exec().results[0] ?? null;
    },
    async all() {
      return this.exec();
    },
    async run() {
      return this.exec();
    },
  });
  const d1 = {
    raw: db,
    /** 设成数字：下一次 batch 执行到第几条语句时出错（模拟 D1 中途失败），整批回滚 */
    failBatchAt: null,
    prepare: (sql) => stmt(sql),
    async batch(list) {
      db.exec('BEGIN');
      try {
        const out = list.map((s, i) => {
          if (d1.failBatchAt === i) throw new Error('D1_ERROR: injected');
          return s.exec();
        });
        db.exec('COMMIT');
        return out;
      } catch (e) {
        db.exec('ROLLBACK');
        throw e;
      }
    },
  };
  return d1;
}

const ALL = { connections: null, commandWhitelist: [], commandBlacklist: [] };
let seq = 0;
async function approve(db, over = {}, now = 1_000_000) {
  const g = {
    id: `og_test${String(++seq).padStart(6, '0')}`,
    name: `claude-ai-${seq}`,
    clientId: CLIENT,
    redirectUri: CALLBACK,
    resource: RESOURCE,
    codeChallenge: CHALLENGE,
    createdBy: 'admin',
    expiresAt: null,
    scope: ALL,
    ...over,
  };
  const r = await createGrantWithCode(db, g, now);
  return { g, r };
}
const codeParams = (code, over = {}) => ({ code, clientId: CLIENT, redirectUri: CALLBACK, codeVerifier: VERIFIER, resource: RESOURCE, ...over });

console.log('\n授权码');
await t('批准后拿到授权码，库里只有哈希', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  assert.equal(r.ok, true);
  assert.match(r.code, AUTH_CODE_RE);
  assert.equal(r.codeExpiresAt, 1_000_000 + CODE_TTL_MS);
  const row = db.raw.prepare('SELECT * FROM oauth_codes').get();
  assert.equal(row.code_hash, await oauthHash(r.code));
  assert.equal(row.code_challenge, CHALLENGE);
  assert.equal(row.redirect_uri, CALLBACK);
  assert.equal(row.resource, RESOURCE);
  assert.equal((await getGrant(db, g.id)).activated_at, null);
  const dump = JSON.stringify([db.raw.prepare('SELECT * FROM oauth_codes').all(), db.raw.prepare('SELECT * FROM oauth_grants').all()]);
  assert.ok(!dump.includes(r.code));
});
await t('换令牌成功：访问令牌约一小时，带刷新令牌，库里只有哈希', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  const tok = await exchangeCode(db, codeParams(r.code), 1_000_500);
  assert.equal(tok.ok, true);
  assert.equal(tok.first, true);
  assert.match(tok.accessToken, ACCESS_TOKEN_RE);
  assert.match(tok.refreshToken, REFRESH_TOKEN_RE);
  assert.equal(tok.expiresIn, ACCESS_TTL_MS / 1000);
  assert.equal((await getGrant(db, g.id)).activated_at, 1_000_500);
  const dump = JSON.stringify(db.raw.prepare('SELECT * FROM oauth_tokens').all());
  assert.ok(!dump.includes(tok.accessToken) && !dump.includes(tok.refreshToken));
  assert.equal((await findAccess(db, tok.accessToken, 1_000_600)).grant_id, g.id);
});
await t('授权码只能用一次：第二次被拒，并吊销整条授权（第一次发的令牌一起失效）', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  const tok = await exchangeCode(db, codeParams(r.code), 1_000_500);
  assert.equal(tok.ok, true);
  const again = await exchangeCode(db, codeParams(r.code), 1_000_600);
  assert.equal(again.ok, false);
  assert.equal(again.error, 'invalid_grant');
  assert.equal(again.revoked.reason, 'code-reuse');
  assert.equal(again.revoked.grant.id, g.id);
  assert.equal(await findAccess(db, tok.accessToken, 1_000_700), null);
  const ref = await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, 1_000_700);
  assert.equal(ref.ok, false);
  assert.equal(ref.error, 'invalid_grant');
  // 第三次再来：还是拒绝，授权已经吊销过，不再重复报
  const third = await exchangeCode(db, codeParams(r.code), 1_000_800);
  assert.equal(third.ok, false);
  assert.equal(third.revoked, undefined);
});
await t('授权码 60 秒过期', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  const late = await exchangeCode(db, codeParams(r.code), 1_000_000 + CODE_TTL_MS);
  assert.equal(late.ok, false);
  assert.equal(late.error, 'invalid_grant');
  assert.match(late.description, /expired/);
  assert.notEqual((await getGrant(db, g.id)).revoked_at, null);
  const { r: r2 } = await approve(db);
  assert.equal((await exchangeCode(db, codeParams(r2.code), 1_000_000 + CODE_TTL_MS - 1)).ok, true);
});
await t('PKCE 不对：拒绝，授权码作废，之后拿对的 verifier 也换不到', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  const bad = await exchangeCode(db, codeParams(r.code, { codeVerifier: 'x'.repeat(43) }), 1_000_100);
  assert.equal(bad.ok, false);
  assert.equal(bad.error, 'invalid_grant');
  assert.equal(bad.revoked.reason, 'code-failed');
  const good = await exchangeCode(db, codeParams(r.code), 1_000_200);
  assert.equal(good.ok, false);
  assert.equal((await getGrant(db, g.id)).revoked_reason, 'code-failed');
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_tokens').get().n, 0);
});
await t('回调地址、客户端、resource 和批准时不一致：拒绝', async () => {
  for (const over of [
    { redirectUri: `${CALLBACK}/` },
    { redirectUri: 'https://evil.example/cb' },
    { clientId: 'https://claude.ai/oauth/claude-code-client-metadata' },
    { resource: 'https://other.example/mcp' },
  ]) {
    const db = makeDb();
    const { r } = await approve(db);
    const res = await exchangeCode(db, codeParams(r.code, over), 1_000_100);
    assert.equal(res.ok, false, JSON.stringify(over));
    assert.equal(res.error, 'invalid_grant');
    assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_tokens').get().n, 0);
  }
});
await t('resource 不带也行（授权时已经绑定）；缺参数是 invalid_request；乱写的授权码是 invalid_grant', async () => {
  const db = makeDb();
  const { r } = await approve(db);
  assert.equal((await exchangeCode(db, codeParams(r.code, { resource: undefined }), 1_000_100)).ok, true);
  assert.equal((await exchangeCode(db, codeParams(undefined), 1_000_100)).error, 'invalid_request');
  assert.equal((await exchangeCode(db, codeParams(r.code, { codeVerifier: undefined }), 1_000_100)).error, 'invalid_request');
  assert.equal((await exchangeCode(db, codeParams('cfc_' + 'A'.repeat(43)), 1_000_100)).error, 'invalid_grant');
  assert.equal((await exchangeCode(db, codeParams("' OR 1=1 --"), 1_000_100)).error, 'invalid_grant');
});
await t('同一个授权码并发换两次：最多一个拿到令牌，被当成重用时授权吊销、令牌都不能用', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  const results = await Promise.all([exchangeCode(db, codeParams(r.code), 1_000_100), exchangeCode(db, codeParams(r.code), 1_000_100)]);
  const won = results.filter((x) => x.ok);
  assert.ok(won.length <= 1);
  assert.ok(results.some((x) => !x.ok && x.error === 'invalid_grant'));
  const grant = await getGrant(db, g.id);
  assert.equal(grant.revoked_reason, 'code-reuse');
  for (const w of won) assert.equal(await findAccess(db, w.accessToken, 1_000_200), null);
});
await t('授权吊销以后，没用过的授权码换不到令牌', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  assert.equal((await revokeGrant(db, g.id, 'admin', 1_000_050)).revoked_reason, 'admin');
  assert.equal((await exchangeCode(db, codeParams(r.code), 1_000_100)).ok, false);
});

await t('换令牌写到一半出错（D1 抖动）：授权码没被烧掉、不留半截令牌，照原样重试能成', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  for (const at of [0, 1, 2, 3, 4]) {
    db.failBatchAt = at;
    await assert.rejects(exchangeCode(db, codeParams(r.code), 1_000_100), /injected/);
    db.failBatchAt = null;
    assert.equal(db.raw.prepare('SELECT used_at FROM oauth_codes').get().used_at, null, `第 ${at} 条出错`);
    assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_tokens').get().n, 0);
    const now = await getGrant(db, g.id);
    assert.equal(now.revoked_at, null);
    assert.equal(now.activated_at, null);
  }
  const ok = await exchangeCode(db, codeParams(r.code), 1_000_200);
  assert.equal(ok.ok, true);
  assert.ok(await findAccess(db, ok.accessToken, 1_000_300));
});

console.log('\n批准时的检查');
await t('同名的有效授权：拒绝；吊销后名字可以再用', async () => {
  const db = makeDb();
  const { g, r } = await approve(db, { name: 'laptop' });
  assert.equal((await exchangeCode(db, codeParams(r.code), 1_000_100)).ok, true);
  assert.deepEqual((await approve(db, { name: 'laptop' })).r, { ok: false, reason: 'name-taken' });
  await revokeGrant(db, g.id, 'admin', 1_000_200);
  assert.equal((await approve(db, { name: 'laptop' })).r.ok, true);
});
await t('同名但一直没换到令牌的旧记录直接换掉，它的授权码跟着失效', async () => {
  const db = makeDb();
  const first = await approve(db, { name: 'laptop' });
  const second = await approve(db, { name: 'laptop' });
  assert.equal(second.r.ok, true);
  assert.equal(await getGrant(db, first.g.id), null);
  assert.equal((await exchangeCode(db, codeParams(first.r.code), 1_000_100)).ok, false);
  assert.equal((await exchangeCode(db, codeParams(second.r.code), 1_000_100)).ok, true);
  assert.equal((await listGrants(db)).length, 1);
});
await t('同名替换时这次批准写不进去（机器刚被删）：旧的那条不动，它的授权码照样能换', async () => {
  const db = makeDb();
  const first = await approve(db, { name: 'same' });
  const second = await approve(db, { name: 'same', scope: { ...ALL, connections: ['web-1', 'gone'] } });
  assert.deepEqual(second.r, { ok: false, reason: 'scope-gone' });
  assert.ok(await getGrant(db, first.g.id));
  assert.equal(await getGrant(db, second.g.id), null);
  assert.equal((await exchangeCode(db, codeParams(first.r.code), 1_000_100)).ok, true);
});
await t('activeTokenNamed：有没有未吊销的令牌叫这个名字，不分大小写', async () => {
  const db = makeDb();
  db.raw.prepare('INSERT INTO api_tokens (id, name, revoked_at) VALUES (?, ?, ?)').run('t1', 'oauth:Ops', null);
  db.raw.prepare('INSERT INTO api_tokens (id, name, revoked_at) VALUES (?, ?, ?)').run('t2', 'oauth:old', 123);
  assert.equal(await activeTokenNamed(db, 'oauth:ops'), true);
  assert.equal(await activeTokenNamed(db, 'OAUTH:OPS'), true);
  assert.equal(await activeTokenNamed(db, 'oauth:old'), false);
  assert.equal(await activeTokenNamed(db, 'oauth:nobody'), false);
});
await t('范围里有不存在的机器：不写入', async () => {
  const db = makeDb();
  const { r } = await approve(db, { scope: { ...ALL, connections: ['web-1', 'gone'] } });
  assert.deepEqual(r, { ok: false, reason: 'scope-gone' });
  assert.equal((await listGrants(db)).length, 0);
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_codes').get().n, 0);
});

// ---------- 刷新 ----------
console.log('\n刷新令牌');
async function connected(db, over = {}, now = 1_000_000) {
  const { g, r } = await approve(db, over, now);
  const tok = await exchangeCode(db, codeParams(r.code), now + 100);
  assert.equal(tok.ok, true);
  return { g, tok };
}
await t('刷新换一对新的，旧刷新令牌作废，旧访问令牌到期前还能用', async () => {
  const db = makeDb();
  const { g, tok } = await connected(db);
  const next = await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT, resource: RESOURCE }, 2_000_000);
  assert.equal(next.ok, true);
  assert.equal(next.first, false);
  assert.notEqual(next.accessToken, tok.accessToken);
  assert.notEqual(next.refreshToken, tok.refreshToken);
  assert.equal(next.expiresIn, ACCESS_TTL_MS / 1000);
  assert.equal((await findAccess(db, next.accessToken, 2_000_100)).grant_id, g.id);
  assert.equal((await findAccess(db, tok.accessToken, 2_000_100)).grant_id, g.id);
  // 连着刷新几轮都行
  const third = await refreshTokens(db, { refreshToken: next.refreshToken, clientId: CLIENT }, 3_000_000);
  assert.equal(third.ok, true);
});
await t('换掉的刷新令牌又被拿来用：吊销整条授权，新发的令牌全部失效', async () => {
  const db = makeDb();
  const { g, tok } = await connected(db);
  const next = await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, 2_000_000);
  assert.equal(next.ok, true);
  const replay = await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, 2_000_500);
  assert.equal(replay.ok, false);
  assert.equal(replay.error, 'invalid_grant');
  assert.equal(replay.revoked.reason, 'refresh-reuse');
  assert.equal(replay.revoked.grant.id, g.id);
  assert.equal(await findAccess(db, next.accessToken, 2_000_600), null);
  assert.equal(await findAccess(db, tok.accessToken, 2_000_600), null);
  const after = await refreshTokens(db, { refreshToken: next.refreshToken, clientId: CLIENT }, 2_000_700);
  assert.equal(after.ok, false);
  assert.equal(after.error, 'invalid_grant');
  assert.equal((await getGrant(db, g.id)).revoked_reason, 'refresh-reuse');
});
await t('同一个刷新令牌并发换两次：一个成功，另一个按重用处理', async () => {
  const db = makeDb();
  const { tok } = await connected(db);
  const p = { refreshToken: tok.refreshToken, clientId: CLIENT };
  // 两个请求落在同一毫秒：最容易出岔子的情况
  const [a, b] = await Promise.all([refreshTokens(db, p, 2_000_000), refreshTokens(db, p, 2_000_000)]);
  assert.equal([a, b].filter((x) => x.ok).length, 1);
  assert.equal([a, b].find((x) => !x.ok).error, 'invalid_grant');
  // 授权按重用吊销；抢到的那一方拿到的令牌也跟着失效，库里不留这条授权的任何令牌
  const row = db.raw.prepare('SELECT revoked_at, revoked_reason FROM oauth_grants').get();
  assert.ok(row.revoked_at);
  assert.equal(row.revoked_reason, 'refresh-reuse');
  assert.equal(await findAccess(db, [a, b].find((x) => x.ok).accessToken, 2_000_001), null);
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_tokens').get().n, 0);
});
await t('刷新写到一半出错（D1 抖动）：旧刷新令牌没被烧掉，照原样重试能成，不会被当成重用', async () => {
  const db = makeDb();
  const { g, r } = await approve(db);
  const first = await exchangeCode(db, codeParams(r.code), 1_000_100);
  const count = () => db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_tokens').get().n;
  const before = count();
  for (const at of [0, 1, 2, 3, 4]) {
    db.failBatchAt = at;
    await assert.rejects(refreshTokens(db, { refreshToken: first.refreshToken, clientId: CLIENT }, 1_000_200), /injected/);
    db.failBatchAt = null;
    assert.equal(count(), before, `第 ${at} 条出错`);
    assert.equal(db.raw.prepare('SELECT used_at FROM oauth_tokens WHERE token_hash = ?').get(await oauthHash(first.refreshToken)).used_at, null);
  }
  const again = await refreshTokens(db, { refreshToken: first.refreshToken, clientId: CLIENT }, 1_000_300);
  assert.equal(again.ok, true);
  assert.equal((await getGrant(db, g.id)).revoked_at, null);
  assert.ok(await findAccess(db, again.accessToken, 1_000_400));
});
await t('不认识的、格式不对的刷新令牌：invalid_grant；拿访问令牌当刷新令牌也不行', async () => {
  const db = makeDb();
  const { tok } = await connected(db);
  assert.equal((await refreshTokens(db, { refreshToken: 'cfr_' + 'A'.repeat(43), clientId: CLIENT }, 2_000_000)).error, 'invalid_grant');
  assert.equal((await refreshTokens(db, { refreshToken: 'nope', clientId: CLIENT }, 2_000_000)).error, 'invalid_grant');
  assert.equal((await refreshTokens(db, { refreshToken: tok.accessToken, clientId: CLIENT }, 2_000_000)).error, 'invalid_grant');
  assert.equal((await refreshTokens(db, { clientId: CLIENT }, 2_000_000)).error, 'invalid_request');
  // 拿刷新令牌当访问令牌用也不行
  assert.equal(await findAccess(db, tok.refreshToken, 2_000_000), null);
});
await t('客户端或 resource 写错：拒绝，但不作废刷新令牌', async () => {
  const db = makeDb();
  const { tok } = await connected(db);
  const wrongClient = await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: 'https://claude.ai/oauth/other' }, 2_000_000);
  assert.equal(wrongClient.error, 'invalid_grant');
  const wrongRes = await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT, resource: 'https://other.example/mcp' }, 2_000_000);
  assert.equal(wrongRes.error, 'invalid_target');
  assert.equal((await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, 2_000_100)).ok, true);
});
await t('刷新令牌闲置 30 天过期；每次轮换重新算', async () => {
  const db = makeDb();
  const { tok } = await connected(db, {}, 0);
  const at = 100 + REFRESH_TTL_MS;
  assert.equal((await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, at)).error, 'invalid_grant');
  const db2 = makeDb();
  const c2 = await connected(db2, {}, 0);
  const mid = await refreshTokens(db2, { refreshToken: c2.tok.refreshToken, clientId: CLIENT }, at - 1000);
  assert.equal(mid.ok, true);
  assert.equal((await refreshTokens(db2, { refreshToken: mid.refreshToken, clientId: CLIENT }, at + 86_400_000)).ok, true);
});
await t('访问令牌一小时过期', async () => {
  const db = makeDb();
  const { tok } = await connected(db, {}, 0);
  assert.ok(await findAccess(db, tok.accessToken, 100 + ACCESS_TTL_MS - 1));
  assert.equal(await findAccess(db, tok.accessToken, 100 + ACCESS_TTL_MS), null);
});
await t('授权有有效期：令牌不会活得比它久，到期后访问和刷新都被拒', async () => {
  const db = makeDb();
  const { tok } = await connected(db, { expiresAt: 600_000 }, 0);
  assert.equal(tok.expiresIn, Math.floor((600_000 - 100) / 1000));
  assert.ok(await findAccess(db, tok.accessToken, 599_999));
  assert.equal(await findAccess(db, tok.accessToken, 600_000), null);
  assert.equal((await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, 600_000)).error, 'invalid_grant');
});
await t('管理员吊销：访问令牌马上查不到，刷新被拒，令牌记录一并删掉', async () => {
  const db = makeDb();
  const { g, tok } = await connected(db);
  assert.ok(await findAccess(db, tok.accessToken, 1_000_200));
  const r = await revokeGrant(db, g.id, 'admin', 1_000_300);
  assert.equal(r.revoked_at, 1_000_300);
  assert.equal(await findAccess(db, tok.accessToken, 1_000_301), null);
  assert.equal((await refreshTokens(db, { refreshToken: tok.refreshToken, clientId: CLIENT }, 1_000_302)).error, 'invalid_grant');
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_tokens').get().n, 0);
  // 再吊销一次返回 null；删掉以后列表里没有了
  assert.equal(await revokeGrant(db, g.id, 'admin', 1_000_400), null);
  assert.equal((await deleteRevokedGrant(db, g.id)).id, g.id);
  assert.equal((await listGrants(db)).length, 0);
});
await t('没吊销的授权删不掉', async () => {
  const db = makeDb();
  const { g } = await connected(db);
  assert.equal(await deleteRevokedGrant(db, g.id), null);
  assert.equal((await listGrants(db)).length, 1);
});

// ---------- 范围 ----------
console.log('\n范围');
await t('访问令牌带出授权的范围：机器、命令黑白名单都生效', async () => {
  const db = makeDb();
  const scope = { connections: ['web-1'], commandWhitelist: [], commandBlacklist: ['^rm\\s'] };
  const { tok } = await connected(db, { scope });
  const row = await findAccess(db, tok.accessToken, 1_000_200);
  const s = scopeFromRow(row);
  assert.deepEqual(s, scope);
  assert.equal(scopeAllows(s, 'web-1'), true);
  assert.equal(scopeAllows(s, 'db-1'), false);
  assert.deepEqual(filterByScope(s, [{ name: 'web-1' }, { name: 'web-2' }, { name: 'db-1' }]), [{ name: 'web-1' }]);
  const machine = { whitelist: [], blacklist: [] };
  assert.equal(checkCommandPolicies(machine, s, 'uptime'), null);
  assert.match(checkCommandPolicies(machine, s, 'rm -rf /tmp/x'), /黑名单/);
  assert.equal(fileAccessDenied(machine, s), null);
});
await t('带白名单的授权：只放行命中的命令，文件接口关闭', async () => {
  const db = makeDb();
  const { tok } = await connected(db, { scope: { connections: null, commandWhitelist: ['^uptime$'], commandBlacklist: [] } });
  const s = scopeFromRow(await findAccess(db, tok.accessToken, 1_000_200));
  assert.equal(s.connections, null);
  assert.equal(checkCommandPolicies({ whitelist: [], blacklist: [] }, s, 'uptime'), null);
  assert.match(checkCommandPolicies({ whitelist: [], blacklist: [] }, s, 'id'), /白名单/);
  assert.match(fileAccessDenied({ whitelist: [], blacklist: [] }, s), /白名单/);
});
await t('范围是空数组：一台机器都不能访问', async () => {
  const db = makeDb();
  const { tok } = await connected(db, { scope: { ...ALL, connections: [] } });
  const s = scopeFromRow(await findAccess(db, tok.accessToken, 1_000_200));
  assert.deepEqual(s.connections, []);
  assert.equal(scopeAllows(s, 'web-1'), false);
});
await t('范围读不懂时按一台都不能访问处理', async () => {
  const db = makeDb();
  const { g, tok } = await connected(db);
  db.raw.prepare('UPDATE oauth_grants SET command_blacklist = ? WHERE id = ?').run('not json', g.id);
  const s = scopeFromRow(await findAccess(db, tok.accessToken, 1_000_200));
  assert.deepEqual(s.connections, []);
});
await t('鉴权要用的字段：授权名、批准时间、绑定的资源', async () => {
  const db = makeDb();
  const { g, tok } = await connected(db, { name: 'laptop' });
  const row = await findAccess(db, tok.accessToken, 1_000_200);
  assert.equal(row.name, 'laptop');
  assert.equal(oauthActorName(row.name), 'oauth:laptop');
  assert.equal(row.created_at, 1_000_000);
  assert.equal(row.resource, RESOURCE);
  assert.equal(row.grant_id, g.id);
});

// ---------- 其他 ----------
await t('grantActive：执行前再看一次授权，吊销、到期、不存在都是 false', async () => {
  const db = makeDb();
  const { g } = await approve(db, { expiresAt: 2_000_000 });
  assert.equal(await grantActive(db, g.id, 1_500_000), true);
  assert.equal(await grantActive(db, g.id, 2_000_000), false);
  assert.equal(await grantActive(db, 'og_nope00000000', 1_500_000), false);
  await revokeGrant(db, g.id, 'admin', 1_600_000);
  assert.equal(await grantActive(db, g.id, 1_700_000), false);
});

console.log('\n其他');
await t('授权服务器元数据声明回调里带 iss', () => {
  assert.equal(authorizationServerMetadata(ORIGIN).authorization_response_iss_parameter_supported, true);
  assert.equal(redirectWith(CALLBACK, { code: 'c', state: 's', iss: ORIGIN }), `${CALLBACK}?code=c&state=s&iss=${encodeURIComponent(ORIGIN)}`);
});
await t('定时清理：过期的令牌、过期一天的授权码、一直没换到令牌的授权', async () => {
  const db = makeDb();
  const DAY = 86_400_000;
  const live = await connected(db, {}, 0);
  await approve(db, {}, 0); // 批准了没换令牌
  await cleanupOAuth(db, DAY - 1);
  assert.equal((await listGrants(db)).length, 2);
  await cleanupOAuth(db, DAY + CODE_TTL_MS + 1);
  const left = await listGrants(db);
  assert.deepEqual(left.map((x) => x.id), [live.g.id]);
  assert.equal(db.raw.prepare('SELECT COUNT(*) AS n FROM oauth_codes').get().n, 0);
  // 访问令牌过期了被删，刷新令牌还在
  assert.deepEqual(db.raw.prepare('SELECT kind FROM oauth_tokens').all().map((x) => x.kind), ['refresh']);
});
await t('定时清理不删已吊销的授权：还没连上就被吊销、授权码校验没过自动作废的，都留给管理员看', async () => {
  const db = makeDb();
  const DAY = 86_400_000;
  const early = await approve(db, {}, 0);
  await revokeGrant(db, early.g.id, 'admin', 10);
  const failed = await approve(db, {}, 0);
  assert.equal((await exchangeCode(db, codeParams(failed.r.code, { codeVerifier: 'x'.repeat(43) }), 20)).error, 'invalid_grant');
  await cleanupOAuth(db, 3 * DAY);
  const left = await listGrants(db);
  assert.deepEqual(left.map((x) => [x.id, x.revoked_reason]).sort(), [[early.g.id, 'admin'], [failed.g.id, 'code-failed']].sort());
  // 管理员自己删得掉
  assert.ok(await deleteRevokedGrant(db, failed.g.id));
});
await t('令牌接口的表单：同一个参数出现两次返回 null', () => {
  assert.deepEqual(parseTokenForm('grant_type=refresh_token&refresh_token=a%2Bb&client_id=x'), {
    grant_type: 'refresh_token',
    refresh_token: 'a+b',
    client_id: 'x',
  });
  assert.equal(parseTokenForm('code=a&code=b'), null);
  assert.deepEqual(parseTokenForm(''), {});
});
await t('审计打码认得 OAuth 的授权码和令牌', () => {
  for (const prefix of ['cfo_', 'cfr_', 'cfc_']) {
    assert.equal(redactCommand(`curl -d token=${prefix}${'a'.repeat(43)} https://x`).includes('a'.repeat(43)), false);
  }
});

console.log(`\n${passed} 通过，${failures.length} 失败`);
if (failures.length) {
  console.log('失败：\n  ' + failures.join('\n  '));
  process.exit(1);
}
