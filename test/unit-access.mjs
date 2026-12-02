// Cloudflare Access JWT 校验和 SSO 管理员判断的单元测试，不需要启动网关。
// 用法：node test/unit-access.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import {
  isSameOriginWebRequest,
  parseAdminEmails,
  ssoAdminEmail,
  verifyAccessJwt,
} from '../src/access.ts';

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

const DOMAIN = 'team.cloudflareaccess.com';
const AUD = 'aud-tag-123';
const NOW = Date.UTC(2026, 10, 30, 12, 0, 0);
const nowSec = Math.floor(NOW / 1000);

const b64url = (buf) => Buffer.from(buf).toString('base64url');
const enc = (obj) => b64url(Buffer.from(JSON.stringify(obj)));

async function makeKey(kid) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  );
  const jwk = { ...(await crypto.subtle.exportKey('jwk', pair.publicKey)), kid };
  return { pair, jwk };
}

async function sign(key, kid, claims, header = {}) {
  const h = enc({ alg: 'RS256', typ: 'JWT', kid, ...header });
  const p = enc(claims);
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key.pair.privateKey, Buffer.from(`${h}.${p}`));
  return `${h}.${p}.${b64url(sig)}`;
}

const good = (extra = {}) => ({
  iss: `https://${DOMAIN}`,
  aud: [AUD],
  email: 'Alice@Example.com',
  exp: nowSec + 600,
  iat: nowSec - 10,
  nbf: nowSec - 10,
  ...extra,
});

const k1 = await makeKey('k1');
const k2 = await makeKey('k2');
const fixedKeys = async () => [k1.jwk];
const verify = (jwt, keys = fixedKeys) => verifyAccessJwt(jwt, DOMAIN, AUD, keys, NOW);

console.log('Access JWT 校验');
await t('正确签名、未过期、签发方和 AUD 对得上：通过', async () => {
  const claims = await verify(await sign(k1, 'k1', good()));
  assert.equal(claims.email, 'Alice@Example.com');
});
await t('AUD 是字符串也认', async () => {
  assert.ok(await verify(await sign(k1, 'k1', good({ aud: AUD }))));
});
await t('过期、未生效、签发方不对、AUD 不对：拒绝', async () => {
  assert.equal(await verify(await sign(k1, 'k1', good({ exp: nowSec - 1 }))), null);
  assert.equal(await verify(await sign(k1, 'k1', good({ exp: undefined }))), null);
  assert.equal(await verify(await sign(k1, 'k1', good({ nbf: nowSec + 3600 }))), null);
  assert.equal(await verify(await sign(k1, 'k1', good({ iss: 'https://evil.cloudflareaccess.com' }))), null);
  assert.equal(await verify(await sign(k1, 'k1', good({ aud: ['other-app'] }))), null);
});
await t('别的私钥签的、改过内容的、alg 不是 RS256 的：拒绝', async () => {
  assert.equal(await verify(await sign(k2, 'k1', good())), null);
  const jwt = await sign(k1, 'k1', good());
  const [h, , s] = jwt.split('.');
  assert.equal(await verify(`${h}.${enc(good({ email: 'mallory@example.com' }))}.${s}`), null);
  const none = `${enc({ alg: 'none', kid: 'k1' })}.${enc(good())}.`;
  assert.equal(await verify(none), null);
  assert.equal(await verify(await sign(k1, 'k1', good(), { alg: 'HS256' })), null);
  assert.equal(await verify('not.a.jwt'), null);
  assert.equal(await verify(''), null);
});
await t('不认识的 kid：强制刷新一次公钥再找', async () => {
  const calls = [];
  const keys = async (refresh) => {
    calls.push(refresh);
    return refresh ? [k1.jwk, k2.jwk] : [k1.jwk];
  };
  assert.ok(await verify(await sign(k2, 'k2', good()), keys));
  assert.deepEqual(calls, [false, true]);
  assert.equal(await verify(await sign(k2, 'k9', good()), keys), null);
});
await t('取公钥失败时拒绝，不抛异常', async () => {
  const boom = async () => {
    throw new Error('network down');
  };
  assert.equal(await verify(await sign(k1, 'k1', good()), boom), null);
});

console.log('SSO 管理员');
await t('管理员名单：逗号、空白、分号都能分隔，不区分大小写，忽略不像邮箱的项', async () => {
  const s = parseAdminEmails(' Alice@Example.com, bob@x.io;carol@y.dev\nnot-an-email ,, ');
  assert.deepEqual([...s].sort(), ['alice@example.com', 'bob@x.io', 'carol@y.dev']);
  assert.equal(parseAdminEmails(undefined).size, 0);
});
await t('名单里的邮箱可以，名单外和 Service Token（没有 email）不行', async () => {
  const admins = parseAdminEmails('alice@example.com');
  assert.equal(ssoAdminEmail({ email: 'ALICE@example.com' }, admins), 'alice@example.com');
  assert.equal(ssoAdminEmail({ email: 'bob@example.com' }, admins), null);
  assert.equal(ssoAdminEmail({ common_name: 'alice@example.com' }, admins), null);
  assert.equal(ssoAdminEmail({ email: ['alice@example.com'] }, admins), null);
  assert.equal(ssoAdminEmail({ email: 'alice@example.com' }, new Set()), null);
});
await t('只认网关自己页面发的请求：要有自定义头，Origin 和 Sec-Fetch-Site 必须同源', async () => {
  const req = (headers) => new Request('https://gw.example.com/v1/admin/connections', { headers });
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1', 'Sec-Fetch-Site': 'same-origin' })), true);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1', Origin: 'https://gw.example.com' })), true);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1' })), true);
  assert.equal(isSameOriginWebRequest(req({ 'Sec-Fetch-Site': 'same-origin' })), false);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': 'yes' })), false);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1', Origin: 'https://evil.example.com' })), false);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1', Origin: 'null' })), false);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1', 'Sec-Fetch-Site': 'cross-site' })), false);
  assert.equal(isSameOriginWebRequest(req({ 'X-CFSSH-Web': '1', 'Sec-Fetch-Site': 'same-site' })), false);
});

console.log(`\n${passed} 通过，${failures.length} 失败`);
if (failures.length) {
  for (const f of failures) console.log(`  ✗ ${f}`);
  process.exit(1);
}
