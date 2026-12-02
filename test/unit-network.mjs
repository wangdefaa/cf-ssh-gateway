// Workers VPC 网络绑定和凭据密文绑定网络的单元测试。不需要启动网关。
// 用法：node test/unit-network.mjs（Node 22.18+ / 23.6+ 直接加载 .ts）
import assert from 'node:assert/strict';
import { isNetworkName, listNetworks, networkAddress, networkBinding } from '../src/network.ts';
import { openPrivSecret, openSecret, routeOf, sealPrivSecret, sealSecret } from '../src/crypto.ts';

let passed = 0;
const failures = [];
async function t(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 4).join('\n    ')}`);
  }
}

const fakeBinding = { connect() {} };

await t('绑定名：VPC 或 VPC_ 加大写字母、数字、下划线', () => {
  for (const ok of ['VPC', 'VPC_HOME', 'VPC_OFFICE_2', 'VPC_1']) assert.ok(isNetworkName(ok), ok);
  for (const bad of ['', 'vpc', 'VPC_', 'VPC-HOME', 'VPC_home', 'XVPC', 'VPCHOME', 'DB', 'VPC_' + 'A'.repeat(61), null, 1]) {
    assert.ok(!isNetworkName(bad), String(bad));
  }
});

await t('只认名字合规、带 connect 方法的绑定', () => {
  const env = {
    DB: { prepare() {} },
    SESSIONS: { get() {}, connect() {} },
    VPC_HOME: fakeBinding,
    VPC: fakeBinding,
    VPC_STR: 'not a binding',
    VPC_NOCONNECT: { fetch() {} },
    vpc_lower: fakeBinding,
  };
  assert.equal(networkBinding(env, 'VPC_HOME'), fakeBinding);
  assert.equal(networkBinding(env, 'SESSIONS'), null);
  assert.equal(networkBinding(env, 'VPC_STR'), null);
  assert.equal(networkBinding(env, 'VPC_NOCONNECT'), null);
  assert.equal(networkBinding(env, 'VPC_MISSING'), null);
  assert.equal(networkBinding(env, 'vpc_lower'), null);
  assert.deepEqual(listNetworks(env), ['VPC', 'VPC_HOME']);
  assert.deepEqual(listNetworks({}), []);
});

await t('connect 地址：IPv6 加方括号，其余原样', () => {
  assert.equal(networkAddress('10.0.0.5', 22), '10.0.0.5:22');
  assert.equal(networkAddress('db.internal', 2222), 'db.internal:2222');
  assert.equal(networkAddress('fd00::5', 22), '[fd00::5]:22');
  assert.equal(networkAddress('[fd00::5]', 22), '[fd00::5]:22');
});

const env = { MASTER_KEY: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64') };
const bind = { name: 'web-1', host: '10.0.0.5', port: 22, username: 'deploy' };
const secret = { password: 'pw-123' };

await t('没设网络时密文格式不变：null、undefined、不传都能互相解开', async () => {
  const { iv, ct } = await sealSecret(env, bind, secret);
  assert.deepEqual(await openSecret(env, { ...bind, network: null }, iv, ct), secret);
  assert.deepEqual(await openSecret(env, { ...bind, network: undefined }, iv, ct), secret);
  const hop = { name: 'bastion', host: '1.2.3.4', port: 22, username: 'jump' };
  const r = await sealSecret(env, { ...bind, route: [hop] }, secret);
  assert.deepEqual(await openSecret(env, { ...bind, route: routeOf([{ ...hop, network: null }]) }, r.iv, r.ct), secret);
});

await t('密文绑定网络：设了、改了、去掉都解不开', async () => {
  const { iv, ct } = await sealSecret(env, { ...bind, network: 'VPC_HOME' }, secret);
  assert.deepEqual(await openSecret(env, { ...bind, network: 'VPC_HOME' }, iv, ct), secret);
  await assert.rejects(openSecret(env, bind, iv, ct));
  await assert.rejects(openSecret(env, { ...bind, network: 'VPC_OFFICE' }, iv, ct));
  const plain = await sealSecret(env, bind, secret);
  await assert.rejects(openSecret(env, { ...bind, network: 'VPC_HOME' }, plain.iv, plain.ct));
});

await t('跳板的网络也绑进路线：跳板改了网络，经它的机器解不开', async () => {
  const hop = { name: 'bastion', host: '192.168.1.2', port: 22, username: 'jump', network: 'VPC_HOME' };
  const { iv, ct } = await sealSecret(env, { ...bind, route: routeOf([hop]) }, secret);
  assert.deepEqual(await openSecret(env, { ...bind, route: routeOf([hop]) }, iv, ct), secret);
  await assert.rejects(openSecret(env, { ...bind, route: routeOf([{ ...hop, network: null }]) }, iv, ct));
  await assert.rejects(openSecret(env, { ...bind, route: routeOf([{ ...hop, network: 'VPC_OFFICE' }]) }, iv, ct));
});

await t('提权密码同样绑定网络', async () => {
  const priv = { sudoPassword: 's-1' };
  const { iv, ct } = await sealPrivSecret(env, { ...bind, network: 'VPC_HOME' }, priv);
  assert.deepEqual(await openPrivSecret(env, { ...bind, network: 'VPC_HOME' }, iv, ct), priv);
  await assert.rejects(openPrivSecret(env, bind, iv, ct));
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
if (failures.length) process.exit(1);
