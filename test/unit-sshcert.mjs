// OpenSSH 证书（src/sshcert.ts）：用本机的 ssh-keygen 生成 CA 和证书，两个方向都和 OpenSSH 对一遍。不需要启动网关。
// 用法：node test/unit-sshcert.mjs
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  checkHostCert,
  hostMatches,
  parseCaLine,
  parseCert,
  sha256Fingerprint,
  signUserCert,
  verifyCaSignature,
} from '../src/sshcert.ts';

let passed = 0;
const failures = [];
function t(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  ✗ ${name}\n    ${String(e.stack || e).split('\n').slice(0, 6).join('\n    ')}`);
  }
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfssh-cert-'));
process.on('exit', () => fs.rmSync(dir, { recursive: true, force: true }));
const keygen = (...args) => execFileSync('ssh-keygen', args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] }).toString();
const file = (n) => path.join(dir, n);
const pubBlob = (n) => new Uint8Array(Buffer.from(fs.readFileSync(file(n), 'utf8').trim().split(/\s+/)[1], 'base64'));

/** 生成一把密钥：type 是 ed25519 / ecdsa / rsa */
function newKey(name, type) {
  keygen('-q', '-t', type, ...(type === 'rsa' ? ['-b', '2048'] : []), '-N', '', '-C', name, '-f', file(name));
}
/** 用 CA 签主机证书，返回证书 blob */
function hostCert(ca, key, principals, validity = '-5m:+1h', extra = []) {
  keygen('-q', '-s', file(ca), '-h', '-I', `${key}-id`, '-n', principals, '-V', validity, ...extra, file(`${key}.pub`));
  return pubBlob(`${key}-cert.pub`);
}
const caOf = (name, hosts) => ({ id: name, name, key: pubBlob(`${name}.pub`), hosts });
const NOW = Date.now();

newKey('ca-ed', 'ed25519');
newKey('ca-ec', 'ecdsa');
newKey('ca-rsa', 'rsa');
newKey('other-ca', 'ed25519');
newKey('h1', 'ed25519');
newKey('h2', 'ecdsa');
newKey('h3', 'rsa');

t('解析主机证书：字段、里面的公钥（指纹和普通公钥一样）', () => {
  const c = parseCert(hostCert('ca-ed', 'h1', 'h1.example.com,10.0.0.5'));
  assert.equal(c.type, 'ssh-ed25519-cert-v01@openssh.com');
  assert.equal(c.keyType, 'ssh-ed25519');
  assert.equal(c.certType, 2);
  assert.equal(c.keyId, 'h1-id');
  assert.deepEqual(c.principals, ['h1.example.com', '10.0.0.5']);
  assert.equal(sha256Fingerprint(c.key), sha256Fingerprint(pubBlob('h1.pub')));
  assert.deepEqual([...c.caKey], [...pubBlob('ca-ed.pub')]);
  assert.ok(verifyCaSignature(c.caKey, c.signed, c.signature));
});

t('ECDSA、RSA 的 CA 和主机公钥都认', () => {
  for (const [ca, key] of [
    ['ca-ec', 'h2'],
    ['ca-rsa', 'h3'],
    ['ca-ec', 'h3'],
    ['ca-rsa', 'h1'],
  ]) {
    const c = parseCert(hostCert(ca, key, 'srv.example.com'));
    const r = checkHostCert(c, 'srv.example.com', [caOf(ca, ['*'])], NOW);
    assert.equal(r.ok, true, `${ca} 签 ${key}: ${r.reason}`);
    assert.equal(sha256Fingerprint(c.key), sha256Fingerprint(pubBlob(`${key}.pub`)));
  }
});

t('主机证书核对：通过、主机名不在证书里、CA 不负责这个主机、CA 没登记', () => {
  const c = parseCert(hostCert('ca-ed', 'h1', 'h1.example.com,10.0.0.5'));
  const cas = [caOf('ca-ed', ['*.example.com', '10.0.0.*'])];
  assert.deepEqual(checkHostCert(c, 'H1.Example.com', cas, NOW), { ok: true, ca: cas[0] });
  assert.equal(checkHostCert(c, '10.0.0.5', cas, NOW).ok, true);
  const wrongName = checkHostCert(c, 'h2.example.com', cas, NOW);
  assert.equal(wrongName.ok, false);
  assert.match(wrongName.reason, /里没有 h2\.example\.com/);
  const notMine = checkHostCert(c, 'h1.example.com', [caOf('ca-ed', ['*.other.net'])], NOW);
  assert.match(notMine.reason, /不负责/);
  assert.match(checkHostCert(c, 'h1.example.com', [caOf('other-ca', ['*'])], NOW).reason, /没有登记/);
});

t('主机证书核对：过期、没生效、principals 为空、用户证书、签名被改', () => {
  const cas = [caOf('ca-ed', ['*'])];
  const expired = parseCert(hostCert('ca-ed', 'h1', 'a.example.com', '20200101:20200102'));
  assert.match(checkHostCert(expired, 'a.example.com', cas, NOW).reason, /过期/);
  const future = parseCert(hostCert('ca-ed', 'h1', 'a.example.com', '+1d:+2d'));
  assert.match(checkHostCert(future, 'a.example.com', cas, NOW).reason, /还没生效/);
  keygen('-q', '-s', file('ca-ed'), '-h', '-I', 'nop', '-V', '-5m:+1h', file('h2.pub'));
  assert.match(checkHostCert(parseCert(pubBlob('h2-cert.pub')), 'a.example.com', cas, NOW).reason, /principals 为空/);
  keygen('-q', '-s', file('ca-ed'), '-I', 'user', '-n', 'a.example.com', '-V', '-5m:+1h', file('h3.pub'));
  assert.match(checkHostCert(parseCert(pubBlob('h3-cert.pub')), 'a.example.com', cas, NOW).reason, /不是主机证书/);
  const blob = hostCert('ca-ed', 'h1', 'a.example.com');
  blob[blob.length - 5] ^= 0xff;
  assert.match(checkHostCert(parseCert(blob), 'a.example.com', cas, NOW).reason, /签名不对/);
});

t('证书格式不对时抛错，不会越界读', () => {
  const blob = hostCert('ca-ed', 'h1', 'a.example.com');
  assert.throws(() => parseCert(blob.subarray(0, blob.length - 10)), /格式不对/);
  assert.throws(() => parseCert(pubBlob('h1.pub')), /不认识的证书类型/);
  const extra = new Uint8Array(blob.length + 1);
  extra.set(blob);
  assert.throws(() => parseCert(extra), /多余的数据/);
});

t('登记 CA：普通公钥行、@cert-authority 行；类型对不上、不支持的类型报错', () => {
  const line = fs.readFileSync(file('ca-ed.pub'), 'utf8').trim();
  const a = parseCaLine(line);
  assert.equal(a.keyType, 'ssh-ed25519');
  assert.equal(a.hosts, null);
  assert.equal(a.comment, 'ca-ed');
  const b = parseCaLine(`@cert-authority *.example.com,10.0.0.* ${line}`);
  assert.deepEqual(b.hosts, ['*.example.com', '10.0.0.*']);
  assert.deepEqual([...b.key], [...a.key]);
  const [, b64] = line.split(' ');
  assert.throws(() => parseCaLine(`ecdsa-sha2-nistp256 ${b64}`), /对不上/);
  assert.throws(() => parseCaLine(`ssh-dss ${b64}`), /不支持/);
  assert.throws(() => parseCaLine('nonsense'), /格式不对/);
});

t('主机名通配', () => {
  assert.ok(hostMatches('web-1.example.com', ['*.example.com']));
  assert.ok(!hostMatches('example.com', ['*.example.com']));
  assert.ok(hostMatches('10.0.0.12', ['10.0.0.?', '10.0.0.??']));
  assert.ok(!hostMatches('10.0.0.123', ['10.0.0.??']));
  assert.ok(hostMatches('anything', ['*']));
  assert.ok(!hostMatches('a.b', ['a?b'.replace('?', '[')]), '方括号按字面处理');
});

t('签发用户证书：ssh-keygen 认（解析时会核对 CA 签名），字段和请求一致；ed25519 和 P-384 公钥都能签', () => {
  newKey('user', 'ed25519');
  keygen('-q', '-t', 'ecdsa', '-b', '384', '-N', '', '-C', 'user384', '-f', file('user384'));
  const req = (userKey, now) => ({
    userKey,
    principals: ['deploy'],
    keyId: 'cf-ssh-gateway web-1',
    validAfter: now - 60,
    validBefore: now + 300,
    extensions: ['permit-pty', 'permit-port-forwarding'],
    serial: 42n,
    nonce: new Uint8Array(32).fill(7),
  });
  for (const [user, certType] of [
    ['user', 'ssh-ed25519-cert-v01@openssh.com'],
    ['user384', 'ecdsa-sha2-nistp384-cert-v01@openssh.com'],
  ]) {
    for (const ca of ['ca-ed', 'ca-ec', 'ca-rsa']) {
      const cert = signUserCert(req(pubBlob(`${user}.pub`), Math.floor(Date.now() / 1000)), fs.readFileSync(file(ca), 'utf8'));
      fs.writeFileSync(file('user-cert.pub'), `${certType} ${Buffer.from(cert).toString('base64')}\n`);
      const out = keygen('-L', '-f', file('user-cert.pub'));
      assert.match(out, new RegExp(`${certType} user certificate`), `${user} / ${ca}`);
      assert.match(out, /Key ID: "cf-ssh-gateway web-1"/);
      assert.match(out, /Serial: 42/);
      assert.match(out, /Principals:\s+deploy/);
      assert.match(out, /permit-port-forwarding[\s\S]*permit-pty/);
      const c = parseCert(cert);
      assert.equal(c.type, certType);
      assert.equal(c.certType, 1);
      assert.equal(sha256Fingerprint(c.key), sha256Fingerprint(pubBlob(`${user}.pub`)), '证书里是这把用户公钥');
      assert.ok(verifyCaSignature(c.caKey, c.signed, c.signature), ca);
      assert.equal(sha256Fingerprint(c.caKey), sha256Fingerprint(pubBlob(`${ca}.pub`)));
    }
  }
  // RSA 用户公钥不签；公钥 blob 多出数据时拒绝
  assert.throws(() => signUserCert(req(pubBlob('h3.pub'), 0), fs.readFileSync(file('ca-ed'), 'utf8')), /不签这种用户公钥/);
  const padded = new Uint8Array([...pubBlob('user384.pub'), 0]);
  assert.throws(() => signUserCert(req(padded, 0), fs.readFileSync(file('ca-ed'), 'utf8')), /用户公钥格式不对/);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
