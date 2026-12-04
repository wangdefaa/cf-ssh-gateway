// SSH 算法偏好（src/algorithms.ts、src/hostkey.ts）和 ssh2 补丁是否认这些算法。不需要启动网关。
// 和真实 OpenSSH 的握手在 e2e 里测。用法：node test/unit-algorithms.mjs
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { KEX_ALGORITHMS, PQ_KEX, negotiatedKex } from '../src/algorithms.ts';
import { HOST_KEY_TYPES, hostKeyAlgorithms } from '../src/hostkey.ts';
import { HOST_CERT_ALGORITHMS } from '../src/sshcert.ts';

const require = createRequire(import.meta.url);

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

const WEAK = ['curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256', 'diffie-hellman-group14-sha256'];

t('密钥交换：后量子排第一，256 位曲线和 2048 位 DH 都排在其余算法后面', () => {
  assert.equal(KEX_ALGORITHMS[0], PQ_KEX);
  assert.equal(PQ_KEX, 'mlkem768x25519-sha256');
  const firstWeak = Math.min(...WEAK.map((a) => KEX_ALGORITHMS.indexOf(a)));
  for (const a of KEX_ALGORITHMS.filter((x) => !WEAK.includes(x))) assert.ok(KEX_ALGORITHMS.indexOf(a) < firstWeak, a);
  assert.equal(new Set(KEX_ALGORITHMS).size, KEX_ALGORITHMS.length);
});

t('打过补丁的 ssh2 认所有要提出的算法（不认的话 connect 直接抛错）', () => {
  const c = require('ssh2/lib/protocol/constants.js');
  for (const a of KEX_ALGORITHMS) assert.ok(c.SUPPORTED_KEX.includes(a), `kex ${a}`);
  for (const a of [...HOST_CERT_ALGORITHMS, ...hostKeyAlgorithms(HOST_KEY_TYPES)]) {
    assert.ok(c.SUPPORTED_SERVER_HOST_KEY.includes(a), `hostkey ${a}`);
  }
  // 后量子只在网关明确提出时才协商，ssh2 默认列表不带
  assert.ok(!c.DEFAULT_KEX.includes(PQ_KEX));
});

t('主机公钥：按 RSA、P-384、P-521、Ed25519、P-256 排，和传进来的顺序无关；SHA-1 的 ssh-rsa 签名排在最后', () => {
  assert.deepEqual(hostKeyAlgorithms(HOST_KEY_TYPES), [
    'rsa-sha2-512',
    'rsa-sha2-256',
    'ecdsa-sha2-nistp384',
    'ecdsa-sha2-nistp521',
    'ssh-ed25519',
    'ecdsa-sha2-nistp256',
    'ssh-rsa',
  ]);
  // 服务器有别的类型的公钥时，不会因为它不支持 rsa-sha2 就退到 SHA-1
  assert.deepEqual(hostKeyAlgorithms(['ssh-ed25519', 'ssh-rsa']), ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-ed25519', 'ssh-rsa']);
  // 只登记了 RSA 的主机还能连只会 ssh-rsa 的老服务器
  assert.deepEqual(hostKeyAlgorithms(['ssh-rsa']), ['rsa-sha2-512', 'rsa-sha2-256', 'ssh-rsa']);
  assert.deepEqual(hostKeyAlgorithms(['ssh-ed25519']), ['ssh-ed25519']);
  assert.deepEqual(hostKeyAlgorithms(['ssh-dss', 'x']), []);
});

t('主机证书：同样把 256 位曲线排在最后', () => {
  assert.deepEqual(HOST_CERT_ALGORITHMS.slice(-2), ['ssh-ed25519-cert-v01@openssh.com', 'ecdsa-sha2-nistp256-cert-v01@openssh.com']);
});

t('negotiatedKex：读握手中的 ssh2 内部字段，读不到返回 undefined', () => {
  assert.equal(negotiatedKex({ _protocol: { _kex: { negotiated: { kex: PQ_KEX } } } }), PQ_KEX);
  assert.equal(negotiatedKex({ _protocol: {} }), undefined);
  assert.equal(negotiatedKex(null), undefined);
});

console.log(`\n通过 ${passed}，失败 ${failures.length}${failures.length ? '：' + failures.join('；') : ''}`);
process.exit(failures.length ? 1 : 0);
