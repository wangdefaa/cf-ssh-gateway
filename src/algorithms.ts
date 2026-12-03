// 网关连服务器时提出的 SSH 密钥交换算法（排在前面的优先，服务器从里面挑第一个它也支持的）。
// 2026 年 12 月 NSA 的建议（PP-26-4956）不再认可 256 位椭圆曲线和 EdDSA，取舍见 docs/security.md「SSH 算法」。

/** 后量子混合密钥交换（ML-KEM-768 + X25519），OpenSSH 9.9 起支持。实现在 scripts/patch-ssh2.mjs */
export const PQ_KEX = 'mlkem768x25519-sha256';

/**
 * 后量子优先；服务器不支持时退到 P-384、P-521 和大素数域 DH；
 * 256 位曲线（X25519、P-256）和 2048 位 DH 只给老服务器兜底
 */
export const KEX_ALGORITHMS = [
  PQ_KEX,
  'ecdh-sha2-nistp384',
  'ecdh-sha2-nistp521',
  'diffie-hellman-group16-sha512',
  'diffie-hellman-group18-sha512',
  'diffie-hellman-group-exchange-sha256',
  'curve25519-sha256',
  'curve25519-sha256@libssh.org',
  'ecdh-sha2-nistp256',
  'diffie-hellman-group14-sha256',
];

/**
 * 握手进行中已经协商出的密钥交换算法。主机公钥校验时握手还没完成，ssh2 没有公开的接口，
 * 读的是 ssh2 1.17.0 的内部字段（版本由 scripts/patch-ssh2.mjs 锁定，e2e 核对结果）
 */
export function negotiatedKex(client: unknown): string | undefined {
  const kex = (client as { _protocol?: { _kex?: { negotiated?: { kex?: unknown } } } } | null)?._protocol?._kex?.negotiated?.kex;
  return typeof kex === 'string' ? kex : undefined;
}
