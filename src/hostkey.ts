import { createHash } from 'node:crypto';

/**
 * 允许登记和协商的主机公钥类型，顺序就是协商时的偏好：RSA、P-384、P-521 在前，
 * 256 位曲线（Ed25519、P-256）只在服务器没有别的公钥时用（见 docs/security.md「SSH 算法」）
 */
export const HOST_KEY_TYPES = [
  'ssh-rsa',
  'ecdsa-sha2-nistp384',
  'ecdsa-sha2-nistp521',
  'ssh-ed25519',
  'ecdsa-sha2-nistp256',
] as const;

export function isHostKeyType(t: unknown): t is string {
  return typeof t === 'string' && (HOST_KEY_TYPES as readonly string[]).includes(t);
}

/** 从 SSH 公钥 blob 里读出公钥类型（blob 开头是 uint32 长度 + 类型字符串） */
export function keyTypeOf(blob: Uint8Array): string {
  if (blob.length < 4) return 'unknown';
  const len = ((blob[0] << 24) | (blob[1] << 16) | (blob[2] << 8) | blob[3]) >>> 0;
  if (len === 0 || len > 64 || 4 + len > blob.length) return 'unknown';
  return new TextDecoder().decode(blob.subarray(4, 4 + len));
}

/**
 * OpenSSH 风格的 SHA256 指纹：SHA256:<base64 去掉 = 填充>。
 * 必须同步计算：ssh2 的 hostVerifier 同步返回结果时，才能保证认证不会在校验出结论前开始。
 */
export function fingerprintOf(blob: Uint8Array): string {
  return 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
}

/** 规范化用户输入的指纹 */
export function normalizeFingerprint(fp: string): string | null {
  const m = /^SHA256:([A-Za-z0-9+/]{43})=?$/.exec(fp.trim());
  return m ? `SHA256:${m[1]}` : null;
}

/**
 * 把公钥类型映射成 ssh2 的 serverHostKey 算法列表，强制协商出这些类型。
 * 按 HOST_KEY_TYPES 的偏好排序，和传进来的顺序无关。
 * RSA 公钥有三种签名算法：SHA-2 的两种跟着 RSA 的位置走；`ssh-rsa` 用 SHA-1 签握手，
 * 排在整张表最后，只给不支持 rsa-sha2 的老服务器兜底（它还有别的类型的公钥时就用别的）
 */
export function hostKeyAlgorithms(keyTypes: readonly string[]): string[] {
  const out: string[] = [];
  let rsa = false;
  for (const t of HOST_KEY_TYPES) {
    if (!keyTypes.includes(t)) continue;
    if (t === 'ssh-rsa') {
      rsa = true;
      out.push('rsa-sha2-512', 'rsa-sha2-256');
    } else out.push(t);
  }
  if (rsa) out.push('ssh-rsa');
  return out;
}
