import { Buffer } from 'node:buffer';
import { utils } from 'ssh2';
import { b64encode, sealKeySecret } from './crypto';
import type { Env } from './env';
import { fingerprintOf } from './hostkey';

const enc = new TextEncoder();
const CONTROL = /[\u0000-\u001f\u007f]/g;

export class KeyInputError extends Error {}

export interface ParsedPrivateKey {
  keyType: string;
  fingerprint: string;
  /** authorized_keys 格式的一行：类型 base64 注释 */
  publicKey: string;
  comment: string;
}

/** 注释只保留可见字符，避免把换行写进 authorized_keys */
export function cleanComment(c: string): string {
  return c.replace(CONTROL, ' ').trim().slice(0, 200);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function u32(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0);
  return b;
}

function sshString(v: Uint8Array | string): Uint8Array {
  const b = typeof v === 'string' ? enc.encode(v) : v;
  return concat(u32(b.length), b);
}

function pem(label: string, der: Uint8Array): string {
  const b64 = b64encode(der);
  const lines = b64.match(/.{1,70}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function publicLine(type: string, blob: Uint8Array, comment: string): string {
  return `${type} ${b64encode(blob)}${comment ? ' ' + comment : ''}`;
}

/** 网关能生成的算法，名字对应 ssh-keygen 的 -t / -b */
export const KEY_ALGORITHMS = [
  'ed25519',
  'ecdsa-p256',
  'ecdsa-p384',
  'ecdsa-p521',
  'rsa-2048',
  'rsa-3072',
  'rsa-4096',
] as const;
export type KeyAlgorithm = (typeof KEY_ALGORITHMS)[number];

export function isKeyAlgorithm(v: unknown): v is KeyAlgorithm {
  return typeof v === 'string' && (KEY_ALGORITHMS as readonly string[]).includes(v);
}

function b64urlBytes(s: string | undefined): Uint8Array {
  if (!s) throw new Error('JWK 字段缺失');
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

/** SSH mpint：大端、去掉前导 0，最高位为 1 时补一个 0 字节 */
function mpint(b: Uint8Array): Uint8Array {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  let v = b.subarray(i);
  if (v.length > 0 && v[0] & 0x80) v = concat(new Uint8Array([0]), v);
  return sshString(v);
}

const EC_CURVES = {
  'ecdsa-p256': { named: 'P-256', id: 'nistp256' },
  'ecdsa-p384': { named: 'P-384', id: 'nistp384' },
  'ecdsa-p521': { named: 'P-521', id: 'nistp521' },
} as const;

/**
 * 生成一对密钥：返回 SSH 公钥 blob 和 openssh-key-v1 私钥里「类型名之后、注释之前」的字段。
 * 都用 WebCrypto 生成，导出 JWK / raw 后按 OpenSSH 的字段顺序编码。
 */
async function generatePair(algo: KeyAlgorithm): Promise<{ type: string; pubBlob: Uint8Array; privFields: Uint8Array }> {
  if (algo === 'ed25519') {
    const pair = (await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const pkcs8 = new Uint8Array((await crypto.subtle.exportKey('pkcs8', pair.privateKey)) as ArrayBuffer);
    const pk = new Uint8Array((await crypto.subtle.exportKey('raw', pair.publicKey)) as ArrayBuffer);
    if (pk.length !== 32 || pkcs8.length < 32) throw new Error('Ed25519 密钥导出格式异常');
    const seed = pkcs8.subarray(pkcs8.length - 32);
    const type = 'ssh-ed25519';
    return {
      type,
      pubBlob: concat(sshString(type), sshString(pk)),
      privFields: concat(sshString(pk), sshString(concat(seed, pk))),
    };
  }
  if (algo.startsWith('ecdsa-')) {
    const curve = EC_CURVES[algo as keyof typeof EC_CURVES];
    const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: curve.named }, true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
    const q = concat(new Uint8Array([4]), b64urlBytes(jwk.x), b64urlBytes(jwk.y));
    const type = `ecdsa-sha2-${curve.id}`;
    return {
      type,
      pubBlob: concat(sshString(type), sshString(curve.id), sshString(q)),
      privFields: concat(sshString(curve.id), sshString(q), mpint(b64urlBytes(jwk.d))),
    };
  }
  const bits = Number(algo.slice(4));
  const pair = (await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: bits, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['sign', 'verify'],
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as JsonWebKey;
  const [n, e, d, p, q, qi] = [jwk.n, jwk.e, jwk.d, jwk.p, jwk.q, jwk.qi].map(b64urlBytes);
  const type = 'ssh-rsa';
  return {
    type,
    pubBlob: concat(sshString(type), mpint(e), mpint(n)),
    // OpenSSH 的顺序：n e d iqmp p q；JWK 的 qi 就是 q⁻¹ mod p
    privFields: concat(mpint(n), mpint(e), mpint(d), mpint(qi), mpint(p), mpint(q)),
  };
}

/**
 * 生成密钥对，私钥编码成 OpenSSH 格式（openssh-key-v1，不加密，外层由 MASTER_KEY 加密保存）。
 * 生成后用 ssh2 重新解析并签一次名，确认格式无误、登录时能用。
 */
export async function generateKey(
  algo: KeyAlgorithm,
  comment: string,
): Promise<ParsedPrivateKey & { privateKey: string }> {
  const { type, pubBlob, privFields } = await generatePair(algo);
  const c = cleanComment(comment);
  const check = crypto.getRandomValues(new Uint8Array(4));
  let priv = concat(check, check, sshString(type), privFields, sshString(c));
  const pad: number[] = [];
  for (let i = 1; (priv.length + pad.length) % 8 !== 0; i++) pad.push(i);
  priv = concat(priv, new Uint8Array(pad));
  const body = concat(
    enc.encode('openssh-key-v1\0'),
    sshString('none'),
    sshString('none'),
    sshString(''),
    u32(1),
    sshString(pubBlob),
    sshString(priv),
  );
  const privateKey = pem('OPENSSH PRIVATE KEY', body);

  const parsed = parsePrivateKey(privateKey);
  if (parsed.keyType !== type || parsed.fingerprint !== fingerprintOf(pubBlob)) throw new Error('生成的私钥自检失败');
  const key = utils.parseKey(Buffer.from(privateKey));
  const k = Array.isArray(key) ? key[0] : key;
  const probe = Buffer.from('cfssh-keygen-selftest');
  const sig = k instanceof Error ? k : k.sign(probe);
  if (sig instanceof Error || k instanceof Error || k.verify(probe, sig) !== true) throw new Error('生成的私钥签名自检失败');
  return { ...parsed, publicKey: publicLine(type, pubBlob, c), comment: c, privateKey };
}

/** 解析导入的私钥，取出公钥。私钥有口令时必须提供正确的口令 */
export function parsePrivateKey(privateKey: string, passphrase?: string): ParsedPrivateKey {
  if (!/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(privateKey)) {
    throw new KeyInputError('privateKey 必须是私钥文件内容（以 -----BEGIN ... PRIVATE KEY----- 开头）');
  }
  let r: ReturnType<typeof utils.parseKey>;
  try {
    r = utils.parseKey(Buffer.from(privateKey), passphrase);
  } catch (e) {
    r = e as Error;
  }
  if (r instanceof Error) {
    const msg = r.message || String(r);
    if (/no passphrase/i.test(msg)) throw new KeyInputError('私钥有口令保护，请提供口令');
    if (/passphrase|decrypt|bad decrypt|integrity/i.test(msg)) throw new KeyInputError('口令错误，私钥无法解密');
    throw new KeyInputError(`私钥无法解析: ${msg}`);
  }
  const key = Array.isArray(r) ? r[0] : r;
  if (!key || !key.isPrivateKey()) throw new KeyInputError('不是私钥');
  const blob = new Uint8Array(key.getPublicSSH());
  const comment = cleanComment(key.comment || '');
  return {
    keyType: key.type,
    fingerprint: fingerprintOf(blob),
    publicKey: publicLine(key.type, blob, comment),
    comment,
  };
}

/** 用指定注释重写公钥行 */
export function withComment(publicKey: string, comment: string): string {
  const [type, b64] = publicKey.split(' ');
  const c = cleanComment(comment);
  return `${type} ${b64}${c ? ' ' + c : ''}`;
}

/** 新建密钥库记录的输入，参数已经在 Worker 里校验过 */
export type KeyRequest = { name: string; comment?: string } & (
  | { generate: true; algorithm: KeyAlgorithm }
  | { generate: false; privateKey: string; passphrase?: string }
);

/** 写进 ssh_keys 的公开字段和私钥密文 */
export interface PreparedKey extends ParsedPrivateKey {
  encrypted: boolean;
  iv: string;
  ct: string;
}

/**
 * 生成或解析私钥，再用 MASTER_KEY 加密（附加数据绑定密钥 id）。
 * RSA 生成、带口令私钥的 bcrypt 要几十到几百毫秒 CPU，只在 Durable Object 里调用，见 SshSession.prepareKey。
 */
export async function prepareKeySecret(env: Env, id: string, r: KeyRequest): Promise<PreparedKey> {
  let parsed: ParsedPrivateKey;
  let secret: { privateKey: string; passphrase?: string };
  if (r.generate) {
    if (!isKeyAlgorithm(r.algorithm)) throw new KeyInputError(`algorithm 只能是 ${KEY_ALGORITHMS.join('、')}`);
    const { privateKey, ...g } = await generateKey(r.algorithm, r.comment ?? r.name);
    parsed = g;
    secret = { privateKey };
  } else {
    parsed = parsePrivateKey(r.privateKey, r.passphrase);
    const comment = cleanComment(r.comment ?? (parsed.comment || r.name));
    if (comment !== parsed.comment) parsed = { ...parsed, comment, publicKey: withComment(parsed.publicKey, comment) };
    secret = { privateKey: r.privateKey, ...(r.passphrase ? { passphrase: r.passphrase } : {}) };
  }
  const { iv, ct } = await sealKeySecret(env, id, secret);
  return { ...parsed, encrypted: !!secret.passphrase, iv, ct };
}
