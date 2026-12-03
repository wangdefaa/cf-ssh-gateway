// OpenSSH 证书（PROTOCOL.certkeys）：解析、核对主机证书，签发登录用的短期用户证书。
// ssh2 本身不认证书，握手靠 vendor/ssh2 里的改动（cfssh-cert-patch）；这里只管证书的内容。
//
// 本文件不能有相对路径的 import：单元测试用 Node 直接加载 .ts（包名的 import 可以）。
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
// 默认导入：Node 直接加载时认不出 ssh2（CommonJS）的具名导出
import ssh2 from 'ssh2';

const { utils } = ssh2;

export class CertError extends Error {}

/** 证书类型 → 里面那把公钥的类型、公钥有几个字段 */
const CERT_KEY: Record<string, { key: string; fields: number }> = {
  'ssh-ed25519-cert-v01@openssh.com': { key: 'ssh-ed25519', fields: 1 },
  'ecdsa-sha2-nistp256-cert-v01@openssh.com': { key: 'ecdsa-sha2-nistp256', fields: 2 },
  'ecdsa-sha2-nistp384-cert-v01@openssh.com': { key: 'ecdsa-sha2-nistp384', fields: 2 },
  'ecdsa-sha2-nistp521-cert-v01@openssh.com': { key: 'ecdsa-sha2-nistp521', fields: 2 },
  'ssh-rsa-cert-v01@openssh.com': { key: 'ssh-rsa', fields: 2 },
};

/** 主机出示证书时协商的算法（排在普通公钥前面），顺序就是偏好：和 HOST_KEY_TYPES 一样，256 位曲线排后面 */
export const HOST_CERT_ALGORITHMS = [
  'rsa-sha2-512-cert-v01@openssh.com',
  'rsa-sha2-256-cert-v01@openssh.com',
  'ecdsa-sha2-nistp384-cert-v01@openssh.com',
  'ecdsa-sha2-nistp521-cert-v01@openssh.com',
  'ssh-ed25519-cert-v01@openssh.com',
  'ecdsa-sha2-nistp256-cert-v01@openssh.com',
];

/** 能当 CA 的公钥类型（签名算法另外限制：RSA 只认 SHA-2） */
export const CA_KEY_TYPES = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa'];

export const CERT_USER = 1;
export const CERT_HOST = 2;

export function isCertType(t: string): boolean {
  return Object.prototype.hasOwnProperty.call(CERT_KEY, t);
}

const enc = new TextEncoder();
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });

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

function u64(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n);
  return b;
}

export function sshString(v: Uint8Array | string): Uint8Array {
  const b = typeof v === 'string' ? enc.encode(v) : v;
  return concat(u32(b.length), b);
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** 按 SSH 线格式顺序读，越界就抛 CertError */
class Reader {
  pos = 0;
  private readonly b: Uint8Array;
  private readonly view: DataView;
  constructor(b: Uint8Array) {
    this.b = b;
    this.view = new DataView(b.buffer, b.byteOffset, b.byteLength);
  }
  private need(n: number): void {
    if (this.pos + n > this.b.length) throw new CertError('证书格式不对（数据不完整）');
  }
  u32(): number {
    this.need(4);
    const v = this.view.getUint32(this.pos);
    this.pos += 4;
    return v;
  }
  u64(): bigint {
    this.need(8);
    const v = this.view.getBigUint64(this.pos);
    this.pos += 8;
    return v;
  }
  bytes(): Uint8Array {
    const n = this.u32();
    this.need(n);
    const v = this.b.subarray(this.pos, this.pos + n);
    this.pos += n;
    return v;
  }
  text(): string {
    try {
      return dec.decode(this.bytes());
    } catch (e) {
      if (e instanceof CertError) throw e;
      throw new CertError('证书格式不对（文字不是 UTF-8）');
    }
  }
  done(): boolean {
    return this.pos === this.b.length;
  }
}

/** 一串 string 打包成的列表（principals） */
function readList(b: Uint8Array): string[] {
  const r = new Reader(b);
  const out: string[] = [];
  while (!r.done()) out.push(r.text());
  return out;
}

/** 关键选项、扩展：一串（名字, 数据）对 */
function readOptions(b: Uint8Array): { name: string; data: Uint8Array }[] {
  const r = new Reader(b);
  const out: { name: string; data: Uint8Array }[] = [];
  while (!r.done()) out.push({ name: r.text(), data: r.bytes() });
  return out;
}

export interface SshCert {
  /** 证书类型，如 ssh-ed25519-cert-v01@openssh.com */
  type: string;
  /** 里面那把公钥的类型，如 ssh-ed25519 */
  keyType: string;
  /** 里面那把公钥的普通公钥 blob（指纹按它算，和登记普通公钥时一样） */
  key: Uint8Array;
  serial: bigint;
  /** 1 是用户证书，2 是主机证书 */
  certType: number;
  keyId: string;
  principals: string[];
  /** 秒 */
  validAfter: bigint;
  /** 秒；0xffffffffffffffff 是永久 */
  validBefore: bigint;
  critical: { name: string; data: Uint8Array }[];
  extensions: { name: string; data: Uint8Array }[];
  /** 签发证书的 CA 公钥 blob */
  caKey: Uint8Array;
  /** CA 的签名 blob（算法名 + 签名） */
  signature: Uint8Array;
  /** 签名覆盖的那一段（证书开头到签名字段之前） */
  signed: Uint8Array;
}

/** 解析证书 blob（握手时主机出示的、或者 -cert.pub 里 base64 的那段） */
export function parseCert(blob: Uint8Array): SshCert {
  const r = new Reader(blob);
  const type = r.text();
  const spec = CERT_KEY[type];
  if (!spec) throw new CertError(`不认识的证书类型: ${type.slice(0, 60)}`);
  r.bytes(); // nonce
  const start = r.pos;
  for (let i = 0; i < spec.fields; i++) r.bytes();
  const key = concat(sshString(spec.key), blob.subarray(start, r.pos));
  const serial = r.u64();
  const certType = r.u32();
  const keyId = r.text();
  const principals = readList(r.bytes());
  const validAfter = r.u64();
  const validBefore = r.u64();
  const critical = readOptions(r.bytes());
  const extensions = readOptions(r.bytes());
  r.bytes(); // reserved
  const caKey = r.bytes();
  const signedEnd = r.pos;
  const signature = r.bytes();
  if (!r.done()) throw new CertError('证书格式不对（结尾有多余的数据）');
  return {
    type,
    keyType: spec.key,
    key,
    serial,
    certType,
    keyId,
    principals,
    validAfter,
    validBefore,
    critical,
    extensions,
    caKey,
    signature,
    signed: blob.subarray(0, signedEnd),
  };
}

/** blob 开头的类型字符串 */
export function blobType(blob: Uint8Array): string {
  try {
    return new Reader(blob).text();
  } catch {
    return 'unknown';
  }
}

export function sha256Fingerprint(blob: Uint8Array): string {
  return 'SHA256:' + createHash('sha256').update(blob).digest('base64').replace(/=+$/, '');
}

// ---------- 签名格式转换（ECDSA：SSH 是两个 mpint，Node 是 DER） ----------

function derLen(n: number): Uint8Array {
  if (n < 0x80) return new Uint8Array([n]);
  if (n < 0x100) return new Uint8Array([0x81, n]);
  return new Uint8Array([0x82, n >> 8, n & 0xff]);
}

function derInt(mp: Uint8Array): Uint8Array {
  // mpint 已经是最短的二进制补码；空的当 0
  const v = mp.length ? mp : new Uint8Array([0]);
  return concat(new Uint8Array([0x02]), derLen(v.length), v);
}

/** SSH 的 ECDSA 签名（string(mpint r, mpint s) 的内容）→ DER */
function ecdsaSshToDer(sig: Uint8Array): Uint8Array {
  const r = new Reader(sig);
  const body = concat(derInt(r.bytes()), derInt(r.bytes()));
  return concat(new Uint8Array([0x30]), derLen(body.length), body);
}

/** DER 的 ECDSA 签名 → SSH 的 mpint r、mpint s */
function ecdsaDerToSsh(der: Uint8Array): Uint8Array {
  let p = 0;
  const len = (): number => {
    const first = der[p++];
    if (first < 0x80) return first;
    let n = 0;
    for (let k = first & 0x7f; k > 0; k--) n = (n << 8) | der[p++];
    return n;
  };
  if (der[p++] !== 0x30) throw new Error('ECDSA 签名格式不对');
  len();
  const ints: Uint8Array[] = [];
  for (let i = 0; i < 2; i++) {
    if (der[p++] !== 0x02) throw new Error('ECDSA 签名格式不对');
    const n = len();
    ints.push(der.subarray(p, p + n));
    p += n;
  }
  return concat(sshString(ints[0]), sshString(ints[1]));
}

type ParsedKey = Exclude<ReturnType<typeof utils.parseKey>, Error | unknown[]> & {
  sign(data: Buffer, algo?: string): Buffer | Error;
  verify(data: Buffer, sig: Buffer, algo?: string): boolean | Error;
  getPublicSSH(): Buffer;
  type: string;
};

function parseOne(input: string | Buffer, passphrase?: string): ParsedKey {
  const k = utils.parseKey(input, passphrase);
  const key = Array.isArray(k) ? k[0] : k;
  if (!key || key instanceof Error) throw new CertError(`密钥无法解析: ${key instanceof Error ? key.message : '格式不对'}`);
  return key as unknown as ParsedKey;
}

/** CA 公钥 blob 的签名对不对。RSA 只认 rsa-sha2-256 / rsa-sha2-512，不认 SHA-1 */
export function verifyCaSignature(caKey: Uint8Array, data: Uint8Array, sigBlob: Uint8Array): boolean {
  const caType = blobType(caKey);
  if (!CA_KEY_TYPES.includes(caType)) return false;
  let algo: string;
  let sig: Uint8Array;
  try {
    const r = new Reader(sigBlob);
    algo = r.text();
    sig = r.bytes();
    if (!r.done()) return false;
  } catch {
    return false;
  }
  let hash: string | undefined;
  if (caType === 'ssh-rsa') {
    if (algo !== 'rsa-sha2-256' && algo !== 'rsa-sha2-512') return false;
    hash = algo === 'rsa-sha2-512' ? 'sha512' : 'sha256';
  } else if (algo !== caType) return false;
  try {
    const key = parseOne(`${caType} ${Buffer.from(caKey).toString('base64')}`);
    const raw = caType.startsWith('ecdsa-') ? ecdsaSshToDer(sig) : sig;
    return key.verify(Buffer.from(data), Buffer.from(raw), hash) === true;
  } catch {
    return false;
  }
}

// ---------- 主机证书 ----------

export interface HostCa {
  id: string;
  name: string;
  /** CA 公钥 blob */
  key: Uint8Array;
  /** 这把 CA 负责哪些主机：OpenSSH 风格的通配（* 和 ?），一条命中就算 */
  hosts: string[];
}

/** 主机名通配：* 任意多个字符，? 一个字符，不分大小写 */
export function hostMatches(host: string, patterns: string[]): boolean {
  const h = host.toLowerCase();
  return patterns.some((p) => {
    const re = new RegExp(
      '^' +
        p
          .toLowerCase()
          .replace(/[.+^${}()|[\]\\]/g, '\\$&')
          .replace(/\*/g, '.*')
          .replace(/\?/g, '.') +
        '$',
    );
    return re.test(h);
  });
}

/** 有没有哪把主机 CA 负责这个主机名（连接时才要求主机出示证书） */
export function casFor(host: string, cas: HostCa[]): HostCa[] {
  return cas.filter((c) => hostMatches(host, c.hosts));
}

const FOREVER = 0xffffffffffffffffn;

function fmtTime(sec: bigint): string {
  if (sec >= FOREVER) return 'forever';
  return new Date(Number(sec) * 1000).toISOString().replace('.000Z', 'Z');
}

/**
 * 核对主机证书：是主机证书、由一把负责这个主机名的 CA 签发、签名对、主机名在证书里、在有效期内、没有关键选项。
 * 只在这个主机名没有登记过公钥时用（登记了就按登记的比对，证书不起作用）
 */
export function checkHostCert(
  cert: SshCert,
  host: string,
  cas: HostCa[],
  nowMs: number,
): { ok: true; ca: HostCa } | { ok: false; reason: string } {
  if (cert.certType !== CERT_HOST) return { ok: false, reason: '出示的是用户证书，不是主机证书' };
  const signers = cas.filter((c) => sameBytes(c.key, cert.caKey));
  if (!signers.length) return { ok: false, reason: `签发证书的 CA（${sha256Fingerprint(cert.caKey)}）没有登记` };
  const ca = signers.find((c) => hostMatches(host, c.hosts));
  if (!ca) return { ok: false, reason: `主机 CA ${signers[0].name} 不负责 ${host}` };
  if (!verifyCaSignature(cert.caKey, cert.signed, cert.signature)) return { ok: false, reason: '证书的签名不对' };
  if (!cert.principals.length) return { ok: false, reason: '证书没有写主机名（principals 为空）' };
  const h = host.toLowerCase();
  if (!cert.principals.some((p) => p.toLowerCase() === h)) {
    return { ok: false, reason: `证书写的主机名（${cert.principals.slice(0, 5).join(', ')}）里没有 ${host}` };
  }
  const now = BigInt(Math.floor(nowMs / 1000));
  if (now < cert.validAfter) return { ok: false, reason: `证书还没生效（${fmtTime(cert.validAfter)} 起）` };
  if (now >= cert.validBefore) return { ok: false, reason: `证书已经过期（${fmtTime(cert.validBefore)}）` };
  if (cert.critical.length) {
    return { ok: false, reason: `证书带了不认识的关键选项: ${cert.critical.map((o) => o.name).join(', ')}` };
  }
  return { ok: true, ca };
}

/**
 * 解析管理员登记的 CA 公钥：可以是「类型 base64 注释」一行，
 * 也可以是 known_hosts 的「@cert-authority 主机名单 类型 base64」一行（这时顺带取出主机名单）
 */
export function parseCaLine(line: string): { keyType: string; key: Uint8Array; hosts: string[] | null; comment: string } {
  let s = line.trim();
  let hosts: string[] | null = null;
  const m = /^@cert-authority\s+(\S+)\s+(.*)$/.exec(s);
  if (m) {
    hosts = m[1].split(',').filter(Boolean);
    s = m[2];
  }
  const [type, b64, ...rest] = s.split(/\s+/);
  if (!type || !b64) throw new CertError('公钥格式不对，应该是「类型 base64 注释」一行');
  if (!CA_KEY_TYPES.includes(type)) throw new CertError(`不支持的 CA 公钥类型: ${type.slice(0, 40)}`);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) throw new CertError('公钥的 base64 不对');
  const key = new Uint8Array(Buffer.from(b64, 'base64'));
  if (blobType(key) !== type) throw new CertError('公钥的类型和内容对不上');
  parseOne(`${type} ${b64}`);
  return { keyType: type, key, hosts, comment: rest.join(' ').slice(0, 200) };
}

// ---------- 用户证书 ----------

/** 能签用户证书的公钥类型（证书登录时网关临时生成的那把用 P-384） */
const USER_CERT_KEY_TYPES = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'];

export interface UserCertRequest {
  /** 要被签的公钥 blob（ssh-ed25519 或 ECDSA） */
  userKey: Uint8Array;
  principals: string[];
  keyId: string;
  /** 秒 */
  validAfter: number;
  validBefore: number;
  /** 扩展名，如 permit-pty（按字典序写进证书） */
  extensions: string[];
  serial: bigint;
  nonce: Uint8Array;
}

/** 用 CA 私钥签名，返回 SSH 签名 blob（算法名 + 签名） */
function caSign(ca: ParsedKey, data: Uint8Array): Uint8Array {
  const type = ca.type;
  if (type === 'ssh-rsa') {
    const s = ca.sign(Buffer.from(data), 'sha512');
    if (s instanceof Error) throw s;
    return concat(sshString('rsa-sha2-512'), sshString(new Uint8Array(s)));
  }
  const s = ca.sign(Buffer.from(data));
  if (s instanceof Error) throw s;
  if (type === 'ssh-ed25519') return concat(sshString(type), sshString(new Uint8Array(s)));
  if (type.startsWith('ecdsa-')) return concat(sshString(type), sshString(ecdsaDerToSsh(new Uint8Array(s))));
  throw new CertError(`这种密钥不能当用户 CA: ${type}`);
}

/**
 * 签一张用户证书（ssh-ed25519 或 ECDSA 公钥）。ca 是密钥库里那把私钥（OpenSSH / PEM 文本），返回证书 blob
 */
export function signUserCert(req: UserCertRequest, caPrivateKey: string, passphrase?: string): Uint8Array {
  const keyType = blobType(req.userKey);
  if (!USER_CERT_KEY_TYPES.includes(keyType)) throw new CertError(`不签这种用户公钥: ${keyType}`);
  const ca = parseOne(Buffer.from(caPrivateKey), passphrase);
  if (!CA_KEY_TYPES.includes(ca.type)) throw new CertError(`这种密钥不能当用户 CA: ${ca.type}`);
  // 证书里紧跟 nonce 的是公钥 blob 去掉类型名之后的各字段（ed25519 一个，ECDSA 是曲线名和点），原样照抄
  const certType = `${keyType}-cert-v01@openssh.com`;
  const pk = new Reader(req.userKey);
  pk.text();
  const start = pk.pos;
  for (let i = 0; i < CERT_KEY[certType].fields; i++) pk.bytes();
  if (!pk.done()) throw new CertError('用户公钥格式不对');
  const keyFields = req.userKey.subarray(start);
  const exts = [...new Set(req.extensions)].sort();
  const body = concat(
    sshString(certType),
    sshString(req.nonce),
    keyFields,
    u64(req.serial),
    u32(CERT_USER),
    sshString(req.keyId),
    sshString(concat(...req.principals.map((p) => sshString(p)))),
    u64(BigInt(req.validAfter)),
    u64(BigInt(req.validBefore)),
    sshString(new Uint8Array(0)),
    sshString(concat(...exts.map((e) => concat(sshString(e), sshString(new Uint8Array(0)))))),
    sshString(new Uint8Array(0)),
    sshString(new Uint8Array(ca.getPublicSSH())),
  );
  return concat(body, sshString(caSign(ca, body)));
}

/**
 * 给 ssh2 用的「带证书的私钥」：签名用临时私钥，出示的公钥换成证书。
 * ssh2 认的是它自己解析出来的私钥对象，这里在它上面套一层，只改类型和公钥 blob
 * （出示证书时签名的算法名改回里面那把公钥的算法名，见 vendor/ssh2/lib/protocol/Protocol.js）
 */
export function certifiedKey(privateKey: string, cert: Uint8Array): unknown {
  const base = parseOne(Buffer.from(privateKey));
  const certBuf = Buffer.from(cert);
  return Object.create(base, {
    type: { value: blobType(cert), enumerable: true },
    getPublicSSH: { value: () => certBuf },
  });
}
