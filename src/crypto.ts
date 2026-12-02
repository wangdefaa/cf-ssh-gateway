import type { Env, PrivSecret, Secret } from './env';

const enc = new TextEncoder();
const dec = new TextDecoder();

export function b64encode(bytes: Uint8Array): string {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function b64decode(s: string): Uint8Array {
  const bin = atob(s.trim());
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

let cached: { raw: string; key: CryptoKey } | undefined;

async function masterKey(env: Env): Promise<CryptoKey> {
  if (cached && cached.raw === env.MASTER_KEY) return cached.key;
  if (!env.MASTER_KEY) throw new Error('缺少 Secret MASTER_KEY');
  const raw = b64decode(env.MASTER_KEY);
  if (raw.length !== 32) throw new Error('MASTER_KEY 必须是 base64 编码的 32 字节');
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  cached = { raw: env.MASTER_KEY, key };
  return key;
}

/** 路线上的一跳：机器名和它的地址、用户名，以及它经哪个 VPC 网络连接（没有就是公网） */
export interface RouteHop {
  name: string;
  host: string;
  port: number;
  username: string;
  network?: string | null;
}

/** 密文绑定的连接字段：改了其中任何一项，旧密文就解不开 */
export interface SecretBinding {
  name: string;
  host: string;
  port: number;
  username: string;
  /** 直连时经哪个 VPC 网络。同一个 host:port 在不同网络里是不同的机器，所以一并绑定 */
  network?: string | null;
  /** 经跳板时的路线（按顺序）。跳板后面的 host:port 实际连到哪台机器由路线决定，所以一并绑定 */
  route?: RouteHop[];
}

export function routeOf(rows: readonly RouteHop[]): RouteHop[] {
  return rows.map((r) => ({ name: r.name, host: r.host, port: r.port, username: r.username, network: r.network ?? null }));
}

/** 没设网络时格式和以前一样，已有的密文照样能解开；设了网络才多出一项 */
function bindingParts(b: SecretBinding): unknown[] {
  const parts: unknown[] = [b.name, b.host, b.port, b.username];
  if (b.route?.length) {
    parts.push(b.route.map((h) => (h.network ? [h.name, h.host, h.port, h.username, h.network] : [h.name, h.host, h.port, h.username])));
  }
  if (b.network) parts.push({ network: b.network });
  return parts;
}

/**
 * 附加数据绑定连接名、主机、端口、用户名，经跳板时还有整条路线（每一跳的名字和地址）：
 * 既不能把密文挪给别的连接，也不能改 host 或改跳板把凭据“改指向”到别的服务器（包括只拿到 D1 写权限的人）。
 * 直连机器的格式（v2）不变，经跳板的用 v3。
 */
function aad(b: SecretBinding): Uint8Array {
  return enc.encode(JSON.stringify([b.route?.length ? 'cf-ssh-gateway:conn:v3' : 'cf-ssh-gateway:conn:v2', ...bindingParts(b)]));
}

async function seal(env: Env, ad: Uint8Array, secret: Secret): Promise<{ iv: string; ct: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: ad },
    await masterKey(env),
    enc.encode(JSON.stringify(secret)),
  );
  return { iv: b64encode(iv), ct: b64encode(new Uint8Array(ct)) };
}

async function open(env: Env, ad: Uint8Array, iv: string, ct: string): Promise<Secret> {
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: b64decode(iv), additionalData: ad },
    await masterKey(env),
    b64decode(ct),
  );
  return JSON.parse(dec.decode(pt)) as Secret;
}

export function sealSecret(env: Env, b: SecretBinding, secret: Secret): Promise<{ iv: string; ct: string }> {
  return seal(env, aad(b), secret);
}

export function openSecret(env: Env, b: SecretBinding, iv: string, ct: string): Promise<Secret> {
  return open(env, aad(b), iv, ct);
}

/** sudo / su 密码：和登录凭据分开存，附加数据同样绑定机器名、host、port、username 和路线，但用不同的用途标签 */
function privAad(b: SecretBinding): Uint8Array {
  return enc.encode(JSON.stringify([b.route?.length ? 'cf-ssh-gateway:priv:v2' : 'cf-ssh-gateway:priv:v1', ...bindingParts(b)]));
}

export function sealPrivSecret(env: Env, b: SecretBinding, secret: PrivSecret): Promise<{ iv: string; ct: string }> {
  return seal(env, privAad(b), secret as never);
}

export async function openPrivSecret(env: Env, b: SecretBinding, iv: string, ct: string): Promise<PrivSecret> {
  return (await open(env, privAad(b), iv, ct)) as unknown as PrivSecret;
}

/** 密钥库的私钥：附加数据绑定密钥 id，密文不能挪给别的密钥记录 */
function keyAad(id: string): Uint8Array {
  return enc.encode(JSON.stringify(['cf-ssh-gateway:key:v1', id]));
}

export function sealKeySecret(
  env: Env,
  id: string,
  secret: { privateKey: string; passphrase?: string },
): Promise<{ iv: string; ct: string }> {
  return seal(env, keyAad(id), secret);
}

export async function openKeySecret(env: Env, id: string, iv: string, ct: string): Promise<Secret> {
  const s = await open(env, keyAad(id), iv, ct);
  if (!('privateKey' in s)) throw new Error('密钥记录内容异常');
  return s;
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === 'string' ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

/** 常量时间比较两个字符串（先各自做 SHA-256，长度就一致了） */
export async function safeEqual(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([sha256(a), sha256(b)]);
  return crypto.subtle.timingSafeEqual(da, db);
}

export function b64urlEncode(bytes: Uint8Array): string {
  return b64encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  return b64decode(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
}

/** 随机 id：前缀 + n 个字节的 base64url */
export function randomId(prefix: string, bytes = 12): string {
  return prefix + b64urlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** API token 的存储形式：SHA-256 的 base64（token 本身有 256 位熵，不需要加盐慢哈希） */
export async function tokenHash(token: string): Promise<string> {
  return b64encode(await sha256(token));
}

// ---- 终端 WebSocket 的一次性票据（HMAC-SHA256，密钥由 MASTER_KEY 经 HKDF 派生） ----

let ticketKeyCache: { raw: string; key: CryptoKey } | undefined;

async function ticketKey(env: Env): Promise<CryptoKey> {
  if (ticketKeyCache && ticketKeyCache.raw === env.MASTER_KEY) return ticketKeyCache.key;
  if (!env.MASTER_KEY) throw new Error('缺少 Secret MASTER_KEY');
  const base = await crypto.subtle.importKey('raw', b64decode(env.MASTER_KEY), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('cf-ssh-gateway:shell-ticket:v1') },
    base,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify'],
  );
  ticketKeyCache = { raw: env.MASTER_KEY, key };
  return key;
}

export interface ShellTicket {
  /** 连接名 */
  c: string;
  /** 申请者（审计用） */
  a: string;
  /** 一次性随机数，DO 用它防重放 */
  n: string;
  /** 过期时间（毫秒） */
  e: number;
}

export async function signTicket(env: Env, t: ShellTicket): Promise<string> {
  const payload = b64urlEncode(enc.encode(JSON.stringify({ v: 1, ...t })));
  const sig = await crypto.subtle.sign('HMAC', await ticketKey(env), enc.encode(payload));
  return `${payload}.${b64urlEncode(new Uint8Array(sig))}`;
}

/** 校验签名和有效期，失败返回 null */
export async function verifyTicket(env: Env, ticket: string): Promise<ShellTicket | null> {
  if (ticket.length > 2048) return null;
  const m = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/.exec(ticket);
  if (!m) return null;
  try {
    const ok = await crypto.subtle.verify('HMAC', await ticketKey(env), b64urlDecode(m[2]), enc.encode(m[1]));
    if (!ok) return null;
    const t = JSON.parse(dec.decode(b64urlDecode(m[1]))) as Record<string, unknown>;
    if (t.v !== 1 || typeof t.c !== 'string' || typeof t.a !== 'string' || typeof t.n !== 'string' || typeof t.e !== 'number') {
      return null;
    }
    // 带类型字段的是别的票据（回放录像的查看票据），不能拿来开终端
    if (t.k !== undefined) return null;
    if (t.e < Date.now()) return null;
    return { c: t.c, a: t.a, n: t.n, e: t.e };
  } catch {
    return null;
  }
}

// ---- 回放终端录像的查看票据（HMAC-SHA256）。密钥单独派生，票据里带类型字段：终端票据和它互相不能冒用 ----

let recordingTicketKeyCache: { raw: string; key: CryptoKey } | undefined;

async function recordingTicketKey(env: Env): Promise<CryptoKey> {
  if (recordingTicketKeyCache && recordingTicketKeyCache.raw === env.MASTER_KEY) return recordingTicketKeyCache.key;
  if (!env.MASTER_KEY) throw new Error('缺少 Secret MASTER_KEY');
  const base = await crypto.subtle.importKey('raw', b64decode(env.MASTER_KEY), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('cf-ssh-gateway:recording-ticket:v1') },
    base,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign', 'verify'],
  );
  recordingTicketKeyCache = { raw: env.MASTER_KEY, key };
  return key;
}

export interface RecordingTicket {
  /** 哪条 shell 审计记录的录像 */
  i: number;
  /** 申请者：取块时必须还是这个身份 */
  a: string;
  /** 过期时间（毫秒） */
  e: number;
}

/** 票据的类型字段。终端票据没有这个字段 */
const RECORDING_TICKET_KIND = 'rec';

export async function signRecordingTicket(env: Env, t: RecordingTicket): Promise<string> {
  const payload = b64urlEncode(enc.encode(JSON.stringify({ v: 1, k: RECORDING_TICKET_KIND, i: t.i, a: t.a, e: t.e })));
  const sig = await crypto.subtle.sign('HMAC', await recordingTicketKey(env), enc.encode(payload));
  return `${payload}.${b64urlEncode(new Uint8Array(sig))}`;
}

/** 校验签名、类型和有效期，失败返回 null。和哪条记录、哪个身份对不对得上由调用方比 */
export async function verifyRecordingTicket(env: Env, ticket: string, now = Date.now()): Promise<RecordingTicket | null> {
  if (ticket.length > 2048) return null;
  const m = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]{43})$/.exec(ticket);
  if (!m) return null;
  try {
    const ok = await crypto.subtle.verify('HMAC', await recordingTicketKey(env), b64urlDecode(m[2]), enc.encode(m[1]));
    if (!ok) return null;
    const t = JSON.parse(dec.decode(b64urlDecode(m[1]))) as Record<string, unknown>;
    if (t.v !== 1 || t.k !== RECORDING_TICKET_KIND) return null;
    if (typeof t.i !== 'number' || !Number.isSafeInteger(t.i) || typeof t.a !== 'string' || typeof t.e !== 'number') return null;
    if (t.e < now) return null;
    return { i: t.i, a: t.a, e: t.e };
  } catch {
    return null;
  }
}
