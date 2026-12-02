// exec 输出留存的纯逻辑：R2 对象 key、打包（超上限时留头尾）、加解密、保留期限、定时清理。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** R2 里的 key 前缀。审计归档用 audit/，两边互不相干 */
export const EXEC_OUTPUT_PREFIX = 'exec/';
/** 单次 exec 最多保存这么多字节（gzip 之后）。超过就只留开头和结尾，中间省略 */
export const EXEC_OUTPUT_CAP = 256 * 1024;
/** 没设置过时输出保留的天数 */
export const EXEC_OUTPUT_RETENTION_DEFAULT = 30;
export const EXEC_OUTPUT_RETENTION_MAX = 3650;
/** 每次清理一批处理多少个对象（一次 list 加一次 delete），以及单次清理的上限 */
export const EXEC_OUTPUT_PRUNE_BATCH = 1000;
export const EXEC_OUTPUT_PRUNE_MAX = 20_000;

/**
 * 审计行上的标记（audit.exec_output）：
 * saved 已保存；truncated 超过上限，只保存了开头和结尾；empty 命令没有输出，不占对象；failed 保存失败。
 */
export type ExecOutputMark = 'saved' | 'truncated' | 'empty' | 'failed';

/** R2 里有对象可看的标记 */
export function hasStoredOutput(mark: unknown): mark is 'saved' | 'truncated' {
  return mark === 'saved' || mark === 'truncated';
}

const enc = new TextEncoder();
const dec = new TextDecoder();

function errMsg(e: unknown): string {
  if (e instanceof Error && e.message) return e.message;
  return String(e);
}

// ---------- 对象 key ----------

const TS_MAX = 9_999_999_999_999;
const ID_MAX = 999_999_999_999;
const KEY_RE = /^exec\/(\d{4})\/(\d{2})\/(\d{2})\/(\d{13})-(\d{12})\.bin$/;

function datePath(ts: number): string {
  const d = new Date(ts);
  const yyyy = String(d.getUTCFullYear()).padStart(4, '0');
  const mm = String(d.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(d.getUTCDate()).padStart(2, '0');
  return `${yyyy}/${mm}/${dd}`;
}

/**
 * 对象 key：exec/<审计行 ts 的 UTC 日期 YYYY/MM/DD>/<13 位 ts>-<12 位审计行 id>.bin。
 * ts 和 id 都取自审计行，查看时凭审计行就能算出 key；ts 定长，key 的字典序就是时间顺序，清理时从头列到期限为止。
 */
export function execOutputKey(ts: number, id: number): string {
  if (!Number.isSafeInteger(ts) || ts < 0 || ts > TS_MAX) throw new Error(`exec 输出的时间戳不合法: ${ts}`); // i18n-skip
  if (!Number.isSafeInteger(id) || id < 1 || id > ID_MAX) throw new Error(`exec 输出的审计 id 不合法: ${id}`); // i18n-skip
  return `${EXEC_OUTPUT_PREFIX}${datePath(ts)}/${String(ts).padStart(13, '0')}-${String(id).padStart(12, '0')}.bin`;
}

/** 认不出的 key（不是网关写的）返回 null */
export function parseExecOutputKey(key: string): { ts: number; id: number } | null {
  const m = KEY_RE.exec(key);
  if (!m) return null;
  const ts = Number(m[4]);
  const id = Number(m[5]);
  if (id < 1 || `${m[1]}/${m[2]}/${m[3]}` !== datePath(ts)) return null;
  return { ts, id };
}

// ---------- 打包 ----------

/** exec 的结果里要留存的部分（字段同 ExecOk） */
export interface ExecOutputInput {
  exitCode: number | null;
  signal?: string;
  timedOut: boolean;
  abnormal: boolean;
  /** 执行时某一路输出超过 2 MiB 被截断过 */
  truncated: boolean;
  stdout: string;
  stderr: string;
}

export interface ExecOutputStream {
  /** 开头（没省略时就是全部） */
  text: string;
  /** 结尾（没省略时是空串） */
  tail: string;
  /** 原输出的 UTF-8 字节数 */
  bytes: number;
  /** 中间省略的字节数 */
  omitted: number;
}

export interface ExecOutputRecord {
  exitCode: number | null;
  signal: string | null;
  timedOut: boolean;
  abnormal: boolean;
  /** 执行时就被截断过（每路 2 MiB） */
  captureTruncated: boolean;
  /** 保存时超过上限，中间省略了 */
  truncated: boolean;
  stdout: ExecOutputStream;
  stderr: ExecOutputStream;
}

async function transformBytes(
  input: Uint8Array,
  stream: TransformStream<ArrayBuffer | ArrayBufferView, Uint8Array>,
): Promise<Uint8Array> {
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      if (input.byteLength > 0) controller.enqueue(input);
      controller.close();
    },
  }).pipeThrough(stream);
  return new Uint8Array(await new Response(readable).arrayBuffer());
}

const isContinuation = (b: number | undefined) => b !== undefined && (b & 0xc0) === 0x80;

/** 开头最多留 n 个字节，不把一个字符切成两半 */
function headEnd(bytes: Uint8Array, n: number): number {
  let k = Math.min(n, bytes.length);
  while (k > 0 && k < bytes.length && isContinuation(bytes[k])) k--;
  return k;
}

/** 结尾最多留 n 个字节，不把一个字符切成两半 */
function tailStart(bytes: Uint8Array, n: number): number {
  let s = Math.max(0, bytes.length - n);
  while (s < bytes.length && isContinuation(bytes[s])) s++;
  return s;
}

/** 一路输出留哪两段：[开头结束的位置, 结尾开始的位置]。keep 够用时整段都留 */
function cut(bytes: Uint8Array, keep: number): [number, number] {
  if (keep >= bytes.length) return [bytes.length, bytes.length];
  const head = headEnd(bytes, Math.ceil(keep / 2));
  const tail = Math.max(head, tailStart(bytes, keep - Math.ceil(keep / 2)));
  return [head, tail];
}

/**
 * 压缩前的内容：第一行是 JSON 头（各段长度和退出状态），后面依次是 stdout 开头、stdout 结尾、stderr 开头、stderr 结尾的原始字节。
 * budget 是两路输出合计最多留多少字节，null 表示全留；一路用不完的额度让给另一路。
 */
function container(input: ExecOutputInput, so: Uint8Array, se: Uint8Array, budget: number | null): Uint8Array {
  let keepOut = so.length;
  let keepErr = se.length;
  if (budget !== null && so.length + se.length > budget) {
    const half = Math.floor(budget / 2);
    keepErr = Math.min(se.length, half);
    keepOut = Math.min(so.length, budget - keepErr);
    keepErr = Math.min(se.length, budget - keepOut);
  }
  const [oh, ot] = cut(so, keepOut);
  const [eh, et] = cut(se, keepErr);
  const parts = [so.subarray(0, oh), so.subarray(ot), se.subarray(0, eh), se.subarray(et)];
  const header = enc.encode(
    JSON.stringify({
      v: 1,
      exitCode: input.exitCode,
      signal: input.signal ?? null,
      timedOut: input.timedOut,
      abnormal: input.abnormal,
      captureTruncated: input.truncated,
      // 每一路：[原长度, 开头长度, 结尾长度]
      streams: [
        [so.length, parts[0].length, parts[1].length],
        [se.length, parts[2].length, parts[3].length],
      ],
    }) + '\n',
  );
  const out = new Uint8Array(header.length + parts.reduce((n, p) => n + p.length, 0));
  out.set(header, 0);
  let off = header.length;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const gzip = (raw: Uint8Array) => transformBytes(raw, new CompressionStream('gzip'));

/**
 * 把一次 exec 的输出打包成 gzip。压缩后超过 cap 时只留每路输出的开头和结尾：
 * 先按压缩比估一个放得下的原文长度，还放不下就减半，最后一档按「完全压不动」算，一定放得下。
 */
export async function packExecOutput(
  input: ExecOutputInput,
  cap: number = EXEC_OUTPUT_CAP,
): Promise<{ body: Uint8Array; truncated: boolean }> {
  const so = enc.encode(input.stdout);
  const se = enc.encode(input.stderr);
  const total = so.length + se.length;
  let body = await gzip(container(input, so, se, null));
  if (body.length <= cap) return { body, truncated: false };

  // 压不动的内容 gzip 后只比原文多几十个字节，再留出 JSON 头的位置
  const safe = Math.max(0, Math.floor(cap * 0.9) - 1024);
  let budget = Math.min(total - 1, Math.floor(((total * cap) / body.length) * 0.85));
  for (let i = 0; i < 4 && budget > safe; i++) {
    body = await gzip(container(input, so, se, budget));
    if (body.length <= cap) return { body, truncated: true };
    budget = Math.floor(budget / 2);
  }
  body = await gzip(container(input, so, se, Math.max(0, Math.min(budget, safe))));
  if (body.length > cap) throw new Error(`输出压缩后仍超过上限 ${cap} 字节`); // i18n-skip
  return { body, truncated: true };
}

/** packExecOutput 的逆过程 */
export async function unpackExecOutput(body: Uint8Array): Promise<ExecOutputRecord> {
  const raw = await transformBytes(body, new DecompressionStream('gzip'));
  const nl = raw.indexOf(10);
  if (nl < 0) throw new Error('exec 输出缺少头部'); // i18n-skip
  const head = JSON.parse(dec.decode(raw.subarray(0, nl))) as {
    v?: unknown;
    exitCode?: unknown;
    signal?: unknown;
    timedOut?: unknown;
    abnormal?: unknown;
    captureTruncated?: unknown;
    streams?: unknown;
  };
  const streams = head.streams;
  const validStream = (s: unknown): s is [number, number, number] =>
    Array.isArray(s) &&
    s.length === 3 &&
    s.every((n) => Number.isSafeInteger(n) && n >= 0) &&
    (s[1] as number) + (s[2] as number) <= (s[0] as number);
  if (head.v !== 1 || !Array.isArray(streams) || streams.length !== 2 || !validStream(streams[0]) || !validStream(streams[1])) {
    throw new Error('exec 输出的头部格式不对'); // i18n-skip
  }
  let off = nl + 1;
  const take = (n: number): string => {
    if (off + n > raw.length) throw new Error('exec 输出的内容不完整'); // i18n-skip
    const s = dec.decode(raw.subarray(off, off + n));
    off += n;
    return s;
  };
  const stream = ([bytes, headLen, tailLen]: [number, number, number]): ExecOutputStream => ({
    text: take(headLen),
    tail: take(tailLen),
    bytes,
    omitted: bytes - headLen - tailLen,
  });
  const stdout = stream(streams[0]);
  const stderr = stream(streams[1]);
  return {
    exitCode: typeof head.exitCode === 'number' ? head.exitCode : null,
    signal: typeof head.signal === 'string' ? head.signal : null,
    timedOut: head.timedOut === true,
    abnormal: head.abnormal === true,
    captureTruncated: head.captureTruncated === true,
    truncated: stdout.omitted > 0 || stderr.omitted > 0,
    stdout,
    stderr,
  };
}

// ---------- 加密 ----------

/** 用途标签：既是 HKDF 的 info，也是附加数据的第一项。和凭据（conn / priv / key）、终端票据的都不同 */
export const EXEC_OUTPUT_PURPOSE = 'cf-ssh-gateway:exec-output:v1';

/** 对象开头的 4 个字节（"CFX1"），后面是 12 字节 IV 和 AES-256-GCM 密文 */
const MAGIC = [0x43, 0x46, 0x58, 0x31];
const IV_LEN = 12;

/** 从 MASTER_KEY（32 字节）经 HKDF-SHA256 派生输出留存专用的 AES-256-GCM 密钥 */
export async function deriveExecOutputKey(master: Uint8Array): Promise<CryptoKey> {
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 base64 编码的 32 字节');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode(EXEC_OUTPUT_PURPOSE) },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/**
 * 密文绑定的东西：哪台机器、哪条审计记录（id 和时间）。挪到别的 key 下、换给别的记录都解不开。
 * 时间也绑上：D1 回滚或换库后 id 会重新发号，只绑 id 的话旧对象能挪到新记录名下解开
 */
export interface ExecOutputBinding {
  connection: string;
  auditId: number;
  ts: number;
}

function aad(b: ExecOutputBinding): Uint8Array {
  return enc.encode(JSON.stringify([EXEC_OUTPUT_PURPOSE, b.connection, b.auditId, b.ts]));
}

export async function sealExecOutput(key: CryptoKey, b: ExecOutputBinding, plain: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(b) }, key, plain));
  const out = new Uint8Array(MAGIC.length + IV_LEN + ct.length);
  out.set(MAGIC, 0);
  out.set(iv, MAGIC.length);
  out.set(ct, MAGIC.length + IV_LEN);
  return out;
}

/** 格式不对、密钥不对、绑定对不上或内容被改过都会抛错 */
export async function openExecOutput(key: CryptoKey, b: ExecOutputBinding, blob: Uint8Array): Promise<Uint8Array> {
  if (blob.length < MAGIC.length + IV_LEN + 16 || MAGIC.some((m, i) => blob[i] !== m)) {
    throw new Error('exec 输出的对象格式不对'); // i18n-skip
  }
  const iv = blob.subarray(MAGIC.length, MAGIC.length + IV_LEN);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad(b) }, key, blob.subarray(MAGIC.length + IV_LEN));
  return new Uint8Array(pt);
}

// ---------- 保留期限和清理 ----------

/** 输出不比审计记录留得更久：两个期限取短的。auditDays 为 null 表示审计永久保留 */
export function effectiveOutputRetention(outputDays: number, auditDays: number | null): number {
  return auditDays === null ? outputDays : Math.min(outputDays, auditDays);
}

export interface ExecOutputPruneDeps {
  /** 按 key 升序列出 prefix 下的对象，只取 startAfter 之后的，最多 limit 个；truncated 表示后面还有 */
  list(opts: { prefix: string; limit: number; startAfter?: string }): Promise<{ keys: string[]; truncated: boolean }>;
  /** 删除这些对象；失败就抛异常 */
  delete(keys: string[]): Promise<void>;
}

export interface ExecOutputPruneResult {
  deleted: number;
  /** 达到单次上限，可能还有没删完的，下次接着删 */
  more: boolean;
  /** ts 早于它的输出都已经删掉了。一个都没删、也没走完时是 null */
  through: number | null;
  error?: string;
}

/**
 * 删掉 ts 早于 cutoff 的输出。key 按时间排序，从头一批一批列：早于 cutoff 的删掉，碰到第一个不早于 cutoff 的就停。
 * 认不出的 key（不是网关写的）不动。
 */
export async function pruneExecOutputs(
  deps: ExecOutputPruneDeps,
  cutoff: number,
  opts: { batch: number; max: number } = { batch: EXEC_OUTPUT_PRUNE_BATCH, max: EXEC_OUTPUT_PRUNE_MAX },
): Promise<ExecOutputPruneResult> {
  let deleted = 0;
  let through: number | null = null;
  let startAfter: string | undefined;
  if (opts.batch <= 0 || opts.max <= 0) return { deleted, more: false, through };

  for (;;) {
    if (deleted >= opts.max) return { deleted, more: true, through };
    const limit = Math.min(opts.batch, opts.max - deleted);
    let page: { keys: string[]; truncated: boolean };
    try {
      page = await deps.list({ prefix: EXEC_OUTPUT_PREFIX, limit, startAfter });
    } catch (e) {
      return { deleted, more: false, through, error: `读取命令输出列表失败: ${errMsg(e)}` };
    }
    const doomed: string[] = [];
    let lastTs: number | null = null;
    let reachedFresh = false;
    for (const key of page.keys) {
      startAfter = key;
      const parsed = parseExecOutputKey(key);
      if (!parsed) continue;
      if (parsed.ts >= cutoff) {
        reachedFresh = true;
        break;
      }
      doomed.push(key);
      lastTs = parsed.ts;
    }
    if (doomed.length) {
      try {
        await deps.delete(doomed);
      } catch (e) {
        return { deleted, more: false, through, error: `删除命令输出失败: ${errMsg(e)}` };
      }
      deleted += doomed.length;
      through = lastTs;
    }
    if (reachedFresh || !page.truncated || page.keys.length === 0) return { deleted, more: false, through: cutoff };
  }
}
