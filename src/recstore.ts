// 网页终端录像的写、读和清理（纯逻辑在 recording.ts）。
// 压缩和加解密费 CPU，这里的函数都在 Durable Object 里调用（免费版 Worker 每个请求只有 10ms）：
// 写在开着终端的 SshSession 里，读在一次性的 SshSession 实例里，清理在 AuditArchiver 里。
import type { Env, Fail } from './env';
import { getSettingValue, setRecordingMark } from './db';
import { b64decode } from './crypto';
import {
  RECORDING_OBJECT_MAX,
  type RecordingBinding,
  type RecordingMark,
  type RecordingPruneResult,
  type RecordingStopReason,
  Recorder,
  deriveRecordingKey,
  openRecordingChunk,
  parseRecordingKey,
  pruneRecordings,
  recordingKey,
  recordingPrefix,
  sealRecordingChunk,
} from './recording';

/** 设置项：是否录制网页终端（'1' 开，其余算关） */
export const RECORDING_SETTING = 'recording.enabled';
/** 设置项：上次清理录像的结果（JSON，见 settings.ts 的 RecordingLastPrune）。里面的 through 表示 ts 早于它的录像都删了 */
export const RECORDING_LAST_PRUNE_SETTING = 'recording.lastPrune';

// 加密用的密钥由 MASTER_KEY 经 HKDF 派生，和凭据、票据、exec 输出用的密钥分开
let cryptoKeyCache: { raw: string; key: CryptoKey } | undefined;

async function recordingCryptoKey(env: Env): Promise<CryptoKey> {
  if (cryptoKeyCache && cryptoKeyCache.raw === env.MASTER_KEY) return cryptoKeyCache.key;
  if (!env.MASTER_KEY) throw new Error('缺少 Secret MASTER_KEY');
  const key = await deriveRecordingKey(b64decode(env.MASTER_KEY));
  cryptoKeyCache = { raw: env.MASTER_KEY, key };
  return key;
}

/**
 * 开终端时问一次要不要录：配了存储桶、设置里开着才录。
 * 读开关失败就不录，也不打标记：没法确定开没开（同 exec 输出留存）。不会抛异常。
 */
export async function recordingWanted(env: Env): Promise<boolean> {
  if (!env.ARCHIVE) return false;
  try {
    return (await getSettingValue(env, RECORDING_SETTING)) === '1';
  } catch (e) {
    console.error('recording setting read failed', (e as Error)?.message);
    return false;
  }
}

/** 标记写不进去时再试一次：停在 recording 或者干脆没标上，录像在审计页上就对不上了 */
async function writeMark(env: Env, auditId: number, mark: RecordingMark): Promise<void> {
  try {
    await setRecordingMark(env, auditId, mark);
  } catch (e) {
    console.error('recording mark failed, retrying', auditId, mark, (e as Error)?.message);
    await new Promise((r) => setTimeout(r, 500));
    await setRecordingMark(env, auditId, mark);
  }
}

/**
 * 终端结束、录像收尾时看一眼：录制期间有没有人「删除全部」（清理进度已经盖过这个会话）。
 * 有的话，那次删除之后写进去的块没有人会删（这条记录已经算过期、看不了），这里把这个会话前缀下的对象都删掉。
 */
async function dropIfPurged(env: Env, bucket: R2Bucket, shell: { id: number; ts: number }): Promise<void> {
  const raw = await getSettingValue(env, RECORDING_LAST_PRUNE_SETTING);
  let through = 0;
  try {
    through = Number((JSON.parse(raw ?? 'null') as { through?: unknown } | null)?.through) || 0;
  } catch {}
  if (through < shell.ts) return;
  const prefix = recordingPrefix(shell.ts, shell.id);
  // 删掉一批再从头列，直到列不出来；一段录像最多 2048 块，几轮就完
  for (let round = 0; round < 16; round++) {
    const res = await bucket.list({ prefix, limit: 1000 });
    const keys = res.objects.map((o) => o.key).filter((k) => parseRecordingKey(k) !== null);
    if (!keys.length) return;
    await bucket.delete(keys);
    if (!res.truncated) return;
  }
}

/**
 * 给一个终端会话开录制器：每一块在这里加密（附加数据绑定机器名、审计记录的 id 和时间、块序号）后写进 R2。
 * shell 是那条 shell 审计行（id 和 ts）。没配存储桶，或者 id、ts 算不出对象 key 时返回 undefined，不录。
 * 录制器的任何失败都只影响录像，不会抛到终端那边。
 */
export function startRecording(
  env: Env,
  p: {
    connection: string;
    shell: { id: number; ts: number };
    cols: number;
    rows: number;
    stopped: (reason: RecordingStopReason) => void;
  },
): Recorder | undefined {
  const bucket = env.ARCHIVE;
  if (!bucket) return undefined;
  const { id, ts } = p.shell;
  try {
    recordingPrefix(ts, id);
  } catch (e) {
    console.error('recording not started', id, (e as Error)?.message);
    return undefined;
  }
  return new Recorder(
    { cols: p.cols, rows: p.rows, startedAt: ts },
    {
      store: async (seq, body, rawBytes) => {
        const binding: RecordingBinding = { connection: p.connection, auditId: id, ts, seq };
        const blob = await sealRecordingChunk(await recordingCryptoKey(env), binding, body);
        await bucket.put(recordingKey(ts, id, seq), blob, {
          httpMetadata: { contentType: 'application/octet-stream' },
          customMetadata: { v: '1', id: String(id), seq: String(seq), raw: String(rawBytes) },
        });
      },
      mark: (mark) => writeMark(env, id, mark),
      stopped: p.stopped,
      finished: () => dropIfPurged(env, bucket, { id, ts }),
      log: (what, err) => console.error('recording', what, id, (err as Error)?.message),
    },
  );
}

/**
 * 列出一段录像的块：只列对象，不读内容。chunks 是从第 0 块起连续有几块（中间缺了的后面不算），bytes 是这些对象的大小之和。
 */
export async function listRecording(
  env: Env,
  row: { id: number; ts: number },
): Promise<{ ok: true; chunks: number; bytes: number } | Fail> {
  const bucket = env.ARCHIVE;
  if (!bucket) return { ok: false, status: 404, error: '未配置 R2 存储桶，无法查看终端录像' };
  const sizes = new Map<number, number>();
  try {
    const prefix = recordingPrefix(row.ts, row.id);
    let cursor: string | undefined;
    // 序号最多 6 位，一页 1000 个，列不完说明出了别的问题
    for (let page = 0; page < 1001; page++) {
      const res = await bucket.list({ prefix, limit: 1000, cursor });
      for (const o of res.objects) {
        const k = parseRecordingKey(o.key);
        if (k && k.ts === row.ts && k.id === row.id) sizes.set(k.seq, o.size);
      }
      if (!res.truncated) break;
      cursor = res.cursor;
    }
  } catch (e) {
    console.error('recording list failed', row.id, (e as Error)?.message);
    return { ok: false, status: 500, error: '读取 R2 里的终端录像失败' };
  }
  let chunks = 0;
  let bytes = 0;
  while (sizes.has(chunks)) bytes += sizes.get(chunks++) ?? 0;
  return { ok: true, chunks, bytes };
}

/** 取出录像的一块：只解密，不解压，返回 gzip 字节，Worker 原样转交给浏览器 */
export async function loadRecordingChunk(
  env: Env,
  row: { id: number; ts: number; connection: string },
  seq: number,
): Promise<{ ok: true; body: Uint8Array } | Fail> {
  const bucket = env.ARCHIVE;
  if (!bucket) return { ok: false, status: 404, error: '未配置 R2 存储桶，无法查看终端录像' };
  let obj: R2ObjectBody | null;
  try {
    obj = await bucket.get(recordingKey(row.ts, row.id, seq));
  } catch (e) {
    console.error('recording get failed', row.id, seq, (e as Error)?.message);
    return { ok: false, status: 500, error: '读取 R2 里的终端录像失败' };
  }
  if (!obj) return { ok: false, status: 404, error: '这一块录像已经不在了（可能已按保留期限清理）' };
  try {
    // 网关自己写的对象不会超过上限；大得多的不是网关写的，不读进内存
    if (obj.size > RECORDING_OBJECT_MAX) throw new Error('对象过大'); // i18n-skip
    const blob = new Uint8Array(await obj.arrayBuffer());
    const body = await openRecordingChunk(await recordingCryptoKey(env), { connection: row.connection, auditId: row.id, ts: row.ts, seq }, blob);
    return { ok: true, body };
  } catch (e) {
    console.error('recording open failed', row.id, seq, (e as Error)?.message);
    return { ok: false, status: 500, error: '录像解不开：MASTER_KEY 变了，或者 R2 里的对象被改动过' };
  }
}

/** 删掉 ts 早于 cutoff 的录像对象 */
export function pruneStoredRecordings(bucket: R2Bucket, cutoff: number): Promise<RecordingPruneResult> {
  return pruneRecordings(
    {
      list: async ({ prefix, limit, startAfter }) => {
        const res = await bucket.list({ prefix, limit, startAfter });
        return { keys: res.objects.map((o) => o.key), truncated: res.truncated };
      },
      delete: (keys) => bucket.delete(keys),
    },
    cutoff,
  );
}
