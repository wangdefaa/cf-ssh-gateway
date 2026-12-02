// exec 输出留存的读、写和清理（纯逻辑在 execout.ts）。
// 压缩和加解密费 CPU，这里的函数都在 Durable Object 里调用（免费版 Worker 每个请求只有 10ms）：
// 写在执行命令的 SshSession 里，读在一次性的 SshSession 实例里，清理在 AuditArchiver 里。
import type { Env, Fail } from './env';
import { getSettingValue, setExecOutputMark } from './db';
import { b64decode } from './crypto';
import {
  EXEC_OUTPUT_CAP,
  type ExecOutputBinding,
  type ExecOutputInput,
  type ExecOutputMark,
  type ExecOutputPruneResult,
  deriveExecOutputKey,
  execOutputKey,
  openExecOutput,
  packExecOutput,
  pruneExecOutputs,
  sealExecOutput,
  unpackExecOutput,
} from './execout';

/** 设置项：是否留存 exec 的输出（'1' 开，其余算关） */
export const EXEC_OUTPUT_SETTING = 'execOutput.enabled';

// 加密用的密钥由 MASTER_KEY 经 HKDF 派生，和凭据、票据用的密钥分开
let cryptoKeyCache: { raw: string; key: CryptoKey } | undefined;

async function outputCryptoKey(env: Env): Promise<CryptoKey> {
  if (cryptoKeyCache && cryptoKeyCache.raw === env.MASTER_KEY) return cryptoKeyCache.key;
  if (!env.MASTER_KEY) throw new Error('缺少 Secret MASTER_KEY');
  const key = await deriveExecOutputKey(b64decode(env.MASTER_KEY));
  cryptoKeyCache = { raw: env.MASTER_KEY, key };
  return key;
}

/** 加密一次 exec 的输出（已压缩）。附加数据绑定机器名和审计记录的 id、时间：密文挪给别的记录、别的机器都解不开 */
async function sealExecOutputBlob(env: Env, b: ExecOutputBinding, plain: Uint8Array): Promise<Uint8Array> {
  return sealExecOutput(await outputCryptoKey(env), b, plain);
}

async function openExecOutputBlob(env: Env, b: ExecOutputBinding, blob: Uint8Array): Promise<Uint8Array> {
  return openExecOutput(await outputCryptoKey(env), b, blob);
}

/**
 * 命令结束后留存输出。任何一步失败都不影响命令本身（结果已经返回给调用方了）：只在审计行上标 failed。
 * 没配存储桶、设置里没开时什么都不做，审计行不带标记。读开关本身失败时也不打标记：没法确定开没开，标成 failed 会让人以为留存开着。
 */
export async function recordExecOutput(
  env: Env,
  connection: string,
  started: { id: number; ts: number },
  r: ExecOutputInput,
): Promise<void> {
  const bucket = env.ARCHIVE;
  if (!bucket) return;
  let enabled: boolean;
  try {
    enabled = (await getSettingValue(env, EXEC_OUTPUT_SETTING)) === '1';
  } catch (e) {
    console.error('exec output setting read failed', started.id, (e as Error)?.message);
    return;
  }
  if (!enabled) return;
  let mark: ExecOutputMark;
  try {
    if (!r.stdout && !r.stderr) {
      mark = 'empty';
    } else {
      const packed = await packExecOutput(r, EXEC_OUTPUT_CAP);
      const blob = await sealExecOutputBlob(env, { connection, auditId: started.id, ts: started.ts }, packed.body);
      await bucket.put(execOutputKey(started.ts, started.id), blob, {
        httpMetadata: { contentType: 'application/octet-stream' },
        customMetadata: { v: '1', id: String(started.id) },
      });
      mark = packed.truncated ? 'truncated' : 'saved';
    }
  } catch (e) {
    console.error('exec output save failed', started.id, (e as Error)?.message);
    mark = 'failed';
  }
  try {
    await setExecOutputMark(env, started.id, mark);
  } catch (e) {
    console.error('exec output mark failed', started.id, mark, (e as Error)?.message);
  }
}

/** 取出一次 exec 的输出：返回已经序列化好的 JSON（UTF-8），Worker 原样转交，不再解析 */
export async function loadExecOutput(
  env: Env,
  row: { id: number; ts: number; connection: string },
): Promise<{ ok: true; body: Uint8Array } | Fail> {
  const bucket = env.ARCHIVE;
  if (!bucket) return { ok: false, status: 404, error: '未配置 R2 存储桶，无法查看命令输出' };
  let obj: R2ObjectBody | null;
  try {
    obj = await bucket.get(execOutputKey(row.ts, row.id));
  } catch (e) {
    console.error('exec output get failed', row.id, (e as Error)?.message);
    return { ok: false, status: 500, error: '读取 R2 里的命令输出失败' };
  }
  if (!obj) return { ok: false, status: 404, error: '输出已经不在了（可能已按保留期限清理）' };
  try {
    // 网关自己写的对象不会超过上限；大得多的不是网关写的，不读进内存
    if (obj.size > EXEC_OUTPUT_CAP + 4096) throw new Error('对象过大'); // i18n-skip
    const blob = new Uint8Array(await obj.arrayBuffer());
    const packed = await openExecOutputBlob(env, { connection: row.connection, auditId: row.id, ts: row.ts }, blob);
    const record = await unpackExecOutput(packed);
    return { ok: true, body: new TextEncoder().encode(JSON.stringify({ id: row.id, ...record })) };
  } catch (e) {
    console.error('exec output open failed', row.id, (e as Error)?.message);
    return { ok: false, status: 500, error: '输出解不开：MASTER_KEY 变了，或者 R2 里的对象被改动过' };
  }
}

/** 删掉 ts 早于 cutoff 的输出对象 */
export function pruneStoredExecOutputs(bucket: R2Bucket, cutoff: number): Promise<ExecOutputPruneResult> {
  return pruneExecOutputs(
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
