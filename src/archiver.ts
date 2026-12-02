// 负责在 Durable Object 内执行审计归档与清理：序列化、SHA-256 与 gzip 压缩放进 DO（30 秒 CPU），
// 避免超出免费版 Worker 每个请求 10ms 的 CPU 上限。过期的 exec 输出和终端录像也在这里删（要一批一批列对象）。
import { DurableObject } from 'cloudflare:workers';
import type { Env } from './env';
import { type ArchiveResult, archiveAndPrune } from './archive';
import { AUDIT_PRUNE_BATCH, AUDIT_PRUNE_MAX, deleteAuditRange, selectAuditBatch } from './db';
import type { ExecOutputPruneResult } from './execout';
import { pruneStoredExecOutputs } from './execstore';
import type { RecordingPruneResult } from './recording';
import { pruneStoredRecordings } from './recstore';

export class AuditArchiver extends DurableObject<Env> {
  private chain: Promise<unknown> = Promise.resolve();

  /** 串行执行归档并清理 ts < cutoff 的审计记录，防止并发写同一批 */
  archiveAndPrune(cutoff: number, opts?: { batch?: number; max?: number }): Promise<ArchiveResult> {
    const run = () => this.runOnce(cutoff, opts);
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => {});
    return next;
  }

  /** 删掉 ts 早于 cutoff 的 exec 输出（R2 的 exec/ 下）。和归档排同一条队，不并发 */
  pruneExecOutputs(cutoff: number): Promise<ExecOutputPruneResult> {
    const run = async (): Promise<ExecOutputPruneResult> => {
      const bucket = this.env.ARCHIVE;
      if (!bucket) return { deleted: 0, more: false, through: null, error: '未配置 R2 存储桶' };
      return pruneStoredExecOutputs(bucket, cutoff);
    };
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => {});
    return next;
  }

  /** 删掉 ts 早于 cutoff 的终端录像（R2 的 rec/ 下）。同样排在这条队里 */
  pruneRecordings(cutoff: number): Promise<RecordingPruneResult> {
    const run = async (): Promise<RecordingPruneResult> => {
      const bucket = this.env.ARCHIVE;
      if (!bucket) return { deleted: 0, recordings: 0, more: false, through: null, error: '未配置 R2 存储桶' };
      return pruneStoredRecordings(bucket, cutoff);
    };
    const next = this.chain.then(run, run);
    this.chain = next.catch(() => {});
    return next;
  }

  private async runOnce(cutoff: number, opts?: { batch?: number; max?: number }): Promise<ArchiveResult> {
    const bucket = this.env.ARCHIVE;
    if (!bucket) {
      return { deleted: 0, archived: 0, objects: [], more: false, error: '未配置审计归档存储桶' };
    }
    const batch = opts?.batch ?? AUDIT_PRUNE_BATCH;
    const max = opts?.max ?? AUDIT_PRUNE_MAX;
    return archiveAndPrune(
      {
        selectBatch: (c, limit) => selectAuditBatch(this.env, c, limit),
        put: async (key, body, meta) => {
          await bucket.put(key, body, {
            httpMetadata: { contentType: 'application/gzip' },
            customMetadata: meta,
          });
        },
        deleteRange: (c, minId, maxId) => deleteAuditRange(this.env, c, minId, maxId),
      },
      cutoff,
      { batch, max },
    );
  }
}
