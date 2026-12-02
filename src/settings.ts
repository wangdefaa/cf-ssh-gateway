import type { Env } from './env';
import { type ActorAlias, parseActorAliases, validateActorAliases } from './aliases';
import type { ArchiveResult } from './archive';
import { AUDIT_PRUNE_MAX, audit, getSettingRows, getSettingValue, pruneAudit, putPruneResult, putSetting } from './db';
import {
  EXEC_OUTPUT_CAP,
  EXEC_OUTPUT_RETENTION_DEFAULT,
  EXEC_OUTPUT_RETENTION_MAX,
  type ExecOutputPruneResult,
  effectiveOutputRetention,
} from './execout';
import { EXEC_OUTPUT_SETTING } from './execstore';
import { RECORDING_MAX_BYTES, type RecordingPruneResult } from './recording';
import { RECORDING_LAST_PRUNE_SETTING, RECORDING_SETTING } from './recstore';

/** 没设置过时审计记录保留的天数 */
export const AUDIT_RETENTION_DEFAULT = 90;
export const AUDIT_RETENTION_MAX = 3650;
const DAY = 86_400_000;

const K_RETENTION = 'audit.retentionDays';
const K_LAST_PRUNE = 'audit.lastPrune';
/** 审计归档的开关：'0' 关，其余（包括没设置过）算开 */
const K_ARCHIVE = 'audit.archive';
const K_OUTPUT_RETENTION = 'execOutput.retentionDays';
const K_OUTPUT_LAST_PRUNE = 'execOutput.lastPrune';
const K_RECORDING_LAST_PRUNE = RECORDING_LAST_PRUNE_SETTING;
/** 用户名映射：JSON 数组，见 aliases.ts */
const K_ACTOR_ALIASES = 'actor.aliases';

export interface LastPrune {
  at: number;
  /** 删的是这个时间之前的记录 */
  cutoff: number;
  deleted: number;
  /** 达到单次上限，还有没删完的，下次接着删 */
  more: boolean;
  /** 开启 R2 归档时，写进 R2 的条数 */
  archived?: number;
  /** 开启 R2 归档时，写成功的 R2 对象数 */
  objects?: number;
  /** 清理或归档中途失败的原因 */
  error?: string;
}

/** 上次清理 exec 输出的结果 */
export interface OutputLastPrune {
  at: number;
  /** 删的是这个时间之前的输出 */
  cutoff: number;
  deleted: number;
  /** 达到单次上限，可能还有没删完的，下次接着删 */
  more: boolean;
  /** ts 早于它的输出都已经删掉了（历次清理里最大的，只增不减）。审计列表据此把这些记录标成 expired */
  through: number;
  error?: string;
}

/** 上次清理终端录像的结果：形状同 OutputLastPrune，deleted 按「段」算（一个终端会话一段） */
export interface RecordingLastPrune extends OutputLastPrune {
  /** 删掉的 R2 对象数（一段录像分成很多块，每块一个对象） */
  objects: number;
}

export interface Settings {
  /** null 表示永久保留 */
  auditRetentionDays: number | null;
  auditLastPrune: LastPrune | null;
  /** 每天最多删多少条 */
  auditPruneMax: number;
  /** 是否配置了 R2 存储桶（ARCHIVE 绑定）。审计归档、命令输出留存和终端录像都要用它 */
  archiveBucket: boolean;
  /** 审计归档的开关，没设置过是开 */
  auditArchive: boolean;
  /** 清理时实际会不会归档：配了存储桶而且开关开着 */
  auditArchiveEnabled: boolean;
  /** 命令输出留存的开关，没设置过是关 */
  execOutput: boolean;
  /** 实际会不会保存输出：配了存储桶而且开关开着 */
  execOutputEnabled: boolean;
  execOutputRetentionDays: number;
  /** 实际按多少天清理输出：和审计保留期限取短的 */
  execOutputEffectiveDays: number;
  /** 单次 exec 最多保存多少字节（压缩后） */
  execOutputMaxBytes: number;
  execOutputLastPrune: OutputLastPrune | null;
  /** 终端录像的开关，没设置过是关 */
  recording: boolean;
  /** 实际会不会录：配了存储桶而且开关开着 */
  recordingEnabled: boolean;
  /** 单个终端会话最多存多少字节（压缩后） */
  recordingMaxBytes: number;
  recordingLastPrune: RecordingLastPrune | null;
  /** 用户名映射：Access 身份在网页上显示成什么名字（只影响显示） */
  actorAliases: ActorAlias[];
  updatedAt: number | null;
  updatedBy: string | null;
}

function parseRetention(v: string | undefined): number | null {
  if (v === undefined) return AUDIT_RETENTION_DEFAULT;
  if (v === 'off') return null;
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= AUDIT_RETENTION_MAX ? n : AUDIT_RETENTION_DEFAULT;
}

function parseOutputRetention(v: string | undefined): number {
  const n = Number(v);
  return v !== undefined && Number.isInteger(n) && n >= 1 && n <= EXEC_OUTPUT_RETENTION_MAX ? n : EXEC_OUTPUT_RETENTION_DEFAULT;
}

function parseJson<T>(raw: string | null | undefined): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

export async function getSettings(env: Env): Promise<Settings> {
  const rows = await getSettingRows(env);
  const r = rows.get(K_RETENTION);
  const auditRetentionDays = parseRetention(r?.value);
  const archiveBucket = Boolean(env.ARCHIVE);
  const auditArchive = rows.get(K_ARCHIVE)?.value !== '0';
  const execOutput = rows.get(EXEC_OUTPUT_SETTING)?.value === '1';
  const execOutputRetentionDays = parseOutputRetention(rows.get(K_OUTPUT_RETENTION)?.value);
  const recording = rows.get(RECORDING_SETTING)?.value === '1';
  return {
    auditRetentionDays,
    auditLastPrune: parseJson<LastPrune>(rows.get(K_LAST_PRUNE)?.value),
    auditPruneMax: AUDIT_PRUNE_MAX,
    archiveBucket,
    auditArchive,
    auditArchiveEnabled: archiveBucket && auditArchive,
    execOutput,
    execOutputEnabled: archiveBucket && execOutput,
    execOutputRetentionDays,
    execOutputEffectiveDays: effectiveOutputRetention(execOutputRetentionDays, auditRetentionDays),
    execOutputMaxBytes: EXEC_OUTPUT_CAP,
    execOutputLastPrune: parseJson<OutputLastPrune>(rows.get(K_OUTPUT_LAST_PRUNE)?.value),
    recording,
    recordingEnabled: archiveBucket && recording,
    recordingMaxBytes: RECORDING_MAX_BYTES,
    recordingLastPrune: parseJson<RecordingLastPrune>(rows.get(K_RECORDING_LAST_PRUNE)?.value),
    actorAliases: parseActorAliases(rows.get(K_ACTOR_ALIASES)?.value),
    updatedAt: r?.updated_at ?? null,
    updatedBy: r?.updated_by ?? null,
  };
}

/** PATCH /v1/admin/settings 能改的字段 */
export interface SettingsPatch {
  auditRetentionDays?: number | null;
  auditArchive?: boolean;
  execOutput?: boolean;
  execOutputRetentionDays?: number;
  recording?: boolean;
  /** 整份替换 */
  actorAliases?: ActorAlias[];
}

const PATCH_KEYS = ['auditRetentionDays', 'auditArchive', 'execOutput', 'execOutputRetentionDays', 'recording', 'actorAliases'];

/** 校验 PATCH /v1/admin/settings 的请求体，返回要改的字段；出错返回错误信息 */
export function validateSettingsPatch(b: Record<string, unknown>): SettingsPatch | string {
  const unknown = Object.keys(b).filter((k) => !PATCH_KEYS.includes(k));
  if (unknown.length) return `未知的设置项: ${unknown.join('、')}`;
  const patch: SettingsPatch = {};
  if ('auditRetentionDays' in b) {
    const v = b.auditRetentionDays;
    if (v !== null && !(typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= AUDIT_RETENTION_MAX)) {
      return `auditRetentionDays 必须是 1-${AUDIT_RETENTION_MAX} 的整数，或 null（永久保留）`;
    }
    patch.auditRetentionDays = v as number | null;
  }
  for (const k of ['auditArchive', 'execOutput', 'recording'] as const) {
    if (!(k in b)) continue;
    if (typeof b[k] !== 'boolean') return `${k} 必须是布尔值`;
    patch[k] = b[k] as boolean;
  }
  if ('execOutputRetentionDays' in b) {
    const v = b.execOutputRetentionDays;
    if (!(typeof v === 'number' && Number.isInteger(v) && v >= 1 && v <= EXEC_OUTPUT_RETENTION_MAX)) {
      return `execOutputRetentionDays 必须是 1-${EXEC_OUTPUT_RETENTION_MAX} 的整数`;
    }
    patch.execOutputRetentionDays = v;
  }
  if ('actorAliases' in b) {
    const list = validateActorAliases(b.actorAliases);
    if (typeof list === 'string') return list;
    patch.actorAliases = list;
  }
  if (!Object.keys(patch).length) return '没有要修改的设置';
  return patch;
}

export async function setAuditRetention(env: Env, days: number | null, by: string): Promise<void> {
  await putSetting(env, K_RETENTION, days === null ? 'off' : String(days), by);
}

export async function setAuditArchive(env: Env, on: boolean, by: string): Promise<void> {
  await putSetting(env, K_ARCHIVE, on ? '1' : '0', by);
}

export async function setExecOutput(env: Env, on: boolean, by: string): Promise<void> {
  await putSetting(env, EXEC_OUTPUT_SETTING, on ? '1' : '0', by);
}

export async function setExecOutputRetention(env: Env, days: number, by: string): Promise<void> {
  await putSetting(env, K_OUTPUT_RETENTION, String(days), by);
}

export async function setRecording(env: Env, on: boolean, by: string): Promise<void> {
  await putSetting(env, RECORDING_SETTING, on ? '1' : '0', by);
}

export async function setActorAliases(env: Env, list: ActorAlias[], by: string): Promise<void> {
  await putSetting(env, K_ACTOR_ALIASES, JSON.stringify(list), by);
}

/** 只读用户名映射这一项（whoami 用，不必把全部设置读一遍） */
export async function getActorAliases(env: Env): Promise<ActorAlias[]> {
  return parseActorAliases(await getSettingValue(env, K_ACTOR_ALIASES));
}

export function switchLabel(on: boolean): string {
  return on ? '开启' : '关闭';
}

/**
 * ts 早于它的 exec 输出、终端录像算过期：清理已经删到的时间点，和按当前保留期限算出的期限，取晚的那个。
 * 两者共用一个保留期限，各记各的清理进度。缩短期限以后，超期的在下一次清理之前也看不了
 */
export async function expiredBefore(env: Env, now = Date.now()): Promise<{ execOutput: number; recording: number }> {
  const s = await getSettings(env);
  const byAge = now - s.execOutputEffectiveDays * DAY;
  return {
    execOutput: Math.max(s.execOutputLastPrune?.through ?? 0, byAge),
    recording: Math.max(s.recordingLastPrune?.through ?? 0, byAge),
  };
}

export async function execOutputExpiredBefore(env: Env, now = Date.now()): Promise<number> {
  return (await expiredBefore(env, now)).execOutput;
}

export async function recordingExpiredBefore(env: Env, now = Date.now()): Promise<number> {
  return (await expiredBefore(env, now)).recording;
}

/**
 * 管理员手动删除全部留存的输出（设置页「删除全部已存的输出」）：和定时清理走同一个 DO，期限取现在，现在之前存下的都删。
 * 结果记进「上次清理」；审计由调用方先写（audited）。一次最多删 EXEC_OUTPUT_PRUNE_MAX 份，没删完 more 为 true
 */
export async function purgeExecOutputs(env: Env, now = Date.now()): Promise<OutputLastPrune> {
  const cutoff = now + 1;
  return saveOutputPrune(env, now, cutoff, await pruneExecOutputsInDo(env, cutoff));
}

async function pruneExecOutputsInDo(env: Env, cutoff: number): Promise<ExecOutputPruneResult> {
  try {
    return await env.ARCHIVER.get(env.ARCHIVER.idFromName('audit')).pruneExecOutputs(cutoff);
  } catch (e) {
    const msg = (e as Error)?.message || String(e);
    return { deleted: 0, more: false, through: null, error: `清理任务调用失败: ${msg}` };
  }
}

/**
 * 把一次清理输出的结果记进「上次清理」。through 和库里已有的取较大的那个（putPruneResult 在一条语句里做）：
 * 删除全部和定时清理同时跑也不会倒退
 */
function saveOutputPrune(env: Env, now: number, cutoff: number, r: ExecOutputPruneResult): Promise<OutputLastPrune> {
  return putPruneResult<OutputLastPrune>(env, K_OUTPUT_LAST_PRUNE, {
    at: now,
    cutoff,
    deleted: r.deleted,
    more: r.more,
    through: r.through ?? 0,
    ...(r.error ? { error: r.error } : {}),
  });
}

async function pruneRecordingsInDo(env: Env, cutoff: number): Promise<RecordingPruneResult> {
  try {
    return await env.ARCHIVER.get(env.ARCHIVER.idFromName('audit')).pruneRecordings(cutoff);
  } catch (e) {
    const msg = (e as Error)?.message || String(e);
    return { deleted: 0, recordings: 0, more: false, through: null, error: `清理任务调用失败: ${msg}` };
  }
}

/** 把一次清理录像的结果记进「上次清理」。through 同样只增不减 */
function saveRecordingPrune(env: Env, now: number, cutoff: number, r: RecordingPruneResult): Promise<RecordingLastPrune> {
  return putPruneResult<RecordingLastPrune>(env, K_RECORDING_LAST_PRUNE, {
    at: now,
    cutoff,
    deleted: r.recordings,
    objects: r.deleted,
    more: r.more,
    through: r.through ?? 0,
    ...(r.error ? { error: r.error } : {}),
  });
}

/**
 * 管理员手动删除全部终端录像（和「删除全部已存的输出」是同一个按钮）：期限取现在，现在之前开始的终端的录像都删。
 * 结果记进「上次清理」；审计由调用方先写。一次最多删 RECORDING_PRUNE_MAX 个对象，没删完 more 为 true。
 * 删除时还开着的终端，后面录的块在删除之后才写进去：那段录像同样算已删除、看不了，
 * 终端结束时录制器自己把这些块删掉（recstore.ts 的 dropIfPurged），没删成的到期由定时清理删
 */
export async function purgeRecordings(env: Env, now = Date.now()): Promise<RecordingLastPrune> {
  const cutoff = now + 1;
  return saveRecordingPrune(env, now, cutoff, await pruneRecordingsInDo(env, cutoff));
}

/**
 * 定时任务：删掉超过期限的终端录像（R2 的 rec/ 下），结果记进设置；删了东西或失败时记一条审计。
 * 期限和命令输出共用（「输出保留期限」和「审计保留期限」里短的那个），排在审计清理前面跑：录像不会比它的审计记录留得更久。
 * 录像关掉以后照样清理，录过的到期就删。从没开过录像时什么都不做。
 */
export async function runRecordingRetention(env: Env, now = Date.now()): Promise<RecordingLastPrune | null> {
  if (!env.ARCHIVE) return null;
  if ((await getSettingValue(env, RECORDING_SETTING)) === null) return null;
  const s = await getSettings(env);
  const days = s.execOutputEffectiveDays;
  const cutoff = now - days * DAY;
  const cutoffIso = new Date(cutoff).toISOString();
  const r = await pruneRecordingsInDo(env, cutoff);
  const result = await saveRecordingPrune(env, now, cutoff, r);
  if (r.error) {
    await audit(env, {
      actor: 'system',
      action: 'recording.prune',
      detail:
        r.recordings > 0
          ? `清理 ${cutoffIso} 之前的终端录像中断（已删除 ${r.recordings} 段；保留 ${days} 天）`
          : `清理 ${cutoffIso} 之前的终端录像失败（保留 ${days} 天）`,
      outcome: `error: ${r.error}`,
    });
  } else if (r.recordings > 0) {
    await audit(env, {
      actor: 'system',
      action: 'recording.prune',
      detail: r.more
        ? `删除 ${cutoffIso} 之前的终端录像 ${r.recordings} 段（保留 ${days} 天），还有没删完的，明天继续`
        : `删除 ${cutoffIso} 之前的终端录像 ${r.recordings} 段（保留 ${days} 天）`,
      outcome: 'ok',
    });
  }
  return result;
}

export function retentionLabel(days: number | null): string {
  if (days === null) return '永久保留';
  return days === 1 ? '1 天' : `${days} 天`;
}

/**
 * 定时任务：删掉超过期限的 exec 输出（R2 的 exec/ 下），结果记进设置；删了东西或失败时记一条审计。
 * 期限是「输出保留期限」和「审计保留期限」里短的那个，而且排在审计清理前面跑：输出不会比它的审计记录留得更久。
 * 留存关掉以后照样清理，存过的输出到期就删。从没开过留存时什么都不做。
 */
export async function runExecOutputRetention(env: Env, now = Date.now()): Promise<OutputLastPrune | null> {
  if (!env.ARCHIVE) return null;
  if ((await getSettingValue(env, EXEC_OUTPUT_SETTING)) === null) return null;
  const s = await getSettings(env);
  const days = s.execOutputEffectiveDays;
  const cutoff = now - days * DAY;
  const cutoffIso = new Date(cutoff).toISOString();
  const r = await pruneExecOutputsInDo(env, cutoff);
  const result = await saveOutputPrune(env, now, cutoff, r);
  if (r.error) {
    await audit(env, {
      actor: 'system',
      action: 'exec.output.prune',
      detail:
        r.deleted > 0
          ? `清理 ${cutoffIso} 之前的命令输出中断（已删除 ${r.deleted} 份；保留 ${days} 天）`
          : `清理 ${cutoffIso} 之前的命令输出失败（保留 ${days} 天）`,
      outcome: `error: ${r.error}`,
    });
  } else if (r.deleted > 0) {
    await audit(env, {
      actor: 'system',
      action: 'exec.output.prune',
      detail: r.more
        ? `删除 ${cutoffIso} 之前的命令输出 ${r.deleted} 份（保留 ${days} 天），还有没删完的，明天继续`
        : `删除 ${cutoffIso} 之前的命令输出 ${r.deleted} 份（保留 ${days} 天）`,
      outcome: 'ok',
    });
  }
  return result;
}

/** 定时任务：按保留期限清理旧的审计记录（配了 ARCHIVE 而且归档开着，先归档到 R2 再删），结果记进设置；删了东西或失败时记一条审计 */
export async function runAuditRetention(env: Env, now = Date.now()): Promise<LastPrune | null> {
  const { auditRetentionDays: days, auditArchiveEnabled } = await getSettings(env);
  if (days === null) return null;
  const cutoff = now - days * DAY;
  const cutoffIso = new Date(cutoff).toISOString();

  if (auditArchiveEnabled) {
    let r: ArchiveResult;
    try {
      r = await env.ARCHIVER.get(env.ARCHIVER.idFromName('audit')).archiveAndPrune(cutoff);
    } catch (e) {
      const msg = (e as Error)?.message || String(e);
      r = { deleted: 0, archived: 0, objects: [], more: false, error: `归档任务调用失败: ${msg}` };
    }
    const objects = r.objects.length;
    const result: LastPrune = {
      at: now,
      cutoff,
      deleted: r.deleted,
      more: r.more,
      archived: r.archived,
      objects,
      ...(r.error ? { error: r.error } : {}),
    };
    await putSetting(env, K_LAST_PRUNE, JSON.stringify(result), null);
    if (r.error) {
      await audit(env, {
        actor: 'system',
        action: 'audit.prune',
        detail:
          r.archived > 0 || r.deleted > 0
            ? `归档清理 ${cutoffIso} 之前的审计记录中断（已归档 ${r.archived} 条到 R2，${objects} 个对象，已删除 ${r.deleted} 条；保留 ${days} 天）`
            : `归档清理 ${cutoffIso} 之前的审计记录失败（保留 ${days} 天）`,
        outcome: `error: ${r.error}`,
      });
    } else if (r.deleted > 0 || r.archived > 0) {
      await audit(env, {
        actor: 'system',
        action: 'audit.prune',
        detail: r.more
          ? `归档 ${r.archived} 条审计记录到 R2（${objects} 个对象）并删除 ${cutoffIso} 之前的 ${r.deleted} 条（保留 ${days} 天），还有没删完的，明天继续`
          : `归档 ${r.archived} 条审计记录到 R2（${objects} 个对象）并删除 ${cutoffIso} 之前的 ${r.deleted} 条（保留 ${days} 天）`,
        outcome: 'ok',
      });
    }
    return result;
  }

  let deleted = 0;
  let more = false;
  let error: string | undefined;
  try {
    ({ deleted, more } = await pruneAudit(env, cutoff));
  } catch (e) {
    error = `删除审计记录失败: ${(e as Error)?.message || String(e)}`;
  }
  const result: LastPrune = { at: now, cutoff, deleted, more, ...(error ? { error } : {}) };
  await putSetting(env, K_LAST_PRUNE, JSON.stringify(result), null);
  if (error) {
    await audit(env, {
      actor: 'system',
      action: 'audit.prune',
      detail: `清理 ${cutoffIso} 之前的审计记录失败（保留 ${days} 天）`,
      outcome: `error: ${error}`,
    });
  } else if (deleted > 0) {
    await audit(env, {
      actor: 'system',
      action: 'audit.prune',
      detail: more
        ? `删除 ${cutoffIso} 之前的审计记录 ${deleted} 条（保留 ${days} 天），还有没删完的，明天继续`
        : `删除 ${cutoffIso} 之前的审计记录 ${deleted} 条（保留 ${days} 天）`,
      outcome: 'ok',
    });
  }
  return result;
}
