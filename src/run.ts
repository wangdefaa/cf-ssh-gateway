// 任务：同一个身份在同一台机器上的多步操作挂在一条 run 记录下面（子记录的 parent_id 指向它），审计里折成一条。
// 每一步照旧是完整的一条审计（先写后执行），任务只负责把它们归在一起。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** 空闲多久算结束：最后一步（还没有步骤时是开任务那一刻）之后这么久没有新步骤 */
export const RUN_IDLE_MS = 15 * 60_000;
/** 一个任务最长多久，从开任务算起 */
export const RUN_MAX_MS = 4 * 3_600_000;
/** 一个任务最多挂多少步 */
export const RUN_MAX_STEPS = 500;
/** 目的最长多少字符 */
export const RUN_PURPOSE_MAX = 120;

/** 校验挂步骤时读到的任务记录 */
export interface RunState {
  id: number;
  ts: number;
  actor: string;
  action: string;
  connection: string | null;
  outcome: string | null;
  /** 最后一步做完的时间（开始时间加耗时，还在跑的按开始时间）；还没有步骤时是 null */
  last_ts: number | null;
  steps: number;
  /** 还在跑的步骤数（长命令、后台命令） */
  busy?: number;
}

export type RunEndReason = 'end' | 'idle' | 'expired';

/**
 * 任务什么时候自动结束：空闲到期和总时长到期，取早的那个。
 * 有步骤还在跑时不算空闲，只看总时长：一条命令跑得比空闲时限久，任务不该在它跑到一半时结束
 */
export function runDeadline(r: { ts: number; last_ts: number | null; busy?: number }): { at: number; reason: 'idle' | 'expired' } {
  const max = r.ts + RUN_MAX_MS;
  if (r.busy) return { at: max, reason: 'expired' };
  const idle = Math.max(r.ts, r.last_ts ?? r.ts) + RUN_IDLE_MS;
  return idle <= max ? { at: idle, reason: 'idle' } : { at: max, reason: 'expired' };
}

/** 还在进行、但已经过了自动结束时间的任务 */
export function runOverdue(
  r: { ts: number; last_ts: number | null; busy?: number; outcome: string | null },
  now: number,
): boolean {
  return r.outcome === 'started' && now >= runDeadline(r).at;
}

/**
 * 新的一步能不能挂进这个任务：能挂返回 null，不能挂返回状态码和原因。
 * 不是 run、不是这个身份开的，一律说「不存在」，不透露别人的任务。
 * since 是这个令牌的签发时间（网页签发的令牌才有）：比它还早开的任务是吊销前的同名令牌开的，不算这个身份的
 */
export function runRejects(
  r: RunState | null,
  actor: string,
  connection: string,
  now: number,
  since?: number,
): { status: number; error: string } | null {
  if (!r || r.action !== 'run' || r.actor !== actor || (since !== undefined && r.ts < since)) {
    return { status: 404, error: '任务不存在，或者不是这个身份开的' };
  }
  if (r.connection !== connection) return { status: 409, error: `任务是在 ${r.connection} 上开的，不能用在 ${connection} 上` };
  if (r.outcome !== 'started') return { status: 409, error: '任务已经结束，请重新开一个' };
  if (now >= runDeadline(r).at) {
    return runDeadline(r).reason === 'idle'
      ? { status: 409, error: `任务空闲超过 ${RUN_IDLE_MS / 60_000} 分钟，已经结束，请重新开一个` }
      : { status: 409, error: `任务超过 ${RUN_MAX_MS / 3_600_000} 小时，已经结束，请重新开一个` };
  }
  if (r.steps >= RUN_MAX_STEPS) return { status: 409, error: `一个任务最多 ${RUN_MAX_STEPS} 步，请重新开一个` };
  return null;
}

export interface RunCounts {
  steps: number;
  /** 网关层面的失败：连不上、认证或指纹不对、超时、异常断开、网关出错等（不含被拒绝，也不含非零退出码） */
  failed: number;
  denied: number;
  /** 命令跑完了、但退出码不是 0（或被信号终止）的步数，不算失败 */
  nonzero: number;
}

/**
 * 结束时写回任务记录的结果：步数、失败（不含被拒绝）、被拒绝、非零退出，自动结束的在后面标 idle / expired。
 * 结果筛选按这个分成功和失败（见 overview.ts 的 OUTCOME_FAILED），非零退出不影响
 */
export function runOutcome(c: RunCounts, reason: RunEndReason): string {
  const base = `steps=${c.steps} failed=${c.failed} denied=${c.denied} nonzero=${c.nonzero}`;
  return reason === 'end' ? base : `${base} ${reason}`;
}

/** 解析 runOutcome 写下的结果；不是这个格式返回 null。早先的汇总没有 nonzero，按 0 算（那时非零退出记在 failed 里） */
export function parseRunOutcome(s: unknown): (RunCounts & { reason: RunEndReason }) | null {
  const m = typeof s === 'string' ? s.match(/^steps=(\d+) failed=(\d+) denied=(\d+)(?: nonzero=(\d+))?(?: (idle|expired))?$/) : null;
  if (!m) return null;
  return {
    steps: Number(m[1]),
    failed: Number(m[2]),
    denied: Number(m[3]),
    nonzero: Number(m[4] ?? 0),
    reason: (m[5] as RunEndReason) || 'end',
  };
}

/**
 * 任务结束时记下的时长：主动结束算到这一刻；空闲结束算到最后一步做完；超过总时长的就是总时长
 */
export function runDuration(r: { ts: number }, reason: RunEndReason, now: number, lastEnd: number | null): number {
  if (reason === 'expired') return RUN_MAX_MS;
  if (reason === 'idle') return Math.max(0, (lastEnd ?? r.ts) - r.ts);
  return Math.max(0, now - r.ts);
}

/** 目的：去掉首尾空白，太长截断；空的当没写 */
export function runPurpose(v: string | undefined): string | undefined {
  const s = (v ?? '').replace(/\s+/g, ' ').trim();
  if (!s) return undefined;
  return s.length > RUN_PURPOSE_MAX ? s.slice(0, RUN_PURPOSE_MAX) : s;
}
