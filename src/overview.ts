// 总览页的纯逻辑：时间窗口、格子对齐、身份归并、结果分类和 SQL 构造。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** 结果筛选：成功 / 失败 / 进行中。分法见 docs/web-ui-api.md 的审计一节 */
export type AuditOutcomeFilter = 'success' | 'failure' | 'running';

/**
 * 失败：以 error 开头（被拒绝、连接或认证失败、网关报错）、timeout、abnormal、stopped（后台命令被停掉）、missing（要删的东西不存在），
 * 终端命令审计没写进去（cmd-audit-failed），结束的任务里有失败或被拒绝的步骤（见 run.ts）。
 * 命令跑完拿到的退出码不管是几都不算失败（grep 没匹配是 1，终端 Ctrl-C 退出是 130），列表里只是中性的 exit N。
 * 进行中：started（还没结束，或者网关中途出错没补上结果）。其余都是成功。
 */
export const OUTCOME_FAILED = `(outcome LIKE 'error%' OR outcome IN ('timeout', 'abnormal', 'stopped', 'missing')
  OR outcome LIKE '% cmd-audit-failed'
  OR (action = 'run' AND (outcome GLOB '* failed=[1-9]*' OR outcome GLOB '* denied=[1-9]*')))`;

/** 命令跑完了、退出码不是 0（被信号终止的记成 exit=信号名或 exit=null）：任务汇总里单独数，不算失败 */
export const OUTCOME_NONZERO_EXIT = "(outcome LIKE 'exit=%' AND outcome <> 'exit=0' AND outcome NOT LIKE 'exit=0 %')";

/** 任务最长多久（同 run.ts 的 RUN_MAX_MS，单元测试核对两边一致）：总览按步骤统计时，往前多找这么久开的任务 */
export const RUN_SPAN_MS = 4 * 3_600_000;

export const OUTCOME_SQL: Record<AuditOutcomeFilter, string> = {
  running: "outcome = 'started'",
  failure: OUTCOME_FAILED,
  success: `(outcome IS NOT NULL AND outcome <> 'started' AND NOT ${OUTCOME_FAILED})`,
};

/**
 * 时间范围换算成 id 边界时留的余量。顶层记录都是写入那一刻取 Date.now() 当 ts（auditStart、audit），
 * 所以 ts 和 id 基本同序，只差写入延迟和机器间的时钟误差，远小于这个余量：
 * ts 早于 from - 余量的顶层记录一定比 ts ≥ from 的先写入（id 更小），ts 晚于 to + 余量的一定比 ts ≤ to 的后写入。
 * 用 audit_ts 索引各找一条这样的记录（ORDER BY ts LIMIT 1，O(log n)）当 id 边界，找不到就不设边界。
 * 终端命令子记录是事后补写、ts 往前填的，不能当边界，所以只取顶层记录。
 * 直接往库里补写 ts 很早的顶层记录（比如测试数据）会被边界漏掉。
 */
export const AUDIT_TS_SLACK = 10 * 60_000;

export type OverviewRange = '24h' | '7d' | '30d';

export const HOUR_MS = 3_600_000;
export const DAY_MS = 86_400_000;
/** 令牌「即将到期」的阈值：7 天内 */
export const TOKEN_EXPIRING_SOON_MS = 7 * DAY_MS;

export interface RangeWindow {
  from: number;
  bucketMs: number;
  buckets: number;
}

export interface SqlQuery {
  sql: string;
  binds: unknown[];
}

export interface ActivityRow {
  b: number;
  ok: number;
  fail: number;
  running: number;
}

export interface ActivityBucket {
  t: number;
  ok: number;
  fail: number;
  running: number;
}

export interface OverviewTotals {
  ok: number;
  fail: number;
  running: number;
}

export interface TopMachine {
  name: string;
  count: number;
  fail: number;
}

export interface RawActorRow {
  actor: string;
  count: number;
  fail: number;
}

export interface TopActor {
  name: string;
  count: number;
  fail: number;
}

export interface TopAction {
  action: string;
  count: number;
}

export interface RecentFailure {
  id: number;
  ts: number;
  actor: string;
  action: string;
  connection: string | null;
  outcome: string;
  /** 任务里的步骤：所在任务的 id；顶层记录是 null */
  parent_id: number | null;
}

export interface TokenStats {
  active: number;
  expiringSoon: number;
  nearLimit: number;
  exhausted: number;
  expired: number;
  revoked: number;
}

/** 解析时间范围参数，不认识的值当 '7d' */
export function parseRange(v: string | null | undefined): OverviewRange {
  if (v === '24h' || v === '7d' || v === '30d') return v;
  return '7d';
}

/**
 * 24h 按小时 24 格，7d 按天 7 格，30d 按天 30 格；
 * 格子按 UTC 对齐，最后一格包含 now。
 */
export function rangeWindow(range: OverviewRange, now: number): RangeWindow {
  const bucketMs = range === '24h' ? HOUR_MS : DAY_MS;
  const buckets = range === '24h' ? 24 : range === '30d' ? 30 : 7;
  const last = Math.floor(now / bucketMs) * bucketMs;
  const from = last - (buckets - 1) * bucketMs;
  return { from, bucketMs, buckets };
}

/** 去掉 MCP 后缀 /mcp 和 Access 身份 (邮箱)，归并成基础身份名 */
export function baseActor(actor: string): string {
  let s = actor.length > 4 && actor.endsWith('/mcp') ? actor.slice(0, -4) : actor;
  const paren = s.indexOf('(');
  if (paren > 0 && s.endsWith(')')) s = s.slice(0, paren);
  return s;
}

/** 把 SQL 按格子汇总的结果补成完整的格子数组（空格子补 0） */
export function fillBuckets(rows: readonly ActivityRow[], w: RangeWindow): ActivityBucket[] {
  const out: ActivityBucket[] = Array.from({ length: w.buckets }, (_, i) => ({
    t: w.from + i * w.bucketMs,
    ok: 0,
    fail: 0,
    running: 0,
  }));
  for (const r of rows) {
    const idx = Math.trunc(r.b);
    if (idx < 0 || idx >= w.buckets) continue;
    const cell = out[idx];
    cell.ok += Number(r.ok) || 0;
    cell.fail += Number(r.fail) || 0;
    cell.running += Number(r.running) || 0;
  }
  return out;
}

/** 汇总所有格子的成功、失败、进行中次数 */
export function sumTotals(buckets: readonly ActivityBucket[]): OverviewTotals {
  let ok = 0;
  let fail = 0;
  let running = 0;
  for (const b of buckets) {
    ok += b.ok;
    fail += b.fail;
    running += b.running;
  }
  return { ok, fail, running };
}

/** 把按原始 actor 分组的统计按 baseActor 合并，按次数倒序取前 limit 个 */
export function mergeTopActors(rows: readonly RawActorRow[], limit = 5): TopActor[] {
  const map = new Map<string, TopActor>();
  for (const r of rows) {
    if (!r.actor) continue;
    const name = baseActor(r.actor);
    const count = Number(r.count) || 0;
    const fail = Number(r.fail) || 0;
    const cur = map.get(name);
    if (cur) {
      cur.count += count;
      cur.fail += fail;
    } else {
      map.set(name, { name, count, fail });
    }
  }
  return [...map.values()]
    .sort((a, b) => b.count - a.count || b.fail - a.fail || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .slice(0, limit);
}

// ---------- SQL 构造（仅用标准 SQLite 语法，支持 node:sqlite 和 D1） ----------

function auditWindow(w: RangeWindow, useIdBound = true): { from: string; where: string; binds: unknown[] } {
  const end = w.from + w.buckets * w.bucketMs;
  if (!useIdBound) {
    return {
      from: 'audit',
      where: 'parent_id IS NULL AND ts >= ? AND ts < ?',
      binds: [w.from, end],
    };
  }
  // 走 audit_top 部分索引（只含顶层记录，跳过所有终端命令子记录），再用 audit_ts 查一条早于 from - 余量的顶层记录做 id 下界
  return {
    from: 'audit INDEXED BY audit_top',
    where:
      'parent_id IS NULL AND ts >= ? AND ts < ?' +
      ' AND id > COALESCE((SELECT id FROM audit INDEXED BY audit_ts WHERE ts < ? AND parent_id IS NULL ORDER BY ts DESC LIMIT 1), 0)',
    binds: [w.from, end, w.from - AUDIT_TS_SLACK],
  };
}

export function machinesCountSql(): SqlQuery {
  return { sql: 'SELECT COUNT(*) AS total FROM connections', binds: [] };
}

/** 统计 D1 里的网页签发令牌：有效、7 天内到期、用了 80% 以上但未用完、已用完、已过期、已吊销 */
export function tokenStatsSql(now: number): SqlQuery {
  return {
    sql: `SELECT
      COALESCE(SUM(CASE WHEN revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at > ?)
        AND (max_uses IS NULL OR use_count < max_uses) THEN 1 ELSE 0 END), 0) AS active,
      COALESCE(SUM(CASE WHEN revoked_at IS NULL
        AND expires_at IS NOT NULL AND expires_at > ? AND expires_at <= ?
        AND (max_uses IS NULL OR use_count < max_uses) THEN 1 ELSE 0 END), 0) AS expiringSoon,
      COALESCE(SUM(CASE WHEN revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at > ?)
        AND max_uses IS NOT NULL AND use_count < max_uses
        AND use_count * 5 >= max_uses * 4 THEN 1 ELSE 0 END), 0) AS nearLimit,
      COALESCE(SUM(CASE WHEN revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at > ?)
        AND max_uses IS NOT NULL AND use_count >= max_uses THEN 1 ELSE 0 END), 0) AS exhausted,
      COALESCE(SUM(CASE WHEN revoked_at IS NULL
        AND expires_at IS NOT NULL AND expires_at <= ? THEN 1 ELSE 0 END), 0) AS expired,
      COALESCE(SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END), 0) AS revoked
    FROM api_tokens`,
    binds: [now, now, now + TOKEN_EXPIRING_SOON_MS, now, now, now],
  };
}

/** 窗口内按格子、机器、身份、操作分组的一行统计（windowStatsSql 的结果） */
export interface WindowStatRow {
  b: number;
  connection: string | null;
  actor: string | null;
  action: string | null;
  count: number;
  ok: number;
  fail: number;
  running: number;
}

/**
 * 活动柱状图和三个排行共用一次扫描：按格子、机器、身份、操作分组，再由 summarizeWindow 分别汇总。
 * 总览是登录后的默认页，分四次扫同一个窗口会让 D1 的读取行数翻四倍。
 */
/**
 * 窗口里的操作：顶层记录（任务本身、打开任务详情时自动记的查看除外），加上任务里的步骤——总览数步骤不数任务。
 * 步骤按自己的时间算格子；任务最长 RUN_SPAN_MS，所以往前多找这么久开的任务。终端里敲的命令（shell.cmd）不算
 */
function opsWindow(w: RangeWindow, cols: string, useIdBound: boolean, cond = ''): SqlQuery {
  const end = w.from + w.buckets * w.bucketMs;
  const top = auditWindow(w, useIdBound);
  const and = cond ? ` AND ${cond}` : '';
  // 任务记录走自己的部分索引 audit_run，不再扫一遍顶层记录；步骤走 audit_parent
  return {
    sql: `SELECT ${cols} FROM ${top.from} WHERE ${top.where} AND action <> 'run'${and}
      UNION ALL
      SELECT ${cols} FROM audit WHERE ts >= ? AND ts < ?${and}
        AND parent_id IN (SELECT id FROM audit INDEXED BY audit_run
          WHERE action = 'run' AND parent_id IS NULL AND ts >= ? AND ts < ?)`,
    binds: [...top.binds, w.from, end, w.from - RUN_SPAN_MS, end],
  };
}

export function windowStatsSql(w: RangeWindow, useIdBound = true): SqlQuery {
  const ops = opsWindow(w, 'ts, connection, actor, action, outcome', useIdBound);
  return {
    sql: `SELECT
      CAST((ts - ?) / ? AS INTEGER) AS b,
      connection,
      actor,
      action,
      COUNT(*) AS count,
      SUM(CASE WHEN ${OUTCOME_SQL.success} THEN 1 ELSE 0 END) AS ok,
      SUM(CASE WHEN ${OUTCOME_SQL.failure} THEN 1 ELSE 0 END) AS fail,
      SUM(CASE WHEN ${OUTCOME_SQL.running} THEN 1 ELSE 0 END) AS running
    FROM (${ops.sql})
    GROUP BY b, connection, actor, action`,
    binds: [w.from, w.bucketMs, ...ops.binds],
  };
}

const byText = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** 把 windowStatsSql 的结果汇总成活动格子和前 limit 名的机器、身份、操作（connection、actor、action 为空的不进排行） */
export function summarizeWindow(
  rows: readonly WindowStatRow[],
  w: RangeWindow,
  limit = 5,
): { activity: ActivityBucket[]; topMachines: TopMachine[]; topActors: TopActor[]; topActions: TopAction[] } {
  const machines = new Map<string, TopMachine>();
  const actors = new Map<string, RawActorRow>();
  const actions = new Map<string, TopAction>();
  for (const r of rows) {
    const count = Number(r.count) || 0;
    const fail = Number(r.fail) || 0;
    if (r.connection) {
      const m = machines.get(r.connection) ?? { name: r.connection, count: 0, fail: 0 };
      m.count += count;
      m.fail += fail;
      machines.set(r.connection, m);
    }
    if (r.actor) {
      const a = actors.get(r.actor) ?? { actor: r.actor, count: 0, fail: 0 };
      a.count += count;
      a.fail += fail;
      actors.set(r.actor, a);
    }
    if (r.action) {
      const a = actions.get(r.action) ?? { action: r.action, count: 0 };
      a.count += count;
      actions.set(r.action, a);
    }
  }
  return {
    activity: fillBuckets(rows, w),
    topMachines: [...machines.values()]
      .sort((a, b) => b.count - a.count || b.fail - a.fail || byText(a.name, b.name))
      .slice(0, limit),
    topActors: mergeTopActors([...actors.values()], limit),
    topActions: [...actions.values()].sort((a, b) => b.count - a.count || byText(a.action, b.action)).slice(0, limit),
  };
}

/**
 * 窗口内最近的失败（最多 N 条，不取 detail，outcome 截到 200 字）。任务里失败的步骤也在内，
 * 带上所在任务的 id（parent_id），总览点进去时展开那个任务；顶层记录的 parent_id 是 null
 */
export function recentFailuresSql(w: RangeWindow, limit = 10, useIdBound = true): SqlQuery {
  // 两段各自筛出失败再合并：顶层那段沿 audit_top 从新往旧扫，凑够条数就停
  const ops = opsWindow(
    w,
    "id, ts, actor, action, connection, substr(COALESCE(outcome, ''), 1, 200) AS outcome, parent_id",
    useIdBound,
    OUTCOME_SQL.failure,
  );
  return { sql: `${ops.sql} ORDER BY id DESC LIMIT ?`, binds: [...ops.binds, limit] };
}
