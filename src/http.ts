import type { Env, Fail } from './env';
import { type Actor, actorSince } from './auth';
import { badDirectory, validateName } from './policy';
import {
  type AuditStarted,
  audit,
  auditFinish,
  auditStartRow,
  consumeTokenUse,
  finishOverdueRuns,
  finishRun,
  getConn,
  getRunState,
  jumpDependents,
  refreshRunSummary,
  startedExecConns,
  tokenLimitRow,
} from './db';
import { type TokenScope, scopeDenied } from './scope';
import { grantActive } from './oauth';
import {
  RUN_IDLE_MS,
  RUN_MAX_MS,
  RUN_MAX_STEPS,
  parseRunOutcome,
  runDeadline,
  runOverdue,
  runPurpose,
  runRejects,
} from './run';
import type { UploadGrant } from './session';
import { redactCommand } from './redact';
import { JOB_ID_RE, JOB_TIMEOUT_MAX } from './jobbuf';

export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export function failOutcome(f: Fail): string {
  return `error ${f.status}: ${f.error}`;
}

export const TOKEN_USES_EXHAUSTED = 'token 的使用次数已用完';

/** 占次数失败的原因：吊销（或删了）、过期、次数用完 */
async function tokenUseDenied(env: Env, id: string, now: number): Promise<HttpError> {
  const row = await tokenLimitRow(env, id);
  if (!row || row.revoked_at !== null) return new HttpError(401, 'token 无效');
  if (row.expires_at !== null && row.expires_at <= now) return new HttpError(401, 'token 已过期');
  return new HttpError(403, TOKEN_USES_EXHAUSTED);
}

/**
 * 网页签发的 token 每做一次机器操作占一次使用次数，在写审计之前做。
 * 条件 UPDATE 原子地检查「未吊销、没过期、次数没用完」再加一：并发请求不会超额，鉴权之后才吊销或过期的也拦得住。
 * 写不进去就拒绝执行（fail-closed）。被拒的这次照常记一条审计。占了以后操作失败也不退回。
 */
async function chargeTokenUse(
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  e: { action: string; connection?: string; detail?: string; parentId?: number },
): Promise<void> {
  if (actor.oauth) return assertGrantActive(env, ctx, actor, e);
  if (!actor.issued) return;
  const now = Date.now();
  let denied: HttpError;
  try {
    if (await consumeTokenUse(env, actor.issued.id, now)) return;
    denied = await tokenUseDenied(env, actor.issued.id, now);
  } catch (err) {
    console.error('token use charge failed', e.action, (err as Error)?.message);
    throw new HttpError(503, '令牌使用次数写入失败，已拒绝执行');
  }
  ctx.waitUntil(audit(env, { actor: actor.name, ...e, outcome: `error ${denied.status}: ${denied.message}` }));
  throw denied;
}

/**
 * OAuth 授权没有次数，但同样在写审计之前再看一次它还有没有效：鉴权之后才吊销或过期的请求到这里拦下。
 * 读不到状态就拒绝执行（fail-closed）。被拒的这次照常记一条审计
 */
async function assertGrantActive(
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  e: { action: string; connection?: string; detail?: string; parentId?: number },
): Promise<void> {
  let active: boolean;
  try {
    active = await grantActive(env.DB, actor.oauth!.grantId, Date.now());
  } catch (err) {
    console.error('oauth grant check failed', e.action, (err as Error)?.message);
    throw new HttpError(503, 'OAuth 授权状态读取失败，已拒绝执行');
  }
  if (active) return;
  const denied = new HttpError(401, 'token 无效');
  ctx.waitUntil(audit(env, { actor: actor.name, ...e, outcome: `error ${denied.status}: ${denied.message}` }));
  throw denied;
}

/**
 * 鉴权时读到的次数已经用完（只看鉴权结果，不写库）。
 * 给不计次、但会碰机器的接口用：fs/stat、fs/walk。断开缓存连接只释放资源，不拦。
 */
export function usesExhausted(actor: Actor): boolean {
  const i = actor.issued;
  return !!i && i.maxUses !== null && i.useCount >= i.maxUses;
}

/**
 * 非管理身份上传时交给 DO 的登记信息：prepare（先写审计、计次）时登记，分块只认登记过的上传。
 * 不限次的令牌也要登记：否则先用 exec 预埋续传元数据，就能跳过 prepare 的 started 审计直接写文件。
 * 管理身份不受限，不用登记。
 */
export function uploadGrantOf(actor: Actor): UploadGrant | undefined {
  if (actor.admin) return undefined;
  const i = actor.issued;
  if (!i) return { id: `static:${actor.name}`, exhausted: false };
  return { id: i.id, exhausted: i.maxUses !== null && i.useCount >= i.maxUses };
}

/**
 * 先写一行 outcome=started 的审计再执行，写不进去就拒绝执行（fail-closed）；
 * 执行结束后补上结果和耗时。客户端中途断开也至少留下“已开始”的记录。
 * 网页签发的 token 在写审计之前先占一次使用次数（chargeTokenUse）。
 * fn 会拿到刚写下的那条记录（id 和 ts）：exec 把它交给 Durable Object，留存输出时用。
 * outcome 返回 null 表示结果由别处补上（后台命令开起来以后，结束时由 Durable Object 写）
 */
export async function audited<T>(
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  e: { action: string; connection?: string; detail?: string; parentId?: number },
  fn: (started: AuditStarted) => Promise<T>,
  outcome: (r: T) => string | null,
): Promise<T> {
  await chargeTokenUse(env, ctx, actor, e);
  let started: AuditStarted;
  try {
    started = await auditStartRow(env, { actor: actor.name, ...e });
  } catch (err) {
    console.error('audit start failed', e.action, (err as Error)?.message);
    throw new HttpError(503, '审计日志写入失败，已拒绝执行');
  }
  const id = started.id;
  const t0 = Date.now();
  const parentId = e.parentId;
  // 挂在任务下面的步骤：结果出来时任务已经结束了（主动结束，或者这一步跑得比它久）的，把任务的汇总重算一遍
  const finish = (o: string) => {
    const done = auditFinish(env, id, o, Date.now() - t0);
    ctx.waitUntil(parentId === undefined ? done : done.then(() => refreshRunSummary(env, parentId)));
  };
  let r: T;
  try {
    r = await fn(started);
  } catch (err) {
    finish(`error: ${(err as Error)?.message ?? err}`);
    throw err;
  }
  const o = outcome(r);
  if (o !== null) finish(o);
  return r;
}

// ---------- 任务（见 run.ts） ----------

/** 要挂进的任务（run 记录的 id），可选 */
export function runParam(v: unknown): number | undefined {
  return optInt(v, 'run', 1, Number.MAX_SAFE_INTEGER);
}

/**
 * 这一步要挂进任务时先核对任务：不是这个身份开的、换了机器、已经结束或超时、步数满了都拒绝，
 * 记一条失败审计，不会悄悄改成单独执行。在占次数、写 started 之前做：挂不进去的不碰机器，也不扣次数。
 * 返回任务 id（没带任务时返回 undefined）
 */
export async function runParent(
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  run: number | undefined,
  e: { action: string; connection: string; detail?: string },
): Promise<number | undefined> {
  if (run === undefined) return undefined;
  const now = Date.now();
  const state = await getRunState(env, run);
  const bad = runRejects(state, actor.name, e.connection, now, actorSince(actor));
  if (!bad) return run;
  // 过了自动结束时间还没收尾的，顺手写上汇总
  if (state && state.action === 'run' && runOverdue(state, now)) {
    ctx.waitUntil(finishRun(env, state, runDeadline(state).reason, now).catch((err) => console.error('run finish failed', run, (err as Error)?.message)));
  }
  ctx.waitUntil(audit(env, { actor: actor.name, ...e, outcome: `error ${bad.status}: ${bad.error}` }));
  throw new HttpError(bad.status, bad.error);
}

/**
 * 开一个任务：只写一条 run 记录（outcome=started，detail 是目的），不碰机器，不占次数。
 * 机器要在令牌范围里、存在，次数没用完。同一个身份在这台机器上开过、已经过了自动结束时间的任务先收尾
 */
export async function openRun(
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  connection: string,
  purpose: string | undefined,
): Promise<{ run: number; idleTimeoutMs: number; maxDurationMs: number; maxSteps: number }> {
  // 目的是调用方随手写的一句话，和命令一样先打码再记
  const e = { action: 'run', connection, detail: runPurpose(purpose === undefined ? undefined : redactCommand(purpose)) };
  const reject = (status: number, error: string) => {
    ctx.waitUntil(audit(env, { actor: actor.name, ...e, outcome: `error ${status}: ${error}` }));
    return new HttpError(status, error);
  };
  const denied = scopeDenied(actor.scope, connection);
  if (denied) throw reject(403, denied);
  if (usesExhausted(actor)) throw reject(403, TOKEN_USES_EXHAUSTED);
  if (!(await getConn(env, connection))) throw reject(404, `连接不存在: ${connection}`);
  const now = Date.now();
  await finishOverdueRuns(env, now, { actor: actor.name, connection }).catch((err) =>
    console.error('run sweep failed', connection, (err as Error)?.message),
  );
  let id: number;
  try {
    id = (await auditStartRow(env, { actor: actor.name, ...e })).id;
  } catch (err) {
    console.error('audit start failed', 'run', (err as Error)?.message);
    throw new HttpError(503, '审计日志写入失败，已拒绝开任务');
  }
  return { run: id, idleTimeoutMs: RUN_IDLE_MS, maxDurationMs: RUN_MAX_MS, maxSteps: RUN_MAX_STEPS };
}

/**
 * 结束任务：按子记录写上步数、失败、被拒绝、非零退出和时长。只能结束自己开的；已经结束的原样返回汇总。
 * failed 只数网关层面的失败；命令跑完但退出码不是 0 的数在 nonZeroExit 里
 * 过了自动结束时间才来结束的，按到期原因记（idle / expired）
 */
export async function endRun(
  env: Env,
  actor: Actor,
  id: number,
): Promise<{
  run: number;
  steps: number;
  failed: number;
  denied: number;
  nonZeroExit: number;
  reason: string;
  durationMs: number | null;
}> {
  const state = await getRunState(env, id);
  const since = actorSince(actor);
  if (!state || state.action !== 'run' || state.actor !== actor.name || (since !== undefined && state.ts < since)) {
    throw new HttpError(404, '任务不存在，或者不是这个身份开的');
  }
  if (state.outcome === 'started') {
    const now = Date.now();
    await finishRun(env, state, runOverdue(state, now) ? runDeadline(state).reason : 'end', now);
  }
  const row = await env.DB.prepare('SELECT outcome, duration_ms FROM audit WHERE id = ?')
    .bind(id)
    .first<{ outcome: string | null; duration_ms: number | null }>();
  const sum = parseRunOutcome(row?.outcome);
  // 开任务时就被拒绝的那条记录也是 action=run，结果是 error …：它不是一个开起来过的任务
  if (!sum && state.outcome !== 'started') throw new HttpError(404, '任务不存在，或者不是这个身份开的');
  if (!sum) throw new HttpError(500, '任务的结果写不进去');
  return {
    run: id,
    steps: sum.steps,
    failed: sum.failed,
    denied: sum.denied,
    nonZeroExit: sum.nonzero,
    reason: sum.reason,
    durationMs: row?.duration_ms ?? null,
  };
}

export function fileIdParam(v: unknown): string {
  if (typeof v !== 'string' || !/^[A-Za-z0-9_-]{16,128}$/.test(v)) {
    throw new HttpError(400, 'fileId 必须是 16-128 位的字母、数字、_ 或 -');
  }
  return v;
}

export function stubFor(env: Env, name: string) {
  return env.SESSIONS.get(env.SESSIONS.idFromName(name));
}

/** 传给 Durable Object 的 token 范围：只来自鉴权结果，null 表示不受限 */
export function scopeOf(actor: Actor): TokenScope | null {
  return actor.scope ?? null;
}

export function failResponse(f: Fail): Response {
  const { ok: _ok, status, ...rest } = f;
  return Response.json(rest, { status });
}

export async function readJson(req: Request, max = 2 * 1024 * 1024): Promise<Record<string, unknown>> {
  const len = Number(req.headers.get('content-length') || 0);
  if (len > max) throw new HttpError(413, '请求体过大');
  const text = await req.text();
  if (text.length > max) throw new HttpError(413, '请求体过大');
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    throw new HttpError(400, '请求体必须是 JSON');
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, '请求体必须是 JSON 对象');
  return v as Record<string, unknown>;
}

export function connParam(v: unknown): string {
  const err = validateName(v);
  if (err) throw new HttpError(400, err);
  return v as string;
}

/** 后台命令的 id（POST /v1/jobs 返回的） */
export function jobParam(v: unknown): string {
  if (typeof v !== 'string' || !JOB_ID_RE.test(v)) throw new HttpError(400, 'job 必须是开后台命令时返回的 id');
  return v;
}

export function strParam(v: unknown, field: string): string {
  if (typeof v !== 'string' || !v) throw new HttpError(400, `${field} 必须是非空字符串`);
  return v;
}

export function optStr(v: unknown, field: string): string | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  return strParam(v, field);
}

/** 远端工作目录：不能有换行等控制字符（见 policy.ts 的 badDirectory） */
export function dirParam(v: unknown, field = 'directory'): string | undefined {
  const s = optStr(v, field);
  if (s !== undefined && (badDirectory(s) || s.length > 4096)) throw new HttpError(400, `${field} 不能包含换行等控制字符，最长 4096 个字符`);
  return s;
}

export function pathParam(v: unknown, field = 'path'): string {
  const s = strParam(v, field);
  if (s.includes('\0') || s.length > 4096) throw new HttpError(400, `${field} 非法`);
  return s;
}

export function intParam(v: unknown, field: string, min: number, max: number): number {
  const n = typeof v === 'string' && v.trim() !== '' ? Number(v) : v;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < min || n > max) {
    throw new HttpError(400, `${field} 必须是 ${min}-${max} 之间的整数`);
  }
  return n;
}

export function optInt(v: unknown, field: string, min: number, max: number): number | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  return intParam(v, field, min, max);
}

/** 断开这台机器和经它当跳板的机器的缓存连接、终端（它的目标、凭据或路线变了之后调用） */
export async function closeConnAndDependents(env: Env, name: string): Promise<void> {
  const affected = [name, ...(await jumpDependents(env, name))];
  await Promise.all(affected.map((n) => stubFor(env, n).closeSession({ shells: true })));
}

/**
 * 令牌被吊销或改了范围：它开的后台命令（最长能跑 4 小时）不再接着跑。
 * 从审计里找它还停在 started 的命令在哪些机器上，让那几台停掉它开的。
 * 尽力而为，不抛错：吊销已经生效，没停成的由调用方写进审计。failed 是没通知到的机器数（查不出有哪些机器时算 1）
 */
export async function revokeTokenJobs(env: Env, tokenName: string): Promise<{ stopped: number; failed: number }> {
  let names: string[];
  try {
    names = await startedExecConns(env, tokenName, Date.now() - JOB_TIMEOUT_MAX - 10 * 60_000);
  } catch (err) {
    console.error('revoke token jobs: lookup failed', (err as Error)?.message);
    return { stopped: 0, failed: 1 };
  }
  const results = await Promise.allSettled(names.map((n) => stubFor(env, n).revokeJobs({ token: tokenName })));
  let stopped = 0;
  let failed = 0;
  for (const r of results) {
    if (r.status === 'fulfilled') stopped += r.value.stopped;
    else failed++;
  }
  return { stopped, failed };
}

/** 吊销、改范围的审计详情：停掉了后台命令、或者没停成的，在后面写明 */
export function withJobsNote(detail: string, jobs: { stopped: number; failed: number }): string {
  if (jobs.failed) return `${detail}，有 ${jobs.failed} 台机器上的后台命令没停成`;
  return jobs.stopped ? `${detail}，停掉后台命令 ${jobs.stopped} 条` : detail;
}

export function optPrivilege(v: unknown): 'sudo' | 'su' | undefined {
  if (v === undefined || v === null) return undefined;
  if (v !== 'sudo' && v !== 'su') throw new HttpError(400, 'privilege 只能是 "sudo" 或 "su"');
  return v;
}

/**
 * exec 审计的内容：命令打码，前面带目录；提权时带上按当前机器设置的目标用户，如 `[sudo→root]`。
 * 目标用户在 Worker 里查一次 D1（只在提权时），审计在执行前写，不能等 DO 返回
 */
export async function execAuditDetail(
  env: Env,
  p: { connection: string; command: string; directory?: string; privilege?: 'sudo' | 'su' },
): Promise<string> {
  let prefix = '';
  if (p.privilege) {
    const row = await env.DB.prepare('SELECT sudo_user, su_user FROM connections WHERE name = ?')
      .bind(p.connection)
      .first<{ sudo_user: string | null; su_user: string | null }>();
    const user = row ? ((p.privilege === 'sudo' ? row.sudo_user : row.su_user) ?? 'root') : '?';
    prefix = `[${p.privilege}→${user}] `;
  }
  return prefix + redactCommand((p.directory ? `[cd ${p.directory}] ` : '') + p.command);
}

export function optBool(v: unknown, field: string): boolean | undefined {
  if (v === undefined || v === null) return undefined;
  if (v === 'true' || v === '1') return true;
  if (v === 'false' || v === '0') return false;
  if (typeof v !== 'boolean') throw new HttpError(400, `${field} 必须是布尔值`);
  return v;
}
