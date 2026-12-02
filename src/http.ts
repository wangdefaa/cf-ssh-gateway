import type { Env, Fail } from './env';
import type { Actor } from './auth';
import { validateName } from './policy';
import { type AuditStarted, audit, auditFinish, auditStartRow, consumeTokenUse, jumpDependents, tokenLimitRow } from './db';
import type { TokenScope } from './scope';
import type { UploadGrant } from './session';
import { redactCommand } from './redact';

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
  e: { action: string; connection?: string; detail?: string },
): Promise<void> {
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
 */
export async function audited<T>(
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  e: { action: string; connection?: string; detail?: string },
  fn: (started: AuditStarted) => Promise<T>,
  outcome: (r: T) => string,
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
  let r: T;
  try {
    r = await fn(started);
  } catch (err) {
    ctx.waitUntil(auditFinish(env, id, `error: ${(err as Error)?.message ?? err}`, Date.now() - t0));
    throw err;
  }
  ctx.waitUntil(auditFinish(env, id, outcome(r), Date.now() - t0));
  return r;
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

export function strParam(v: unknown, field: string): string {
  if (typeof v !== 'string' || !v) throw new HttpError(400, `${field} 必须是非空字符串`);
  return v;
}

export function optStr(v: unknown, field: string): string | undefined {
  if (v === undefined || v === null || v === '') return undefined;
  return strParam(v, field);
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
