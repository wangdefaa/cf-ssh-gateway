import type { Env } from './env';
import { actorSince, authenticate, checkAccess, type Actor } from './auth';
import {
  ConnConflictError,
  InputError,
  audit,
  auditStart,
  deleteConn,
  finishAuditExport,
  jumpDependents,
  deleteKnownHost,
  getConn,
  getKnownHosts,
  listHostCas,
  saveSysinfo,
  countAudit,
  finishOverdueRuns,
  finishRun,
  getRunState,
  refreshRunSummary,
  listAudit,
  listConns,
  toPublic,
  upsertConn,
  type AuditEntry,
  type AuditFilters,
  type AuditOutcomeFilter,
  type RunListStats,
} from './db';
import { RUN_MAX_MS, runDeadline, runOverdue } from './run';
import { JOB_TIMEOUT_MAX, JOB_WAIT_MAX } from './jobbuf';
import { validateConnInput } from './policy';
import { listNetworks } from './network';
import { filterByScope, scopeDenied } from './scope';
import { isHostKeyType, normalizeFingerprint } from './hostkey';
import { handleMcp } from './mcp';
import { AUTHORIZE_PATH, cleanupOAuth } from './oauth';
import { authorizePage, oauthAdminRoute, oauthPublicRoute } from './oauthroute';
import { adminRoute, testWithSysinfo } from './admin';
import { sysinfoFromColumn } from './sysinfo';
import { hostMatches } from './sshcert';
import { vpcRoute } from './vpcroute';
import { expiredBefore, getActorAliases, runAuditRetention, runExecOutputRetention, runRecordingRetention } from './settings';
import { WEB_HEADER } from './access';
import { hasStoredOutput } from './execout';
import { hasStoredRecording } from './recording';
import { handleShellUpgrade } from './shell';
import { localize, localizeResponse, reqLang, type Lang } from './i18n';
import {
  HttpError,
  audited,
  closeConnAndDependents,
  connParam,
  dirParam,
  endRun,
  failOutcome,
  failResponse,
  fileIdParam,
  intParam,
  execAuditDetail,
  jobParam,
  openRun,
  optBool,
  optPrivilege,
  optInt,
  optStr,
  pathParam,
  readJson,
  runParam,
  runParent,
  scopeOf,
  strParam,
  stubFor,
  TOKEN_USES_EXHAUSTED,
  uploadGrantOf,
  usesExhausted,
} from './http';
import { VERSION } from './version';

export { SshSession } from './session';
export { AuditArchiver } from './archiver';

const MAX_FILE = Number.MAX_SAFE_INTEGER;
const MAX_TTL = 3_600_000;

/**
 * 每个按机器名操作的接口都带的参数。scope（token 的使用范围）只取自鉴权结果 actor，
 * 不读请求内容 b，调用方伪造不了；范围和命令名单的检查在 Durable Object 里做。
 */
function common(b: Record<string, unknown>, actor: Actor) {
  return {
    connection: connParam(b.connection),
    noCache: optBool(b.noCache, 'noCache'),
    cacheTtl: optInt(b.cacheTtl, 'cacheTtl', 1, MAX_TTL),
    scope: scopeOf(actor),
  };
}

function queryObj(url: URL): Record<string, unknown> {
  return Object.fromEntries(url.searchParams.entries());
}

function connAuditDetail(input: {
  username: string;
  host: string;
  port: number;
  jumpHosts: string[];
  network: string | null;
  privilegeEnabled: boolean;
  password?: string;
  privateKey?: string;
  keyId?: string;
  keyCert?: boolean;
}): string {
  const addr = `${input.username}@${input.host}:${input.port}`;
  const via = input.jumpHosts.length ? input.jumpHosts.join(' → ') : '';
  let base: string;
  if (input.network && input.privilegeEnabled) base = `${addr}，经网络 ${input.network}，允许提权`;
  else if (input.network) base = `${addr}，经网络 ${input.network}`;
  else if (via && input.privilegeEnabled) base = `${addr}，经 ${via}，允许提权`;
  else if (via) base = `${addr}，经 ${via}`;
  else if (input.privilegeEnabled) base = `${addr}，允许提权`;
  else base = addr;
  if (input.password || input.privateKey) return `${base}（凭据已更新）`;
  if (input.keyId && input.keyCert) return `${base}（用密钥库密钥 ${input.keyId} 签发短期证书登录）`;
  if (input.keyId) return `${base}（使用密钥库密钥 ${input.keyId}）`;
  return base;
}

/**
 * 审计 detail 是网关自己写的说明才翻译：机器、密钥、令牌、OAuth 授权、设置、审计、VPC 网络绑定、测试连接、探测、终端、登记指纹
 * （登记指纹的 detail 只有公钥类型、地址和指纹，都校验过）。
 * 命令、路径这类用户内容（exec、read-file、write-file、upload、download、mkdirp、walk、shell.cmd 等）原样返回：
 * 翻译模板会改写里面的中文标点，英文界面不能改用户的命令。新加的动作默认不翻译。
 */
const GATEWAY_DETAIL_PREFIXES = ['conn.', 'key.', 'token.', 'oauth.', 'settings.', 'audit.', 'known-hosts.', 'host-ca.', 'vpc.'];
const GATEWAY_DETAIL_ACTIONS = new Set([
  'shell',
  'test',
  'probe',
  'trust-host',
  'session.close',
  'exec.output.prune',
  'exec.output.purge',
  'recording.prune',
]);

function gatewayDetail(action: unknown): boolean {
  if (typeof action !== 'string') return false;
  return GATEWAY_DETAIL_ACTIONS.has(action) || GATEWAY_DETAIL_PREFIXES.some((p) => action.startsWith(p));
}

function localizeAuditRows(rows: unknown[], lang: Lang, isChildQuery: boolean): unknown[] {
  if (lang !== 'en') return rows;
  return rows.map((raw) => {
    const r = raw as Record<string, unknown>;
    const out: Record<string, unknown> = { ...r };
    if (typeof out.outcome === 'string') out.outcome = localize(out.outcome, lang);
    if (!isChildQuery && gatewayDetail(out.action) && typeof out.detail === 'string') {
      out.detail = localize(out.detail, lang);
    }
    if (Array.isArray(out.commands)) {
      out.commands = out.commands.map((cmdRaw) => {
        const c = cmdRaw as Record<string, unknown>;
        return typeof c.outcome === 'string' ? { ...c, outcome: localize(c.outcome, lang) } : c;
      });
    }
    return out;
  });
}

/**
 * exec 记录的 exec_output 是 saved / truncated、但输出已经被定时清理删掉的，列表里改成 expired；
 * 终端记录的 recording（saved / truncated / recording）同理。
 * 清理只记一个时间点（早于它的都删了），不逐行改库：这一页里有带输出或录像的记录时才多读一次设置。
 */
async function markExpiredOutputs(env: Env, rows: unknown[]): Promise<void> {
  type Row = { ts?: unknown; action?: unknown; exec_output?: unknown; recording?: unknown; commands?: unknown };
  const top = rows as Row[];
  // 任务里的命令带着自己的输出标记（终端会话的子记录没有）
  const steps = top.flatMap((r) => (r.action === 'run' && Array.isArray(r.commands) ? (r.commands as Row[]) : []));
  const list = [...top, ...steps];
  const outputs = list.filter((r) => hasStoredOutput(r.exec_output));
  const recordings = list.filter((r) => hasStoredRecording(r.recording));
  if (!outputs.length && !recordings.length) return;
  const before = await expiredBefore(env);
  for (const r of outputs) if (typeof r.ts === 'number' && r.ts < before.execOutput) r.exec_output = 'expired';
  for (const r of recordings) if (typeof r.ts === 'number' && r.ts < before.recording) r.recording = 'expired';
}

/**
 * 列表里还在进行、但已经过了自动结束时间的任务：写上汇总，这一页直接显示结束后的样子。
 * 定时任务每天只跑一次，平时靠这里和开新任务时收尾
 */
async function finishListedRuns(env: Env, rows: unknown[]): Promise<void> {
  const now = Date.now();
  for (const r of rows as { id: number; ts: number; action?: unknown; outcome: string | null; run?: RunListStats }[]) {
    if (r.action !== 'run' || !r.run) continue;
    const state = { ts: r.ts, last_ts: r.run.last_ts, busy: r.run.busy, outcome: r.outcome };
    if (!runOverdue(state, now)) continue;
    await finishRun(env, r, runDeadline(state).reason, now);
    const row = await env.DB.prepare('SELECT outcome, duration_ms FROM audit WHERE id = ?')
      .bind(r.id)
      .first<{ outcome: string | null; duration_ms: number | null }>();
    if (row) Object.assign(r, row);
  }
}

/** recording 字段只在终端记录有录像标记时出现，其余的行不带这个字段 */
function dropEmptyRecording(rows: unknown[]): void {
  for (const r of rows as { action?: unknown; recording?: unknown }[]) {
    if (r.action !== 'shell' || typeof r.recording !== 'string' || !r.recording) delete r.recording;
  }
}

const AUDIT_OUTCOMES: AuditOutcomeFilter[] = ['success', 'failure', 'running'];

/** 审计列表和导出共用的筛选参数（查询串或请求体） */
function auditFilters(src: Record<string, unknown>): AuditFilters {
  const q = optStr(src.q, 'q');
  if (q !== undefined && q.length > 200) throw new HttpError(400, 'q 最长 200 个字符');
  const actor = optStr(src.actor, 'actor');
  if (actor !== undefined && actor.length > 256) throw new HttpError(400, 'actor 最长 256 个字符');
  const action = optStr(src.action, 'action');
  if (action !== undefined && !/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}$/.test(action)) {
    throw new HttpError(400, 'action 只能由字母、数字和 . _ - 组成，最长 64 个字符');
  }
  const from = optInt(src.from, 'from', 0, Number.MAX_SAFE_INTEGER);
  const to = optInt(src.to, 'to', 0, Number.MAX_SAFE_INTEGER);
  if (from !== undefined && to !== undefined && from > to) throw new HttpError(400, 'from 不能晚于 to');
  const outcome = optStr(src.outcome, 'outcome');
  if (outcome !== undefined && !AUDIT_OUTCOMES.includes(outcome as AuditOutcomeFilter)) {
    throw new HttpError(400, 'outcome 只能是 success、failure 或 running');
  }
  const connection = optStr(src.connection, 'connection');
  return { connection, q, actor, action, from, to, outcome: outcome as AuditOutcomeFilter | undefined };
}

/** 导出记录的 detail：格式和筛选条件，不含中文（不用翻译，原样就是筛选参数） */
function exportDetail(format: string, f: AuditFilters): string {
  const iso = (ms: number) => new Date(ms).toISOString();
  const parts = [format];
  if (f.q !== undefined) parts.push(`q=${JSON.stringify(f.q)}`);
  if (f.connection) parts.push(`connection=${JSON.stringify(f.connection)}`);
  if (f.actor !== undefined) parts.push(`actor=${JSON.stringify(f.actor)}`);
  if (f.action !== undefined) parts.push(`action=${JSON.stringify(f.action)}`);
  if (f.from !== undefined) parts.push(`from=${iso(f.from)}`);
  if (f.to !== undefined) parts.push(`to=${iso(f.to)}`);
  if (f.outcome !== undefined) parts.push(`outcome=${f.outcome}`);
  return parts.join(' ');
}

const EXPORT_STATUSES = ['done', 'truncated', 'cancelled', 'failed'] as const;

function keyTypeParam(v: unknown): string | undefined {
  const t = optStr(v, 'keyType');
  if (t !== undefined && !isHostKeyType(t)) throw new HttpError(400, `不支持的公钥类型: ${t}`);
  return t;
}

async function route(req: Request, env: Env, ctx: ExecutionContext, actor: Actor, url: URL): Promise<Response> {
  const key = `${req.method} ${url.pathname}`;
  const log = (e: Omit<AuditEntry, 'actor'>) => ctx.waitUntil(audit(env, { actor: actor.name, ...e }));

  switch (key) {
    case 'GET /v1/version':
      return Response.json({ version: VERSION });

    case 'GET /v1/whoami': {
      const me: Record<string, unknown> = { name: actor.name, admin: actor.admin, sso: actor.sso === true, version: VERSION };
      // 网页签发的令牌带上有效期和次数，次数用完时调用方能看到原因
      if (actor.issued) {
        me.expiresAt = actor.issued.expiresAt;
        me.maxUses = actor.issued.maxUses;
        me.useCount = actor.issued.useCount;
      }
      // 管理网页要按用户名映射显示身份：只给网页发来的管理身份，命令行的 whoami 不变。读不出来不影响登录
      if (actor.admin && req.headers.get(WEB_HEADER) === '1') {
        me.actorAliases = await getActorAliases(env).catch(() => []);
      }
      return Response.json(me);
    }

    case 'GET /v1/connections': {
      const list = await listConns(env, url.searchParams.get('group'), url.searchParams.get('tag'));
      // token 限定了机器时，范围外的不出现在列表里
      return Response.json(filterByScope(actor.scope, list));
    }

    case 'POST /v1/exec': {
      const b = await readJson(req);
      const p = {
        ...common(b, actor),
        command: strParam(b.command, 'command'),
        directory: dirParam(b.directory),
        timeoutMs: optInt(b.timeoutMs, 'timeoutMs', 1, MAX_TTL),
        pty: optBool(b.pty, 'pty'),
        privilege: optPrivilege(b.privilege),
      };
      const e = { action: 'exec', connection: p.connection, detail: await execAuditDetail(env, p) };
      const parentId = await runParent(env, ctx, actor, runParam(b.run), e);
      const r = await audited(
        env,
        ctx,
        actor,
        { ...e, parentId },
        // 带上刚写下的审计记录：设置里开了输出留存时，Durable Object 在命令结束后把输出存进 R2
        async (started) => await stubFor(env, p.connection).exec({ ...p, audit: started }),
        (r) => (r.ok ? (r.timedOut ? 'timeout' : r.abnormal ? 'abnormal' : `exit=${r.exitCode}`) : failOutcome(r)),
      );
      return r.ok ? Response.json(r) : failResponse(r);
    }

    // 后台命令：开起来就返回 id，之后按偏移取输出、停掉（见 SshSession.startJob）
    case 'POST /v1/jobs': {
      const b = await readJson(req);
      const p = {
        ...common(b, actor),
        command: strParam(b.command, 'command'),
        directory: dirParam(b.directory),
        timeoutMs: optInt(b.timeoutMs, 'timeoutMs', 1, JOB_TIMEOUT_MAX),
        pty: optBool(b.pty, 'pty'),
        privilege: optPrivilege(b.privilege),
      };
      const e = { action: 'exec', connection: p.connection, detail: await execAuditDetail(env, p) };
      const parentId = await runParent(env, ctx, actor, runParam(b.run), e);
      const r = await audited(
        env,
        ctx,
        actor,
        { ...e, parentId },
        async (started) => await stubFor(env, p.connection).startJob({ ...p, owner: actor.name, audit: started }),
        // 开起来了的，结果等命令结束时由 Durable Object 补上
        (r) => (r.ok ? null : failOutcome(r)),
      );
      return r.ok ? Response.json(r, { status: 201 }) : failResponse(r);
    }

    case 'POST /v1/jobs/poll': {
      const b = await readJson(req, 4 * 1024);
      const p = {
        connection: connParam(b.connection),
        scope: scopeOf(actor),
        owner: actor.name,
        ownerSince: actorSince(actor),
        job: jobParam(b.job),
        stdoutOffset: optInt(b.stdoutOffset, 'stdoutOffset', 0, Number.MAX_SAFE_INTEGER) ?? 0,
        stderrOffset: optInt(b.stderrOffset, 'stderrOffset', 0, Number.MAX_SAFE_INTEGER) ?? 0,
        waitMs: optInt(b.waitMs, 'waitMs', 0, JOB_WAIT_MAX) ?? 0,
      };
      const r = await stubFor(env, p.connection).pollJob(p);
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'POST /v1/jobs/stop': {
      const b = await readJson(req, 4 * 1024);
      const p = {
        connection: connParam(b.connection),
        scope: scopeOf(actor),
        owner: actor.name,
        ownerSince: actorSince(actor),
        job: jobParam(b.job),
      };
      const r = await stubFor(env, p.connection).stopJob(p);
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'POST /v1/trust-host': {
      const b = await readJson(req);
      const fp = normalizeFingerprint(strParam(b.fingerprint, 'fingerprint'));
      if (!fp) throw new HttpError(400, 'fingerprint 必须是完整的 SHA256:... 指纹');
      const p = { ...common(b, actor), fingerprint: fp, keyType: keyTypeParam(b.keyType), by: actor.name, admin: actor.admin };
      const r = await audited(
        env,
        ctx,
        actor,
        { action: 'trust-host', connection: p.connection, detail: `${p.keyType ?? ''} ${fp}`.trim() },
        async () => await stubFor(env, p.connection).trustHost(p),
        (r) => (r.ok ? r.result : failOutcome(r)),
      );
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'POST /v1/upload/prepare': {
      const b = await readJson(req);
      const p = {
        ...common(b, actor),
        path: pathParam(b.path),
        size: intParam(b.size, 'size', 0, MAX_FILE),
        mtime: intParam(b.mtime, 'mtime', 0, MAX_FILE),
        fileId: fileIdParam(b.fileId),
        grant: uploadGrantOf(actor),
      };
      const e = { action: 'upload.prepare', connection: p.connection, detail: `${p.path} (${p.size} bytes)` };
      const parentId = await runParent(env, ctx, actor, runParam(b.run), e);
      const r = await audited(
        env,
        ctx,
        actor,
        { ...e, parentId },
        async () => await stubFor(env, p.connection).uploadPrepare(p),
        (r) => (r.ok ? `offset=${r.offset}` : failOutcome(r)),
      );
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'PUT /v1/upload': {
      const q = queryObj(url);
      const p = {
        ...common(q, actor),
        path: pathParam(q.path),
        size: intParam(q.size, 'size', 0, MAX_FILE),
        mtime: intParam(q.mtime, 'mtime', 0, MAX_FILE),
        fileId: fileIdParam(q.fileId),
        offset: intParam(q.offset, 'offset', 0, MAX_FILE),
        final: optBool(q.final, 'final') ?? false,
        // 分块不计次，只认这个令牌 prepare 过的上传（限次令牌才需要）
        grant: uploadGrantOf(actor),
      };
      const len = Number(req.headers.get('content-length') || 0);
      if (len > p.size - p.offset) throw new HttpError(400, '分块大小超过文件剩余长度');
      // 参数在动远端之前解析完：最后一块写完、文件已经替换了才报参数错，这次上传就没有完成记录了
      const run = runParam(q.run);
      const t0 = Date.now();
      const r = await stubFor(env, p.connection).uploadChunk(p, req.body);
      // prepare 已记录意图；这里只记录完成和失败。分块不再核对任务的空闲时限（大文件可能传得比它久），
      // 是同一个身份在这台机器上开的、还没过最长时间的任务就挂上，不是就记成单独的一条（读不到任务也一样）
      if (!r.ok || p.final) {
        const st = run === undefined ? null : await getRunState(env, run).catch(() => null);
        const since = actorSince(actor);
        const parentId =
          st &&
          st.action === 'run' &&
          st.actor === actor.name &&
          st.connection === p.connection &&
          (since === undefined || st.ts >= since) &&
          t0 < st.ts + RUN_MAX_MS
            ? st.id
            : undefined;
        const row = audit(env, {
          actor: actor.name,
          action: 'upload',
          connection: p.connection,
          detail: `${p.path} (${p.size} bytes, chunk@${p.offset})`,
          outcome: r.ok ? 'ok' : failOutcome(r),
          durationMs: Date.now() - t0,
          parentId,
        });
        // 任务已经结束了才传完（或才失败）的，把任务的汇总重算一遍
        ctx.waitUntil(parentId === undefined ? row : row.then(() => refreshRunSummary(env, parentId)));
      }
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'GET /v1/download': {
      const q = queryObj(url);
      const p = { ...common(q, actor), path: pathParam(q.path), offset: optInt(q.offset, 'offset', 0, MAX_FILE) ?? 0 };
      const e = { action: 'download', connection: p.connection, detail: p.offset ? `${p.path} (from ${p.offset})` : p.path };
      const parentId = await runParent(env, ctx, actor, runParam(q.run), e);
      const r = await audited(
        env,
        ctx,
        actor,
        { ...e, parentId },
        async () => await stubFor(env, p.connection).download(p),
        (r) => (r.ok ? `started size=${r.size}` : failOutcome(r)),
      );
      if (!r.ok) return failResponse(r);
      const { readable, writable } = new FixedLengthStream(r.size - p.offset);
      ctx.waitUntil(r.body.pipeTo(writable).catch(() => {}));
      return new Response(readable, {
        headers: {
          'content-type': 'application/octet-stream',
          'x-file-size': String(r.size),
          'x-file-mtime': String(r.mtime),
          'x-offset': String(p.offset),
        },
      });
    }

    case 'POST /v1/fs/stat': {
      const b = await readJson(req);
      const p = { ...common(b, actor), path: pathParam(b.path) };
      // 不计次，但次数用完以后不再碰机器
      if (usesExhausted(actor)) throw new HttpError(403, TOKEN_USES_EXHAUSTED);
      const r = await stubFor(env, p.connection).fsStat(p);
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'POST /v1/fs/mkdirp': {
      const b = await readJson(req);
      const p = { ...common(b, actor), path: pathParam(b.path) };
      const e = { action: 'mkdirp', connection: p.connection, detail: p.path };
      const parentId = await runParent(env, ctx, actor, runParam(b.run), e);
      const r = await audited(
        env,
        ctx,
        actor,
        { ...e, parentId },
        async () => await stubFor(env, p.connection).fsMkdirp(p),
        (r) => (r.ok ? 'ok' : failOutcome(r)),
      );
      return r.ok ? Response.json(r) : failResponse(r);
    }

    case 'POST /v1/fs/walk': {
      const b = await readJson(req);
      const p = { ...common(b, actor), path: pathParam(b.path) };
      const e = { action: 'walk', connection: p.connection, detail: p.path };
      const parentId = await runParent(env, ctx, actor, runParam(b.run), e);
      if (usesExhausted(actor)) {
        log({ ...e, parentId, outcome: `error 403: ${TOKEN_USES_EXHAUSTED}` });
        throw new HttpError(403, TOKEN_USES_EXHAUSTED);
      }
      const r = await stubFor(env, p.connection).fsWalk(p);
      log({ ...e, parentId, outcome: r.ok ? `files=${r.files.length}` : failOutcome(r) });
      return r.ok ? Response.json(r) : failResponse(r);
    }

    // 任务：同一台机器上的多步操作挂在一条记录下面（见 run.ts）
    case 'POST /v1/runs': {
      const b = await readJson(req, 16 * 1024);
      const r = await openRun(env, ctx, actor, connParam(b.connection), optStr(b.purpose, 'purpose'));
      return Response.json(r, { status: 201 });
    }

    case 'POST /v1/runs/end': {
      const b = await readJson(req, 4 * 1024);
      return Response.json(await endRun(env, actor, intParam(b.run, 'run', 1, Number.MAX_SAFE_INTEGER)));
    }

    case 'POST /v1/session/close': {
      const b = await readJson(req);
      // jobs：连同在跑的后台命令一起停掉再断开。别人开的命令也会停，所以只给管理身份，而且要指明机器
      const force = optBool(b.jobs, 'jobs') ?? false;
      if (force && !actor.admin) {
        const denied = '停掉后台命令需要管理 token';
        log({ action: 'session.close', connection: b.connection ? connParam(b.connection) : undefined, outcome: `error 403: ${denied}` });
        throw new HttpError(403, denied);
      }
      if (force && !b.connection) throw new HttpError(400, 'jobs 要和 connection 一起用');
      let names: string[];
      if (b.connection) {
        const name = connParam(b.connection);
        const denied = scopeDenied(actor.scope, name);
        if (denied) {
          log({ action: 'session.close', connection: name, outcome: `error 403: ${denied}` });
          throw new HttpError(403, denied);
        }
        names = [name];
      } else {
        // 没指定机器时断开全部；限定了机器的 token 只断开自己范围内的
        names = filterByScope(actor.scope, await listConns(env)).map((c) => c.name);
      }
      const results = await Promise.all(names.map((n) => stubFor(env, n).closeSession(force ? { jobs: true } : {})));
      const closed = names.filter((_, i) => results[i].closed);
      // 有后台命令在跑、所以没断开的机器
      const busy = names.filter((_, i) => results[i].busy > 0);
      const stopped = results.reduce((n, r) => n + r.stopped, 0);
      log({
        action: 'session.close',
        connection: b.connection ? names[0] : undefined,
        outcome: stopped ? `closed=${closed.length} stopped=${stopped}` : `closed=${closed.length}`,
      });
      return Response.json({ ok: true, closed, busy, ...(force ? { stoppedJobs: stopped } : {}) });
    }
  }

  // ---------- 管理接口 ----------
  if (url.pathname.startsWith('/v1/admin/')) {
    if (!actor.admin) throw new HttpError(403, '需要管理 token');

    if (key === 'GET /v1/admin/connections') {
      const { results } = await env.DB.prepare(
        'SELECT c.*, k.name AS key_name FROM connections c LEFT JOIN ssh_keys k ON k.id = c.key_id ORDER BY c.name',
      ).all<Record<string, unknown>>();
      const usedAsJumpBy = new Map<string, string[]>();
      for (const r of results) {
        for (const j of JSON.parse(r.jump_hosts as string) as string[]) {
          usedAsJumpBy.set(j, [...(usedAsJumpBy.get(j) ?? []), r.name as string]);
        }
      }
      return Response.json(
        results.map((r) => ({
          ...toPublic(r as never),
          authType: r.auth_type,
          keyId: r.key_id ?? null,
          keyName: r.key_name ?? null,
          keyCert: r.key_cert === 1,
          pty: r.pty === null ? null : r.pty === 1,
          commandWhitelist: JSON.parse(r.command_whitelist as string),
          commandBlacklist: JSON.parse(r.command_blacklist as string),
          jumpHosts: JSON.parse(r.jump_hosts as string),
          usedAsJumpBy: usedAsJumpBy.get(r.name as string) ?? [],
          privilegeEnabled: r.privilege_enabled === 1,
          sudoUser: r.sudo_user ?? null,
          suUser: r.su_user ?? null,
          hasSudoPassword: r.sudo_pw_set === 1,
          hasSuPassword: r.su_pw_set === 1,
          sysinfo: sysinfoFromColumn(r.sysinfo),
          updatedAt: r.updated_at,
        })),
      );
    }

    // 已配置的 Workers VPC 网络（wrangler.jsonc 的 vpc_networks，绑定名以 VPC 开头），机器表单的下拉框用
    if (key === 'GET /v1/admin/networks') {
      return Response.json({ networks: listNetworks(env) });
    }

    // 在网页上看、改 VPC 网络绑定（调 Cloudflare API 改这个 Worker 自己的绑定，只在开了 Access 时能改）
    if (url.pathname === '/v1/admin/vpc') {
      const r = await vpcRoute(req, env, ctx, actor, url, log);
      if (r) return r;
    }

    const m = /^\/v1\/admin\/connections\/(.+)$/.exec(url.pathname);
    if (m && (req.method === 'PUT' || req.method === 'DELETE')) {
      let decoded: string;
      try {
        decoded = decodeURIComponent(m[1]);
      } catch {
        throw new HttpError(400, '连接名的 URL 编码非法');
      }
      const name = connParam(decoded);
      if (req.method === 'DELETE') {
        const usedBy = await jumpDependents(env, name);
        if (usedBy.length) {
          return Response.json(
            { error: `${usedBy.join('、')} 把这台机器当跳板，先修改它们的连接方式再删除`, usedBy },
            { status: 409 },
          );
        }
        const existed = await deleteConn(env, name);
        await stubFor(env, name).closeSession({ shells: true });
        log({ action: 'conn.delete', connection: name, outcome: existed ? 'ok' : 'missing' });
        if (!existed) throw new HttpError(404, `连接不存在: ${name}`);
        return Response.json({ ok: true });
      }
      const body = await readJson(req, 256 * 1024);
      const existing = await getConn(env, name);
      // 编辑期间被删了：先报冲突，不然会因为“新机器要提供凭据”报 400，网页弹不出冲突提示
      if (!existing && typeof body.expectedUpdatedAt === 'number') {
        return Response.json({ error: '这台机器在你编辑期间被删除了', code: 'conflict', updatedAt: null }, { status: 409 });
      }
      const input = validateConnInput(body, !!existing);
      if (typeof input === 'string') throw new HttpError(400, input);
      let updatedAt: number;
      try {
        updatedAt = await upsertConn(env, name, input, existing);
      } catch (e) {
        if (e instanceof InputError) throw new HttpError(400, e.message);
        if (e instanceof ConnConflictError) {
          return Response.json({ error: e.message, code: 'conflict', updatedAt: e.updatedAt }, { status: 409 });
        }
        throw e;
      }
      // 目标、凭据或路线变了：已打开的终端是按旧配置建立的，一并断开（缓存的 exec 连接按 updated_at 自动失效）。
      // 这台机器是别人的跳板时，经过它的终端也断开。黑白名单只约束 exec，改了不影响终端
      const addressChanged =
        !!existing &&
        (existing.host !== input.host ||
          existing.port !== input.port ||
          existing.username !== input.username ||
          (existing.network ?? null) !== input.network);
      if (
        existing &&
        (addressChanged ||
          input.password !== undefined ||
          input.privateKey !== undefined ||
          (input.keyId !== undefined && input.keyId !== existing.key_id) ||
          (input.keyCert !== undefined && input.keyCert !== (existing.key_cert === 1)) ||
          existing.jump_hosts !== JSON.stringify(input.jumpHosts))
      ) {
        await closeConnAndDependents(env, name);
      } else if (
        existing &&
        (existing.command_whitelist !== JSON.stringify(input.commandWhitelist) ||
          existing.command_blacklist !== JSON.stringify(input.commandBlacklist) ||
          (existing.privilege_enabled === 1) !== input.privilegeEnabled ||
          existing.sudo_user !== input.sudoUser ||
          existing.su_user !== input.suUser ||
          input.sudoPassword !== undefined ||
          input.suPassword !== undefined)
      ) {
        // 命令名单或提权设置变了：在跑的后台命令是按旧规矩放行的，停掉。连接和终端不动（名单只约束 exec）
        await stubFor(env, name).revokeJobs();
      }
      // 新机器、或者目标和路线变了：后台读一次系统和架构，地址变了先清掉旧的
      if (!existing || addressChanged || existing.jump_hosts !== JSON.stringify(input.jumpHosts)) {
        if (addressChanged) await saveSysinfo(env, name, updatedAt, null);
        ctx.waitUntil(sysinfoAfterSave(env, ctx, actor, name).catch(() => {}));
      }
      // 经它连接的机器，密文绑定了它的地址：用密码、粘贴私钥或存了提权密码的，要重新填写
      let credentialsInvalidated: string[] = [];
      if (addressChanged) {
        const deps = await Promise.all((await jumpDependents(env, name)).map((n) => getConn(env, n)));
        credentialsInvalidated = deps.filter((d) => d && (!d.key_id || d.priv_ct)).map((d) => d!.name);
      }
      log({
        action: existing ? 'conn.update' : 'conn.create',
        connection: name,
        detail: connAuditDetail(input),
        outcome: 'ok',
      });
      return Response.json({
        ok: true,
        created: !existing,
        updatedAt,
        ...(credentialsInvalidated.length ? { credentialsInvalidated } : {}),
      });
    }

    if (key === 'POST /v1/admin/probe') {
      const b = await readJson(req);
      let keyTypes: string[] | undefined;
      if (b.keyTypes !== undefined) {
        if (!Array.isArray(b.keyTypes) || !b.keyTypes.every(isHostKeyType)) throw new HttpError(400, 'keyTypes 含不支持的公钥类型');
        keyTypes = b.keyTypes as string[];
      }
      const p = { ...common(b, actor), keyTypes };
      const r = await stubFor(env, p.connection).probeHostKey(p);
      log({ action: 'probe', connection: p.connection, outcome: r.ok ? `${r.keyType} ${r.registered}` : failOutcome(r) });
      return r.ok ? Response.json(r) : failResponse(r);
    }

    if (key === 'GET /v1/admin/known-hosts') {
      const { results } = await env.DB.prepare('SELECT * FROM known_hosts ORDER BY host, port, key_type').all();
      return Response.json(results);
    }

    if (key === 'POST /v1/admin/known-hosts/delete') {
      const b = await readJson(req);
      const host = strParam(b.host, 'host');
      const port = optInt(b.port, 'port', 1, 65535) ?? 22;
      const keyType = keyTypeParam(b.keyType);
      const n = await deleteKnownHost(env, host, port, keyType);
      // 已缓存的连接是按旧记录校验过的，一并关闭
      const { results } = await env.DB.prepare('SELECT name FROM connections WHERE host = ? AND port = ?')
        .bind(host, port)
        .all<{ name: string }>();
      // 把这个地址当跳板的机器也要关
      const names = new Set(results.map((r) => r.name));
      for (const r of results) for (const d of await jumpDependents(env, r.name)) names.add(d);
      await Promise.all([...names].map((n) => stubFor(env, n).closeSession({ shells: true })));
      log({ action: 'known-hosts.delete', detail: `${host}:${port} ${keyType ?? '*'}`, outcome: `deleted=${n}` });
      return Response.json({ ok: true, deleted: n });
    }

    if (key === 'GET /v1/admin/audit') {
      const sp = url.searchParams;
      const q = {
        ...auditFilters(queryObj(url)),
        limit: optInt(sp.get('limit'), 'limit', 1, 5000) ?? 100,
        parent: optInt(sp.get('parent'), 'parent', 1, Number.MAX_SAFE_INTEGER),
        after: optInt(sp.get('after'), 'after', 0, Number.MAX_SAFE_INTEGER),
        offset: optInt(sp.get('offset'), 'offset', 0, 10_000_000),
        before: optInt(sp.get('before'), 'before', 1, Number.MAX_SAFE_INTEGER),
      };
      if (q.after !== undefined && q.parent === undefined) throw new HttpError(400, 'after 只能和 parent 一起用');
      const found = await listAudit(env, q);
      dropEmptyRecording(found);
      // 任务的步骤用 ?parent= 取时也带输出标记，一样要标过期
      await markExpiredOutputs(env, found);
      if (q.parent === undefined) await finishListedRuns(env, found);
      const rows = localizeAuditRows(found, reqLang(req, url), q.parent !== undefined);
      // 总条数放在响应头里，响应体保持数组，旧客户端不受影响。
      // 只从这一页往后数 AUDIT_COUNT_CAP 条，数不完带 X-Total-More，网页翻到最后一页时再接着数
      const headers: Record<string, string> = {};
      if (q.parent === undefined && sp.get('count') === '1') {
        const c = await countAudit(env, q);
        headers['X-Total-Count'] = String(c.total);
        if (c.more) headers['X-Total-More'] = '1';
        // 数到的记录按结果分类（网页审计页的小计）。只在数完时给，和 X-Total-Count 数的是同一批
        else if (c.outcomes) {
          const o = c.outcomes;
          headers['X-Total-Outcomes'] = `success=${o.success},failure=${o.failure},denied=${o.denied},running=${o.running}`;
        }
      }
      return Response.json(rows, { headers });
    }

    // 导出在浏览器里生成文件（免费版 Worker 每个请求只有 10ms CPU，拼不了大文件）。
    // 开始前先登记一条 audit.export（写不进去就不让导出），返回它的 id 当快照游标；导出结束或取消后再补上行数
    if (key === 'POST /v1/admin/audit/export') {
      const b = await readJson(req, 8 * 1024);
      if (b.format !== 'csv' && b.format !== 'jsonl') throw new HttpError(400, 'format 只能是 csv 或 jsonl');
      const f = auditFilters(b);
      let id: number;
      try {
        id = await auditStart(env, { actor: actor.name, action: 'audit.export', detail: exportDetail(b.format, f) });
      } catch (err) {
        console.error('audit start failed', 'audit.export', (err as Error)?.message);
        throw new HttpError(503, '审计日志写入失败，已拒绝导出');
      }
      return Response.json({ id, before: id }, { status: 201 });
    }

    if (key === 'POST /v1/admin/audit/export/finish') {
      const b = await readJson(req, 4 * 1024);
      const id = intParam(b.id, 'id', 1, Number.MAX_SAFE_INTEGER);
      const rows = intParam(b.rows, 'rows', 0, 100_000_000);
      const st = b.status;
      if (!EXPORT_STATUSES.includes(st as (typeof EXPORT_STATUSES)[number])) {
        throw new HttpError(400, 'status 只能是 done、truncated、cancelled 或 failed');
      }
      const outcome =
        st === 'done'
          ? `rows=${rows}`
          : st === 'truncated'
            ? `rows=${rows} truncated`
            : st === 'cancelled'
              ? `cancelled rows=${rows}`
              : `error: 导出中断（已导出 ${rows} 行）`;
      if (!(await finishAuditExport(env, id, actor.name, outcome))) {
        throw new HttpError(404, `导出记录不存在或已经结束: ${id}`);
      }
      return Response.json({ ok: true });
    }

    // OAuth 授权：授权页的批准和拒绝、授权列表、吊销（oauthroute.ts）
    if (url.pathname.startsWith('/v1/admin/oauth/')) {
      const r = await oauthAdminRoute(req, env, ctx, actor, url, log);
      if (r) return r;
    }

    const r = await adminRoute(req, env, ctx, actor, url, log);
    if (r) return r;
  }

  throw new HttpError(404, `未知接口: ${key}`);
}

/** 有没有登记的主机 CA 负责这个主机名 */
async function hostCaCovers(env: Env, host: string): Promise<boolean> {
  return (await listHostCas(env)).some((r) => {
    try {
      return hostMatches(host, JSON.parse(r.hosts) as string[]);
    } catch {
      return false;
    }
  });
}

/** 保存机器后在后台读一次系统和架构。主机指纹还没登记（也没有主机 CA 负责）时不读：读了也是 412，只会多一条失败的审计 */
async function sysinfoAfterSave(env: Env, ctx: ExecutionContext, actor: Actor, name: string): Promise<void> {
  const row = await getConn(env, name);
  if (!row) return;
  if (!(await getKnownHosts(env, row.host, row.port)).length && !(await hostCaCovers(env, row.host))) return;
  await testWithSysinfo(env, ctx, actor, name, '保存后读取系统信息');
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    // OAuth 的两份发现文档和令牌接口：不经下面的 Access 校验和令牌鉴权（原因见 oauthPublicRoute）
    const oauthPublic = await oauthPublicRoute(req, env, ctx, url);
    if (oauthPublic) return oauthPublic;
    if (!url.pathname.startsWith('/v1/') && url.pathname !== '/mcp') {
      // 管理网页的静态资源：配置了 Access 时同样要求 Access 凭证，workers.dev 绕过 Access 也拿不到页面
      const access = await checkAccess(req, env);
      if (access instanceof Response) return localizeResponse(access, reqLang(req, url));
      // OAuth 授权页也是管理网页的一部分，同样在 Access 后面；批准要管理身份（/v1/admin/oauth/…）
      if (url.pathname === AUTHORIZE_PATH) return authorizePage(req, env);
      return env.ASSETS.fetch(req);
    }
    // 管理网页切到英文时带 X-CFSSH-Lang: en，报错在这里统一翻译；MCP 不翻
    const lang = url.pathname === '/mcp' ? 'zh' : reqLang(req, url);
    let res: Response;
    try {
      if (url.pathname === '/v1/shell') res = await handleShellUpgrade(req, env, ctx, url, lang);
      else {
        const actor = await authenticate(req, env, ctx);
        if (actor instanceof Response) res = actor;
        else if (url.pathname === '/mcp') return await handleMcp(req, env, ctx, actor);
        else res = await route(req, env, ctx, actor, url);
      }
    } catch (e) {
      if (e instanceof HttpError) res = Response.json({ error: e.message }, { status: e.status });
      else {
        console.error('unhandled', (e as Error)?.stack || e);
        res = Response.json({ error: '网关内部错误' }, { status: 500 });
      }
    }
    return localizeResponse(res, lang);
  },

  /**
   * 每天一次（wrangler.jsonc 的 triggers）：按设置页的保留期限删除旧的审计记录、留存的命令输出和终端录像。
   * 先删输出和录像再删审计，都用同一个时间点算期限：输出和录像不会比它们的审计记录留得更久
   */
  async scheduled(_controller: ScheduledController, env: Env, ctx: ExecutionContext): Promise<void> {
    const now = Date.now();
    ctx.waitUntil(
      (async () => {
        await runExecOutputRetention(env, now).catch((e) => console.error('exec output retention failed', (e as Error)?.message));
        await runRecordingRetention(env, now).catch((e) => console.error('recording retention failed', (e as Error)?.message));
        await runAuditRetention(env, now).catch((e) => console.error('audit retention failed', (e as Error)?.message));
        await cleanupOAuth(env.DB, now).catch((e) => console.error('oauth cleanup failed', (e as Error)?.message));
        // 没人结束、也没人再看的任务：过了自动结束时间的写上汇总（最长 4 小时，往前看三天够了）
        await finishOverdueRuns(env, now, { since: now - 3 * 86_400_000 }).catch((e) =>
          console.error('run sweep failed', (e as Error)?.message),
        );
      })(),
    );
  },
} satisfies ExportedHandler<Env>;
