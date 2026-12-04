// 管理网页用到的新接口：密钥库、网页签发的 API token、测试连接、终端票据
import type { Env } from './env';
import type { Actor } from './auth';
import { ISSUED_TOKEN_RE } from './auth';
import { RESERVED_ACTOR_NAMES, actorNameKey, diffActorAliases } from './aliases';
import {
  ConnConflictError,
  ConflictError,
  InputError,
  ScopeGoneError,
  type AuditEntry,
  type HostCaRow,
  type TokenRow,
  deleteHostCa,
  deleteKey,
  insertHostCa,
  jumpDependents,
  listHostCas,
  getConn,
  getExecAuditRow,
  getRecordingAuditRow,
  getKey,
  getOverviewData,
  getTokenRow,
  deleteRevokedToken,
  insertKey,
  insertToken,
  keyToPublic,
  listKeys,
  listTokenRows,
  missingConns,
  revokeToken,
  updateToken,
  upsertConn,
} from './db';
import { b64encode, b64urlEncode, randomId, signRecordingTicket, signTicket, tokenHash, verifyRecordingTicket } from './crypto';
import { CertError, hostMatches, parseCaLine } from './sshcert';
import { KEY_ALGORITHMS, type KeyRequest, isKeyAlgorithm } from './keys';
import {
  type Settings,
  execOutputExpiredBefore,
  purgeExecOutputs,
  purgeRecordings,
  recordingExpiredBefore,
  getActorAliases,
  getSettings,
  retentionLabel,
  setAuditArchive,
  setAuditRetention,
  setExecOutput,
  setExecOutputRetention,
  setActorAliases,
  setRecording,
  switchLabel,
  validateSettingsPatch,
} from './settings';
import { isValidArchiveKey, listArchiveObjects } from './archive';
import { hasStoredOutput } from './execout';
import { RECORDING_TICKET_TTL, type RecordingMark, isRecordingMark } from './recording';
import { parseRange, rangeWindow } from './overview';
import { localize, reqLang, type Lang } from './i18n';
import {
  isKeyId,
  isTokenId,
  rowToInput,
  validateConnInput,
  validateLabel,
  validateScopeInput,
  validateTokenLimits,
} from './policy';
import { fingerprintOf, isHostKeyType, normalizeFingerprint } from './hostkey';
import { networkBinding } from './network';
import type { DraftParams } from './session';
import { type TokenScope, scopeFromRow } from './scope';
import { OAUTH_ACTOR_PREFIX } from './oauth';
import {
  HttpError,
  audited,
  closeConnAndDependents,
  connParam,
  failOutcome,
  failResponse,
  intParam,
  optBool,
  optInt,
  optStr,
  readJson,
  revokeTokenJobs,
  scopeOf,
  strParam,
  stubFor,
  withJobsNote,
} from './http';

const TICKET_TTL = 30_000;

type Log = (e: Omit<AuditEntry, 'actor'>) => void;

/** 用户名映射一次改动不超过这么多条时，每条各记一条审计 */
const ALIAS_AUDIT_EACH = 10;

export function envTokenNames(env: Env): string[] {
  try {
    return Object.keys(JSON.parse(env.API_TOKENS || '{}') as Record<string, unknown>);
  } catch {
    return [];
  }
}

/** 网页签发的 token 的公开字段（不含哈希） */
function tokenPublic(r: TokenRow) {
  const scope = scopeFromRow(r);
  return {
    id: r.id,
    name: r.name,
    prefix: r.prefix,
    source: 'd1' as const,
    createdAt: r.created_at,
    createdBy: r.created_by,
    lastUsedAt: r.last_used_at,
    revokedAt: r.revoked_at,
    connections: scope.connections,
    commandWhitelist: scope.commandWhitelist,
    commandBlacklist: scope.commandBlacklist,
    expiresAt: r.expires_at,
    maxUses: r.max_uses,
    useCount: r.use_count,
  };
}

/** 审计里写时间：UTC 的 ISO 格式，去掉毫秒 */
export function isoTime(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function expiryText(ms: number | null): string {
  return ms === null ? '永不过期' : isoTime(ms);
}

function usesText(n: number | null): string {
  return n === null ? '不限' : String(n);
}

/** 审计里写签发时的有效期和次数上限（只写有限制的） */
function limitsSummary(expiresAt: number | null, maxUses: number | null): string {
  if (expiresAt !== null && maxUses !== null) return `有效期至 ${isoTime(expiresAt)}；次数上限 ${maxUses}`;
  if (expiresAt !== null) return `有效期至 ${isoTime(expiresAt)}`;
  if (maxUses !== null) return `次数上限 ${maxUses}`;
  return '';
}

/** 审计里写有效期和次数上限改了什么（只写变了的） */
function limitsChanges(before: TokenRow, after: TokenRow): string {
  const e = before.expires_at !== after.expires_at;
  const m = before.max_uses !== after.max_uses;
  const be = expiryText(before.expires_at);
  const ae = expiryText(after.expires_at);
  const bm = usesText(before.max_uses);
  const am = usesText(after.max_uses);
  if (e && m) return `有效期 ${be} → ${ae}；次数上限 ${bm} → ${am}`;
  if (e) return `有效期 ${be} → ${ae}`;
  if (m) return `次数上限 ${bm} → ${am}`;
  return '';
}

/** 审计里写机器范围：最多列 8 个名字 */
function connsText(conns: string[] | null): string {
  if (conns === null) return '全部';
  if (!conns.length) return '无';
  return conns.length > 8 ? `${conns.slice(0, 8).join('、')} 等 ${conns.length} 台` : conns.join('、');
}

function listText(list: string[]): string {
  return list.length ? JSON.stringify(list) : '无';
}

const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i]);

function sameConns(a: string[] | null, b: string[] | null): boolean {
  if (a === null || b === null) return a === b;
  return a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');
}

/** 审计里写 token 范围（只写非空限制）。OAuth 授权的范围也用它（oauthroute.ts） */
export function scopeSummary(scope: TokenScope): string {
  const c = scope.connections !== null;
  const w = scope.commandWhitelist.length > 0;
  const b = scope.commandBlacklist.length > 0;
  const cs = c ? connsText(scope.connections) : '';
  const ws = w ? listText(scope.commandWhitelist) : '';
  const bs = b ? listText(scope.commandBlacklist) : '';
  if (c && w && b) return `机器 ${cs}；白名单 ${ws}；黑名单 ${bs}`;
  if (c && w) return `机器 ${cs}；白名单 ${ws}`;
  if (c && b) return `机器 ${cs}；黑名单 ${bs}`;
  if (w && b) return `白名单 ${ws}；黑名单 ${bs}`;
  if (c) return `机器 ${cs}`;
  if (w) return `白名单 ${ws}`;
  if (b) return `黑名单 ${bs}`;
  return '';
}

/** 审计里写 token 范围改了什么（只写变了的字段） */
function scopeChanges(before: TokenScope, after: TokenScope): string {
  const c = !sameConns(before.connections, after.connections);
  const w = !sameList(before.commandWhitelist, after.commandWhitelist);
  const b = !sameList(before.commandBlacklist, after.commandBlacklist);
  const bc = c ? connsText(before.connections) : '';
  const ac = c ? connsText(after.connections) : '';
  const aw = w ? listText(after.commandWhitelist) : '';
  const ab = b ? listText(after.commandBlacklist) : '';
  if (c && w && b) return `机器 ${bc} → ${ac}；白名单 → ${aw}；黑名单 → ${ab}`;
  if (c && w) return `机器 ${bc} → ${ac}；白名单 → ${aw}`;
  if (c && b) return `机器 ${bc} → ${ac}；黑名单 → ${ab}`;
  if (w && b) return `白名单 → ${aw}；黑名单 → ${ab}`;
  if (c) return `机器 ${bc} → ${ac}`;
  if (w) return `白名单 → ${aw}`;
  if (b) return `黑名单 → ${ab}`;
  return '无变化';
}

/**
 * token.create 的 detail：名字、前缀，再写有限制的范围、有效期和次数上限。
 * 每种组合整句写出来，英文按整句模板翻（不用通用的「；」拼接模板，免得改写别处的文字）
 */
function createDetail(name: string, prefix: string, scope: string, expiresAt: number | null, maxUses: number | null): string {
  if (!scope) {
    const limits = limitsSummary(expiresAt, maxUses);
    return limits ? `${name} ${prefix}… ${limits}` : `${name} ${prefix}…`;
  }
  if (expiresAt !== null && maxUses !== null) return `${name} ${prefix}… ${scope}；有效期至 ${isoTime(expiresAt)}；次数上限 ${maxUses}`;
  if (expiresAt !== null) return `${name} ${prefix}… ${scope}；有效期至 ${isoTime(expiresAt)}`;
  if (maxUses !== null) return `${name} ${prefix}… ${scope}；次数上限 ${maxUses}`;
  return `${name} ${prefix}… ${scope}`;
}

/** token.update 的 detail：只写变了的范围、有效期和次数上限，都没变写「无变化」。同样整句写出来 */
function updateDetail(before: TokenRow, after: TokenRow): string {
  const { name, prefix } = after;
  const diff = scopeChanges(scopeFromRow(before), scopeFromRow(after));
  if (diff === '无变化') return `${name} ${prefix}… ${limitsChanges(before, after) || diff}`;
  const e = before.expires_at !== after.expires_at;
  const m = before.max_uses !== after.max_uses;
  const be = expiryText(before.expires_at);
  const ae = expiryText(after.expires_at);
  const bm = usesText(before.max_uses);
  const am = usesText(after.max_uses);
  if (e && m) return `${name} ${prefix}… ${diff}；有效期 ${be} → ${ae}；次数上限 ${bm} → ${am}`;
  if (e) return `${name} ${prefix}… ${diff}；有效期 ${be} → ${ae}`;
  if (m) return `${name} ${prefix}… ${diff}；次数上限 ${bm} → ${am}`;
  return `${name} ${prefix}… ${diff}`;
}

/** 范围里有不存在的机器就拒绝 */
export async function assertConnsExist(env: Env, conns: string[] | null | undefined): Promise<void> {
  if (!conns?.length) return;
  const missing = await missingConns(env, conns);
  if (missing.length) throw new HttpError(400, `机器不存在: ${missing.slice(0, 8).join('、')}`);
}

function pathId(pathname: string, re: RegExp, check: (v: unknown) => boolean, error: string): string | null {
  const m = re.exec(pathname);
  if (!m) return null;
  if (!check(m[1])) throw new HttpError(400, error);
  return m[1];
}

/**
 * 生成和解析私钥放到一次性的 Durable Object 实例里做：RSA 生成、带口令私钥的 bcrypt 要几十到几百毫秒 CPU，
 * 超出免费版 Worker 每个请求的 10ms。prepareKey 不写任何东西，DO 偶发的平台错误（internal error）换个实例重试一次。
 */
async function prepareKeyInDo(env: Env, id: string, input: KeyRequest) {
  const call = () => env.SESSIONS.get(env.SESSIONS.newUniqueId()).prepareKey(id, input);
  try {
    return await call();
  } catch (e) {
    if ((e as { overloaded?: boolean })?.overloaded) throw e;
    console.error('prepareKey 失败，换实例重试', (e as Error)?.message); // i18n-skip
    return await call();
  }
}

/** 保存前测试的请求体：和 PUT 机器一样校验，凭据留在内存里交给 Durable Object */
async function draftParams(env: Env, b: Record<string, unknown>): Promise<DraftParams> {
  let existing: string | undefined;
  if (b.existing !== undefined && b.existing !== null && b.existing !== '') {
    existing = connParam(b.existing);
    if (!(await getConn(env, existing))) throw new HttpError(404, `连接不存在: ${existing}`);
  }
  const input = validateConnInput(b, !!existing);
  if (typeof input === 'string') throw new HttpError(400, input);
  const name = typeof b.name === 'string' ? b.name.slice(0, 128) : '';
  const missing = await missingConns(env, input.jumpHosts);
  if (missing.length) throw new HttpError(400, `跳板机器不存在: ${missing.join('、')}`);
  if (input.network && !networkBinding(env, input.network)) {
    throw new HttpError(400, `网络 ${input.network} 没有配置：当前 Worker 没有这个 VPC 绑定`);
  }
  return {
    name,
    host: input.host,
    port: input.port,
    username: input.username,
    jumpHosts: input.jumpHosts,
    network: input.network,
    secret:
      input.password !== undefined
        ? { password: input.password }
        : input.privateKey !== undefined
          ? { privateKey: input.privateKey, ...(input.passphrase ? { passphrase: input.passphrase } : {}) }
          : undefined,
    keyId: input.keyId,
    keyCert: input.keyCert,
    existing,
  };
}

function localizeSettings(s: Settings, lang: Lang): Settings {
  if (lang !== 'en' || (!s.auditLastPrune?.error && !s.execOutputLastPrune?.error && !s.recordingLastPrune?.error)) return s;
  const out = { ...s };
  if (s.auditLastPrune?.error) out.auditLastPrune = { ...s.auditLastPrune, error: localize(s.auditLastPrune.error, lang) };
  if (s.execOutputLastPrune?.error) {
    out.execOutputLastPrune = { ...s.execOutputLastPrune, error: localize(s.execOutputLastPrune.error, lang) };
  }
  if (s.recordingLastPrune?.error) {
    out.recordingLastPrune = { ...s.recordingLastPrune, error: localize(s.recordingLastPrune.error, lang) };
  }
  return out;
}

/**
 * 取出留存的 exec 输出。解密和解压放到一次性的 Durable Object 实例里做（同 prepareKeyInDo），
 * 只读不写，DO 偶发的平台错误换个实例重试一次。
 */
async function readExecOutputInDo(env: Env, row: { id: number; ts: number; connection: string }) {
  const call = () => env.SESSIONS.get(env.SESSIONS.newUniqueId()).readExecOutput(row);
  try {
    return await call();
  } catch (e) {
    if ((e as { overloaded?: boolean })?.overloaded) throw e;
    console.error('readExecOutput 失败，换实例重试', (e as Error)?.message); // i18n-skip
    return await call();
  }
}

/**
 * 终端录像的读取同样放到一次性的 Durable Object 实例里做：列对象、取对象、解密都不在 Worker 里。
 * 只读不写，DO 偶发的平台错误换个实例重试一次。
 */
async function listRecordingInDo(env: Env, row: { id: number; ts: number }) {
  const call = () => env.SESSIONS.get(env.SESSIONS.newUniqueId()).listRecording(row);
  try {
    return await call();
  } catch (e) {
    if ((e as { overloaded?: boolean })?.overloaded) throw e;
    console.error('listRecording 失败，换实例重试', (e as Error)?.message); // i18n-skip
    return await call();
  }
}

async function readRecordingChunkInDo(env: Env, row: { id: number; ts: number; connection: string }, seq: number) {
  const call = () => env.SESSIONS.get(env.SESSIONS.newUniqueId()).readRecordingChunk(row, seq);
  try {
    return await call();
  } catch (e) {
    if ((e as { overloaded?: boolean })?.overloaded) throw e;
    console.error('readRecordingChunk 失败，换实例重试', (e as Error)?.message); // i18n-skip
    return await call();
  }
}

/**
 * 回放前取那条终端记录并检查能不能看：记录不存在、不是终端、没有录像、没配存储桶、已过期都是 404。
 * 这一步只读审计行和设置，不碰录像内容。
 */
async function recordingTarget(
  env: Env,
  id: number,
): Promise<{ id: number; ts: number; connection: string; status: RecordingMark }> {
  const row = await getRecordingAuditRow(env, id);
  if (!row || row.action !== 'shell' || !row.connection) throw new HttpError(404, `没有这条终端记录: ${id}`);
  if (!isRecordingMark(row.recording)) throw new HttpError(404, '这条记录没有录像');
  if (!env.ARCHIVE) throw new HttpError(404, '未配置 R2 存储桶，无法查看终端录像');
  if (row.ts < (await recordingExpiredBefore(env))) throw new HttpError(404, '录像已经过了保留期限，被清理掉了');
  return { id: row.id, ts: row.ts, connection: row.connection, status: row.recording };
}

function hostCaPublic(r: HostCaRow) {
  return {
    id: r.id,
    name: r.name,
    keyType: r.key_type,
    publicKey: r.public_key,
    fingerprint: r.fingerprint,
    hosts: JSON.parse(r.hosts) as string[],
    comment: r.comment,
    addedAt: r.added_at,
    addedBy: r.added_by,
  };
}

function isHostCaId(v: unknown): v is string {
  return typeof v === 'string' && /^hca_[A-Za-z0-9_-]{8,64}$/.test(v);
}

/** 主机 CA 负责的主机名单：OpenSSH 风格的通配，逗号分隔的字符串或数组都行 */
function hostPatterns(v: unknown): string[] {
  const list = typeof v === 'string' ? v.split(/[\s,]+/) : Array.isArray(v) ? v : null;
  if (!list) throw new HttpError(400, 'hosts 必须是主机名通配的数组');
  const out = [...new Set(list.map((x) => (typeof x === 'string' ? x.trim() : '')).filter(Boolean))];
  if (out.length > 32) throw new HttpError(400, 'hosts 最多 32 条');
  for (const p of out) {
    if (!/^[A-Za-z0-9._:*?-]{1,255}$/.test(p)) throw new HttpError(400, `hosts 里的 ${p.slice(0, 60)} 不对：只能有字母、数字、. _ : - 和通配符 * ?`);
  }
  return out;
}

/**
 * 断开主机名能匹配上这些通配的机器的缓存连接和终端，连同把它们当跳板的机器。
 * 一台断不掉不耽误别的，没断掉的再试一次；返回最后还是没断掉的机器名
 */
async function closeHostsMatching(env: Env, patterns: string[]): Promise<string[]> {
  const { results } = await env.DB.prepare('SELECT name, host FROM connections').all<{ name: string; host: string }>();
  const names = new Set<string>();
  for (const r of results) {
    if (!hostMatches(r.host, patterns)) continue;
    names.add(r.name);
    for (const d of await jumpDependents(env, r.name)) names.add(d);
  }
  const close = async (list: string[]): Promise<string[]> => {
    const res = await Promise.allSettled(list.map((n) => stubFor(env, n).closeSession({ shells: true })));
    return list.filter((_, i) => res[i].status === 'rejected');
  };
  const failed = await close([...names]);
  return failed.length ? close(failed) : failed;
}

/**
 * 测试连接并读取系统和架构（见 sysinfo.ts），审计记成一条 test。
 * 管理员测试连接、保存机器后（后台）都走这里
 */
export function testWithSysinfo(env: Env, ctx: ExecutionContext, actor: Actor, connection: string, detail: string) {
  return audited(
    env,
    ctx,
    actor,
    { action: 'test', connection, detail },
    // 带上审计记录，结果由 Durable Object 补：保存机器后这一趟是在响应之后的后台跑的，
    // 慢主机超过 Worker 后台任务的时限时，这边等不到结果，审计会一直停在 started
    async (started) => await stubFor(env, connection).testConnection({ connection, scope: null, sysinfo: true, audit: started }),
    () => null,
  );
}

/** 处理 /v1/admin/ 下的新接口；不匹配返回 null。调用方已确认 actor 是管理员 */
export async function adminRoute(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  url: URL,
  log: Log,
): Promise<Response | null> {
  const key = `${req.method} ${url.pathname}`;

  // ---------- 总览 ----------
  if (key === 'GET /v1/admin/overview') {
    const range = parseRange(url.searchParams.get('range'));
    const now = Date.now();
    const w = rangeWindow(range, now);
    const [data, settings] = await Promise.all([getOverviewData(env, w, now), getSettings(env)]);
    const lang = reqLang(req, url);
    const recentFailures =
      lang === 'en'
        ? data.recentFailures.map((r) => ({ ...r, outcome: localize(r.outcome, lang).slice(0, 200) }))
        : data.recentFailures;
    return Response.json({
      range,
      from: w.from,
      now,
      bucketMs: w.bucketMs,
      machines: data.machines,
      tokens: {
        ...data.tokens,
        // Worker Secret 里的静态 API_TOKENS 没有过期和吊销概念，计入有效令牌（与 /v1/admin/tokens 一致）
        active: data.tokens.active + envTokenNames(env).length,
      },
      activity: data.activity,
      totals: data.totals,
      topMachines: data.topMachines,
      topActors: data.topActors,
      topActions: data.topActions,
      recentFailures,
      retention: {
        days: settings.auditRetentionDays,
        lastPrune: settings.auditLastPrune,
      },
    });
  }

  // ---------- 设置 ----------
  if (key === 'GET /v1/admin/settings') return Response.json(localizeSettings(await getSettings(env), reqLang(req, url)));

  if (key === 'PATCH /v1/admin/settings') {
    // 用户名映射整份提交，最多 100 条
    const b = await readJson(req, 32 * 1024);
    const patch = validateSettingsPatch(b);
    if (typeof patch === 'string') throw new HttpError(400, patch);
    const before = await getSettings(env);
    // 归档、输出留存和终端录像都存在 R2 里，没配存储桶时开不了（关掉随时可以）
    if (!env.ARCHIVE && (patch.auditArchive === true || patch.execOutput === true || patch.recording === true)) {
      throw new HttpError(400, '没有配置 R2 存储桶（wrangler.jsonc 的 r2_buckets，绑定名 ARCHIVE），不能开启');
    }
    // 新起的、改过的显示名不能和令牌同名：审计里令牌显示的就是令牌名，同名了分不清是人还是令牌。
    // 和上面一样在动任何设置之前查，免得一半改了一半报错
    const aliasChanges = patch.actorAliases !== undefined ? diffActorAliases(before.actorAliases, patch.actorAliases) : [];
    if (aliasChanges.some((c) => c.kind !== 'remove')) {
      const tokenNames = new Set([...(await listTokenRows(env)).map((r) => r.name), ...envTokenNames(env)].map(actorNameKey));
      const clash = aliasChanges.find((c) => c.kind !== 'remove' && tokenNames.has(actorNameKey(c.name)));
      if (clash) throw new HttpError(409, `显示名 ${clash.name} 和一个令牌同名`);
    }
    if (patch.auditRetentionDays !== undefined && patch.auditRetentionDays !== before.auditRetentionDays) {
      await setAuditRetention(env, patch.auditRetentionDays, actor.name);
      log({
        action: 'settings.update',
        detail: `审计保留期限：${retentionLabel(before.auditRetentionDays)} → ${retentionLabel(patch.auditRetentionDays)}`,
        outcome: 'ok',
      });
    }
    if (patch.auditArchive !== undefined && patch.auditArchive !== before.auditArchive) {
      await setAuditArchive(env, patch.auditArchive, actor.name);
      log({
        action: 'settings.update',
        detail: `审计归档：${switchLabel(before.auditArchive)} → ${switchLabel(patch.auditArchive)}`,
        outcome: 'ok',
      });
    }
    if (patch.execOutput !== undefined && patch.execOutput !== before.execOutput) {
      await setExecOutput(env, patch.execOutput, actor.name);
      log({
        action: 'settings.update',
        detail: `命令输出留存：${switchLabel(before.execOutput)} → ${switchLabel(patch.execOutput)}`,
        outcome: 'ok',
      });
    }
    if (patch.execOutputRetentionDays !== undefined && patch.execOutputRetentionDays !== before.execOutputRetentionDays) {
      await setExecOutputRetention(env, patch.execOutputRetentionDays, actor.name);
      log({
        action: 'settings.update',
        detail: `命令输出保留期限：${retentionLabel(before.execOutputRetentionDays)} → ${retentionLabel(patch.execOutputRetentionDays)}`,
        outcome: 'ok',
      });
    }
    if (patch.recording !== undefined && patch.recording !== before.recording) {
      await setRecording(env, patch.recording, actor.name);
      log({
        action: 'settings.update',
        detail: `终端录像：${switchLabel(before.recording)} → ${switchLabel(patch.recording)}`,
        outcome: 'ok',
      });
    }
    if (patch.actorAliases !== undefined) {
      const changes = aliasChanges;
      if (changes.length) {
        await setActorAliases(env, patch.actorAliases, actor.name);
        // 一次改得多（脚本整份替换）时只记一条，免得一个请求写几十条审计
        if (changes.length > ALIAS_AUDIT_EACH) {
          log({ action: 'settings.update', detail: `身份别名：变更 ${changes.length} 条`, outcome: 'ok' });
        } else {
          for (const c of changes) {
            const detail =
              c.kind === 'add'
                ? `身份别名：新增 ${c.identity} → ${c.name}`
                : c.kind === 'remove'
                  ? `身份别名：删除 ${c.identity}（原：${c.name}）`
                  : `身份别名：${c.identity}：${c.before} → ${c.name}`;
            log({ action: 'settings.update', detail, outcome: 'ok' });
          }
        }
      }
    }
    return Response.json(localizeSettings(await getSettings(env), reqLang(req, url)));
  }

  // ---------- 留存的命令输出 ----------
  // 只有管理身份能看（上面已经挡掉了令牌）。查看不记审计（主人定的，以前每看一次记一条 exec.output.view）
  if (key === 'GET /v1/admin/audit/exec-output') {
    const id = intParam(url.searchParams.get('id'), 'id', 1, Number.MAX_SAFE_INTEGER);
    const row = await getExecAuditRow(env, id);
    if (!row || row.action !== 'exec' || !row.connection) throw new HttpError(404, `没有这条命令记录: ${id}`);
    if (!hasStoredOutput(row.exec_output)) throw new HttpError(404, '这条记录没有保存输出');
    if (!env.ARCHIVE) throw new HttpError(404, '未配置 R2 存储桶，无法查看命令输出');
    if (row.ts < (await execOutputExpiredBefore(env))) throw new HttpError(404, '输出已经过了保留期限，被清理掉了');
    const r = await readExecOutputInDo(env, { id: row.id, ts: row.ts, connection: row.connection });
    if (!r.ok) return failResponse(r);
    return new Response(r.body, {
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
    });
  }

  // 任务里一步留存的输出：打开任务详情时直接显示每一步的输出，同样不记审计。
  // 只认挂在任务下面的命令；单独执行的命令走上面的 exec-output。只有管理身份能看（上面已经挡掉了令牌）
  if (key === 'GET /v1/admin/audit/run-output') {
    const sp = url.searchParams;
    const run = intParam(sp.get('run'), 'run', 1, Number.MAX_SAFE_INTEGER);
    const id = intParam(sp.get('id'), 'id', 1, Number.MAX_SAFE_INTEGER);
    const row = await getExecAuditRow(env, id);
    if (!row || row.action !== 'exec' || !row.connection || row.parent_id !== run) throw new HttpError(404, `没有这条命令记录: ${id}`);
    // 上一级得是任务：终端会话里的命令也挂在父记录下面，不归这个接口
    const parent = await env.DB.prepare("SELECT 1 FROM audit WHERE id = ? AND action = 'run' AND parent_id IS NULL").bind(run).first();
    if (!parent) throw new HttpError(404, `没有这个任务: ${run}`);
    if (!hasStoredOutput(row.exec_output)) throw new HttpError(404, '这条记录没有保存输出');
    if (!env.ARCHIVE) throw new HttpError(404, '未配置 R2 存储桶，无法查看命令输出');
    if (row.ts < (await execOutputExpiredBefore(env))) throw new HttpError(404, '输出已经过了保留期限，被清理掉了');
    const r = await readExecOutputInDo(env, { id: row.id, ts: row.ts, connection: row.connection });
    if (!r.ok) return failResponse(r);
    return new Response(r.body, {
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
    });
  }

  // 管理员手动删除全部留存的输出和终端录像：先写一条 exec.output.purge，写不进去就拒绝
  if (key === 'POST /v1/admin/exec-output/purge') {
    if (!env.ARCHIVE) throw new HttpError(400, '未配置 R2 存储桶，没有可删除的命令输出');
    const p = await audited(
      env,
      ctx,
      actor,
      { action: 'exec.output.purge', detail: '删除全部留存的命令输出和终端录像' },
      async () => {
        // 两边用同一个时间点，各删各的：一边出错（哪怕是结果没记上）另一边照样删，最后把错误合在一起报
        const now = Date.now();
        const attempt = async <T extends { error?: string }>(fn: () => Promise<T>): Promise<{ result?: T; error?: string }> => {
          try {
            const result = await fn();
            return { result, error: result.error };
          } catch (e) {
            return { error: `清理任务调用失败: ${(e as Error)?.message || String(e)}` };
          }
        };
        const outputs = await attempt(() => purgeExecOutputs(env, now));
        const recordings = await attempt(() => purgeRecordings(env, now));
        const error =
          outputs.error && recordings.error
            ? `命令输出没删成（${outputs.error}），终端录像也没删成（${recordings.error}）`
            : (outputs.error ?? recordings.error);
        return { outputs: outputs.result, recordings: recordings.result, error };
      },
      (r) => (r.error ? `error: ${r.error}` : 'ok'),
    );
    if (p.error) throw new HttpError(502, p.error);
    return Response.json({
      deleted: p.outputs?.deleted ?? 0,
      more: p.outputs?.more ?? false,
      recordingsDeleted: p.recordings?.deleted ?? 0,
      recordingsMore: p.recordings?.more ?? false,
      settings: localizeSettings(await getSettings(env), reqLang(req, url)),
    });
  }

  // ---------- 终端录像 ----------
  // 只有管理身份能看（上面已经挡掉了令牌）。分两步：先拿元数据，这一步写一条 recording.view（写不进去就拒绝），
  // 并发一张短期的查看票据；再凭票据一块一块取。取块不再记审计
  if (key === 'GET /v1/admin/audit/recording') {
    const id = intParam(url.searchParams.get('id'), 'id', 1, Number.MAX_SAFE_INTEGER);
    const t = await recordingTarget(env, id);
    const target = { id: t.id, ts: t.ts };
    const list = () => listRecordingInDo(env, target);
    // 标成 failed 的可能一块都没写上：先看一眼（只列对象，不读内容），一块都没有就和「没有录像」一样，不记查看
    const known = t.status === 'failed' ? await list() : undefined;
    if (known?.ok && known.chunks === 0) throw new HttpError(404, '这条记录没有录像');
    const r = await audited(
      env,
      ctx,
      actor,
      { action: 'recording.view', connection: t.connection, detail: `#${t.id}` },
      async () => known ?? (await list()),
      (r) => (r.ok ? (r.chunks > 0 ? 'ok' : 'missing') : failOutcome(r)),
    );
    if (!r.ok) return failResponse(r);
    if (r.chunks === 0) throw new HttpError(404, '录像已经不在了');
    const ticketExpiresAt = Date.now() + RECORDING_TICKET_TTL;
    const ticket = await signRecordingTicket(env, { i: t.id, a: actor.name, e: ticketExpiresAt });
    return Response.json(
      { id: t.id, connection: t.connection, ts: t.ts, status: t.status, chunks: r.chunks, bytes: r.bytes, ticket, ticketExpiresAt },
      { headers: { 'cache-control': 'no-store' } },
    );
  }

  if (key === 'GET /v1/admin/audit/recording/chunk') {
    const sp = url.searchParams;
    const id = intParam(sp.get('id'), 'id', 1, Number.MAX_SAFE_INTEGER);
    const seq = intParam(sp.get('seq'), 'seq', 0, 999_999);
    // 票据是元数据接口发的：签名、类型、有效期要对，还得是这条记录、这个身份的
    const ticket = await verifyRecordingTicket(env, sp.get('ticket') || '');
    if (!ticket || ticket.i !== id || ticket.a !== actor.name) throw new HttpError(403, '查看票据无效或已过期');
    const t = await recordingTarget(env, id);
    const target = { id: t.id, ts: t.ts, connection: t.connection };
    const r = await readRecordingChunkInDo(env, target, seq);
    if (!r.ok) return failResponse(r);
    // 解密后的 gzip 原样返回，浏览器自己解压。不带 Content-Encoding：那样会被当成传输编码自动解掉
    return new Response(r.body, {
      headers: { 'content-type': 'application/gzip', 'cache-control': 'no-store' },
    });
  }

  // ---------- 审计归档 ----------
  if (key === 'GET /v1/admin/audit/archives') {
    const sp = url.searchParams;
    const limit = optInt(sp.get('limit'), 'limit', 1, 1000) ?? 50;
    const cursor = optStr(sp.get('cursor'), 'cursor');
    if (cursor !== undefined && (cursor.length > 512 || /[\x00-\x1f\x7f]/.test(cursor))) {
      throw new HttpError(400, 'cursor 非法');
    }
    if (!env.ARCHIVE) return Response.json({ enabled: false, items: [] });
    const res = await listArchiveObjects(env.ARCHIVE, { limit, cursor });
    return Response.json({ enabled: true, items: res.items, cursor: res.cursor });
  }

  if (key === 'GET /v1/admin/audit/archives/download') {
    const archiveKey = strParam(url.searchParams.get('key'), 'key');
    if (!isValidArchiveKey(archiveKey)) throw new HttpError(400, '归档 key 非法');
    if (!env.ARCHIVE) throw new HttpError(404, '未配置审计归档存储桶');
    const bucket = env.ARCHIVE;
    const obj = await audited(
      env,
      ctx,
      actor,
      { action: 'audit.archive.download', detail: archiveKey },
      () => bucket.get(archiveKey),
      (o) => (o ? 'ok' : 'missing'),
    );
    if (!obj) throw new HttpError(404, `归档文件不存在: ${archiveKey}`);
    const filename = archiveKey.replace(/\//g, '-');
    return new Response(obj.body, {
      headers: {
        'content-type': 'application/gzip',
        'content-disposition': `attachment; filename="${filename}"`,
        'content-length': String(obj.size),
        'cache-control': 'no-store',
      },
    });
  }

  // ---------- 密钥库 ----------
  if (key === 'GET /v1/admin/keys') return Response.json(await listKeys(env));

  if (key === 'POST /v1/admin/keys') {
    const b = await readJson(req, 64 * 1024);
    const nameErr = validateLabel(b.name, '密钥名');
    if (nameErr) throw new HttpError(400, nameErr);
    const name = b.name as string;
    const comment = optStr(b.comment, 'comment');
    if (b.algorithm !== undefined && b.generate !== true) throw new HttpError(400, 'algorithm 只能和 generate 一起用');
    let input: KeyRequest;
    if (b.generate === true) {
      if (b.privateKey !== undefined) throw new HttpError(400, 'generate 和 privateKey 只能二选一');
      const algo = b.algorithm ?? 'ecdsa-p384';
      if (!isKeyAlgorithm(algo)) throw new HttpError(400, `algorithm 只能是 ${KEY_ALGORITHMS.join('、')}`);
      input = { name, comment, generate: true, algorithm: algo };
    } else {
      if (typeof b.privateKey !== 'string' || !b.privateKey) throw new HttpError(400, '需要 generate: true 或 privateKey');
      input = { name, comment, generate: false, privateKey: b.privateKey, passphrase: optStr(b.passphrase, 'passphrase') };
    }
    const id = randomId('k_', 12);
    const k = await prepareKeyInDo(env, id, input);
    if (!k.ok) return failResponse(k);
    const row = {
      id,
      name,
      key_type: k.keyType,
      fingerprint: k.fingerprint,
      public_key: k.publicKey,
      comment: k.comment,
      encrypted: k.encrypted ? 1 : 0,
      secret_iv: k.iv,
      secret_ct: k.ct,
      created_at: Date.now(),
      created_by: actor.name,
    };
    try {
      await insertKey(env, row);
    } catch (e) {
      if (e instanceof ConflictError) throw new HttpError(409, e.message);
      throw e;
    }
    const keyHead = `${name} ${row.key_type} ${row.fingerprint}`;
    log({
      action: 'key.create',
      detail: b.generate === true ? `${keyHead}（网关生成）` : `${keyHead}（导入）`,
      outcome: 'ok',
    });
    return Response.json(keyToPublic(row), { status: 201 });
  }

  const delKeyId = req.method === 'DELETE' ? pathId(url.pathname, /^\/v1\/admin\/keys\/([^/]+)$/, isKeyId, '密钥 id 非法') : null;
  if (delKeyId) {
    const r = await deleteKey(env, delKeyId);
    if (r.usedBy.length) {
      return Response.json(
        { error: `密钥仍被 ${r.usedBy.length} 台机器使用（${r.usedBy.join('、')}），请先给它们换成其他凭据`, usedBy: r.usedBy },
        { status: 409 },
      );
    }
    log({ action: 'key.delete', detail: delKeyId, outcome: r.deleted ? 'ok' : 'missing' });
    if (!r.deleted) throw new HttpError(404, `密钥不存在: ${delKeyId}`);
    return Response.json({ ok: true });
  }

  const installId =
    req.method === 'POST' ? pathId(url.pathname, /^\/v1\/admin\/keys\/([^/]+)\/install$/, isKeyId, '密钥 id 非法') : null;
  if (installId) {
    const b = await readJson(req);
    const connection = connParam(b.connection);
    const switchAuth = optBool(b.switchAuth, 'switchAuth') ?? true;
    const k = await getKey(env, installId);
    if (!k) throw new HttpError(404, `密钥不存在: ${installId}`);
    const installHead = `${k.name} ${k.fingerprint}`;
    const r = await audited(
      env,
      ctx,
      actor,
      { action: 'key.install', connection, detail: switchAuth ? `${installHead}（验证后切换登录方式）` : installHead },
      async () => await stubFor(env, connection).installKey({ connection, keyId: installId, scope: scopeOf(actor) }),
      (r) => (r.ok ? `installed=${r.installed} verified` : failOutcome(r)),
    );
    if (!r.ok) return failResponse(r);
    let switched = false;
    if (switchAuth) {
      const row = await getConn(env, connection);
      if (!row) throw new HttpError(404, `连接不存在: ${connection}`);
      if (row.key_id !== installId) {
        try {
          // 带上读到的 updated_at：期间有人改过这台机器就不覆盖
          await upsertConn(env, connection, { ...rowToInput(row), keyId: installId, expectedUpdatedAt: row.updated_at }, row);
        } catch (e) {
          if (e instanceof InputError) throw new HttpError(400, e.message);
          if (e instanceof ConnConflictError) {
            throw new HttpError(409, '公钥已装好，但这台机器刚被别人改过，没有切换登录方式，请刷新后再切换');
          }
          throw e;
        }
        // 凭据变了：按旧凭据建立的缓存连接和终端（含经它当跳板的）断开
        await closeConnAndDependents(env, connection);
        log({ action: 'conn.update', connection, detail: `登录方式切换为密钥库密钥 ${k.name}`, outcome: 'ok' });
      }
      switched = true;
    }
    return Response.json({ ok: true, installed: r.installed, verified: true, switched });
  }

  // ---------- API token ----------
  if (key === 'GET /v1/admin/tokens') {
    const rows = await listTokenRows(env);
    const issued = rows.map(tokenPublic);
    // Worker Secret 里的静态 token 没有范围限制
    const fromSecret = envTokenNames(env).map((name) => ({
      id: null,
      name,
      prefix: null,
      source: 'secret' as const,
      createdAt: null,
      createdBy: null,
      lastUsedAt: null,
      revokedAt: null,
      connections: null,
      commandWhitelist: [] as string[],
      commandBlacklist: [] as string[],
      expiresAt: null,
      maxUses: null,
      useCount: null,
    }));
    return Response.json([...issued, ...fromSecret]);
  }

  if (key === 'POST /v1/admin/tokens') {
    const b = await readJson(req, 256 * 1024);
    const nameErr = validateLabel(b.name, 'token 名');
    if (nameErr) throw new HttpError(400, nameErr);
    const name = b.name as string;
    // 走 MCP 时的身份是「名字/mcp」，名字里带 / 会和别的令牌的 MCP 身份撞上
    if (name.includes('/')) throw new HttpError(400, 'token 名不能包含 /');
    // 经单点登录的管理员在审计里就是邮箱，令牌名带 @ 会和他们的身份看成同一个
    if (name.includes('@')) throw new HttpError(400, 'token 名不能包含 @');
    // oauth: 开头的是 OAuth 授权在审计里的身份名（oauth.ts），令牌不能起成这样冒充它
    if (actorNameKey(name).startsWith(OAUTH_ACTOR_PREFIX)) throw new HttpError(400, `token 名不能以 ${OAUTH_ACTOR_PREFIX} 开头`);
    if (name === 'admin' || envTokenNames(env).includes(name)) {
      throw new HttpError(409, `名字 ${name} 已被管理 token 或 Worker Secret API_TOKENS 使用`);
    }
    // system 是定时清理的身份；和某条身份别名的显示名一样的，审计里也分不清
    if (RESERVED_ACTOR_NAMES.includes(actorNameKey(name))) throw new HttpError(409, `名字 ${name} 是网关自己的身份名`);
    if ((await getActorAliases(env)).some((a) => actorNameKey(a.name) === actorNameKey(name))) {
      throw new HttpError(409, `名字 ${name} 和一条身份别名的显示名相同`);
    }
    const input = validateScopeInput(b);
    if (typeof input === 'string') throw new HttpError(400, input);
    const limits = validateTokenLimits(b, Date.now());
    if (typeof limits === 'string') throw new HttpError(400, limits);
    // 没传就是不限：全部机器、没有黑白名单、永不过期、次数不限
    const scope: TokenScope = {
      connections: input.connections ?? null,
      commandWhitelist: input.commandWhitelist ?? [],
      commandBlacklist: input.commandBlacklist ?? [],
    };
    await assertConnsExist(env, scope.connections);
    const token = 'cfs_' + b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    if (!ISSUED_TOKEN_RE.test(token)) throw new Error('token 格式异常');
    const row = {
      id: randomId('t_', 9),
      name,
      token_hash: await tokenHash(token),
      prefix: token.slice(0, 8),
      created_at: Date.now(),
      created_by: actor.name,
      expires_at: limits.expiresAt ?? null,
      max_uses: limits.maxUses ?? null,
    };
    try {
      await insertToken(env, row, scope);
    } catch (e) {
      if (e instanceof ConflictError) throw new HttpError(409, e.message);
      if (e instanceof ScopeGoneError) throw new HttpError(400, '指定的机器已不存在，请刷新后重试');
      throw e;
    }
    log({
      action: 'token.create',
      detail: createDetail(name, row.prefix, scopeSummary(scope), row.expires_at, row.max_uses),
      outcome: 'ok',
    });
    return Response.json(
      {
        id: row.id,
        name,
        prefix: row.prefix,
        token,
        createdAt: row.created_at,
        ...scope,
        expiresAt: row.expires_at,
        maxUses: row.max_uses,
        useCount: 0,
      },
      { status: 201 },
    );
  }

  // 修改范围（能访问的机器、token 自己的命令黑白名单）、有效期和次数上限。下一次用这个 token 的请求就按新的算。
  // 已过期的可以延长有效期；已用次数不能改
  const patchTokenId =
    req.method === 'PATCH' ? pathId(url.pathname, /^\/v1\/admin\/tokens\/([^/]+)$/, isTokenId, 'token id 非法') : null;
  if (patchTokenId) {
    const b = await readJson(req, 256 * 1024);
    if (b.name !== undefined) throw new HttpError(400, 'token 名不能修改');
    if (b.useCount !== undefined) throw new HttpError(400, '已用次数不能修改');
    const scopePatch = validateScopeInput(b);
    if (typeof scopePatch === 'string') throw new HttpError(400, scopePatch);
    const limits = validateTokenLimits(b, Date.now());
    if (typeof limits === 'string') throw new HttpError(400, limits);
    const patch = { ...scopePatch, ...limits };
    if (Object.values(patch).every((v) => v === undefined)) {
      throw new HttpError(400, '至少要提供 connections、commandWhitelist、commandBlacklist、expiresAt、maxUses 之一');
    }
    const gone = (r: TokenRow | null): never => {
      if (!r) throw new HttpError(404, `token 不存在: ${patchTokenId}`);
      throw new HttpError(409, `token 已吊销，不能修改: ${r.name}`);
    };
    const before = await getTokenRow(env, patchTokenId);
    if (!before || before.revoked_at !== null) return gone(before);
    await assertConnsExist(env, patch.connections);
    const after = await updateToken(env, patchTokenId, patch);
    if (!after) {
      // 校验之后、写入之前被吊销了，或者范围里的机器刚被删
      const now = await getTokenRow(env, patchTokenId);
      if (!now || now.revoked_at !== null) return gone(now);
      throw new HttpError(400, '指定的机器已不存在，请刷新后重试');
    }
    // 范围收了（或者改了）：这个令牌开的后台命令是按旧范围放行的，停掉
    const scopeChanged =
      before.connections !== after.connections ||
      before.command_whitelist !== after.command_whitelist ||
      before.command_blacklist !== after.command_blacklist;
    const jobs = scopeChanged ? await revokeTokenJobs(env, after.name) : { stopped: 0, failed: 0 };
    log({ action: 'token.update', detail: withJobsNote(updateDetail(before, after), jobs), outcome: 'ok' });
    return Response.json({ ...tokenPublic(after), ...(scopeChanged ? { stoppedJobs: jobs.stopped, jobsNotStopped: jobs.failed } : {}) });
  }

  const tokenId =
    req.method === 'DELETE' ? pathId(url.pathname, /^\/v1\/admin\/tokens\/([^/]+)$/, isTokenId, 'token id 非法') : null;
  if (tokenId) {
    const r = await revokeToken(env, tokenId);
    // 吊销之后它开的后台命令不再接着跑（最长能跑 4 小时）。吊销本身已经生效，命令没停成只在审计和返回里写明
    const jobs = r ? await revokeTokenJobs(env, r.name) : { stopped: 0, failed: 0 };
    log({ action: 'token.revoke', detail: r ? withJobsNote(`${r.name} ${r.prefix}…`, jobs) : tokenId, outcome: r ? 'ok' : 'missing' });
    if (!r) throw new HttpError(404, `token 不存在或已吊销: ${tokenId}`);
    return Response.json({ ok: true, stoppedJobs: jobs.stopped, jobsNotStopped: jobs.failed });
  }

  // 删掉已吊销的令牌，从列表里去掉。没吊销的要先吊销；审计记录不动
  const purgeTokenId =
    req.method === 'POST' ? pathId(url.pathname, /^\/v1\/admin\/tokens\/([^/]+)\/purge$/, isTokenId, 'token id 非法') : null;
  if (purgeTokenId) {
    const r = await deleteRevokedToken(env, purgeTokenId);
    if (!r) {
      const now = await getTokenRow(env, purgeTokenId);
      if (now) throw new HttpError(409, `token 还没吊销，先吊销再删除: ${now.name}`);
      log({ action: 'token.delete', detail: purgeTokenId, outcome: 'missing' });
      throw new HttpError(404, `token 不存在: ${purgeTokenId}`);
    }
    log({ action: 'token.delete', detail: `${r.name} ${r.prefix}…`, outcome: 'ok' });
    return Response.json({ ok: true });
  }

  // ---------- 主机 CA ----------
  if (key === 'GET /v1/admin/host-cas') {
    return Response.json((await listHostCas(env)).map(hostCaPublic));
  }

  if (key === 'POST /v1/admin/host-cas') {
    const b = await readJson(req, 64 * 1024);
    const nameErr = validateLabel(b.name, '名称');
    if (nameErr) throw new HttpError(400, nameErr);
    const name = b.name as string;
    let parsed: ReturnType<typeof parseCaLine>;
    try {
      parsed = parseCaLine(strParam(b.publicKey, 'publicKey'));
    } catch (e) {
      if (e instanceof CertError) throw new HttpError(400, e.message);
      throw e;
    }
    // 主机名单：请求里给了就用请求的，没给就用 @cert-authority 行里的。两种来源走同一套校验：
    // 这里不支持 OpenSSH 的 !排除 和 [主机]:端口 写法，悄悄收下的话 CA 负责的范围会和管理员写的不一样
    const rawHosts = b.hosts === undefined || b.hosts === null ? parsed.hosts : b.hosts;
    const hosts = rawHosts === null ? null : hostPatterns(rawHosts);
    if (!hosts || !hosts.length) throw new HttpError(400, 'hosts 必须写这把 CA 负责哪些主机（如 *.example.com、10.0.0.*，全部写 *）');
    const publicKey = `${parsed.keyType} ${b64encode(parsed.key)}`;
    const row = {
      id: randomId('hca_'),
      name,
      key_type: parsed.keyType,
      public_key: publicKey,
      fingerprint: fingerprintOf(parsed.key),
      hosts: JSON.stringify(hosts),
      comment: parsed.comment,
      added_at: Date.now(),
      added_by: actor.name,
    };
    // 重复的先挡掉，不留一条失败的审计；并发登记由唯一约束兜底
    if ((await listHostCas(env)).some((c) => c.name === name || c.fingerprint === row.fingerprint)) {
      throw new HttpError(409, '同名的主机 CA、或者同一把 CA 公钥已经登记过了');
    }
    // 登记 CA 等于信任它签的所有主机，和登记指纹一样先审计再写
    await audited(
      env,
      ctx,
      actor,
      { action: 'host-ca.add', detail: `${name} ${row.key_type} ${row.fingerprint} 负责 ${hosts.join(', ')}` },
      async () => {
        try {
          await insertHostCa(env, row);
        } catch (e) {
          if (e instanceof InputError) throw new HttpError(409, e.message);
          throw e;
        }
      },
      () => 'ok',
    );
    return Response.json(hostCaPublic(row), { status: 201 });
  }

  const hostCaId =
    req.method === 'DELETE' ? pathId(url.pathname, /^\/v1\/admin\/host-cas\/([^/]+)$/, isHostCaId, 'id 非法') : null;
  if (hostCaId) {
    const r = await deleteHostCa(env, hostCaId);
    if (!r) {
      log({ action: 'host-ca.delete', detail: hostCaId, outcome: 'missing' });
      throw new HttpError(404, `主机 CA 不存在: ${hostCaId}`);
    }
    // 凭这把 CA 认下来的缓存连接一并断开（连同经它们的机器）。CA 已经删了、重试删除只会 404，
    // 所以没断掉的要记进审计、告诉调用方：这些连接还开着，到空闲超时或终端关闭才断
    let closeFailed: string[] | null;
    try {
      closeFailed = await closeHostsMatching(env, JSON.parse(r.hosts) as string[]);
    } catch (e) {
      console.error('host-ca delete: closing sessions failed', (e as Error)?.message);
      closeFailed = null;
    }
    const left = closeFailed === null ? 'unknown' : String(closeFailed.length);
    log({ action: 'host-ca.delete', detail: `${r.name} ${r.fingerprint}`, outcome: left === '0' ? 'ok' : `ok close-failed=${left}` });
    return Response.json({ ok: true, ...(left === '0' ? {} : { closeFailed: closeFailed ?? [], closeIncomplete: true }) });
  }

  // ---------- 测试连接 ----------
  if (key === 'POST /v1/admin/test') {
    const b = await readJson(req);
    const connection = connParam(b.connection);
    // 顺带读系统和架构：要执行 uname -m、读文件，按「先审计再执行」先写 started
    if (optBool(b.sysinfo, 'sysinfo')) {
      const r = await testWithSysinfo(env, ctx, actor, connection, '测试连接并读取系统信息');
      return r.ok ? Response.json(r) : failResponse(r);
    }
    const t0 = Date.now();
    const r = await stubFor(env, connection).testConnection({ connection, scope: scopeOf(actor) });
    log({
      action: 'test',
      connection,
      outcome: r.ok ? `ok ${r.latencyMs}ms` : failOutcome(r),
      durationMs: Date.now() - t0,
    });
    return r.ok ? Response.json(r) : failResponse(r);
  }

  // ---------- 保存前测试 / 登记 ----------
  if (key === 'POST /v1/admin/test-draft' || key === 'POST /v1/admin/trust-draft') {
    const b = await readJson(req, 256 * 1024);
    const draft = await draftParams(env, b);
    const stub = env.SESSIONS.get(env.SESSIONS.newUniqueId());
    const label = draft.name || draft.existing || `${draft.username}@${draft.host}:${draft.port}`;
    if (key === 'POST /v1/admin/test-draft') {
      const t0 = Date.now();
      const r = await stub.testDraft(draft);
      log({
        action: 'test',
        connection: draft.existing,
        detail: draft.jumpHosts.length
          ? `保存前测试 ${label}（经 ${draft.jumpHosts.join(' → ')}）`
          : draft.network
            ? `保存前测试 ${label}（经网络 ${draft.network}）`
            : `保存前测试 ${label}`,
        outcome: r.ok ? `ok ${r.latencyMs}ms` : failOutcome(r),
        durationMs: Date.now() - t0,
      });
      return r.ok ? Response.json(r) : failResponse(r);
    }
    // 要登记的那一跳单独放在 trust 里：表单本身的 host / port 是目标机的，不能混用
    const tr = b.trust;
    if (!tr || typeof tr !== 'object' || Array.isArray(tr)) throw new HttpError(400, 'trust 必须是 {host, port, fingerprint, keyType?}');
    const t = tr as Record<string, unknown>;
    const fp = normalizeFingerprint(strParam(t.fingerprint, 'trust.fingerprint'));
    if (!fp) throw new HttpError(400, 'trust.fingerprint 必须是完整的 SHA256:... 指纹');
    if (t.keyType !== undefined && !isHostKeyType(t.keyType)) throw new HttpError(400, 'trust.keyType 不支持');
    const keyType = t.keyType as string | undefined;
    const host = strParam(t.host, 'trust.host');
    const port = intParam(t.port, 'trust.port', 1, 65535);
    const r = await audited(
      env,
      ctx,
      actor,
      { action: 'trust-host', connection: draft.existing, detail: `保存前登记 ${host}:${port} ${keyType ?? ''} ${fp}` },
      async () => await stub.trustDraft({ ...draft, trust: { host, port, fingerprint: fp, keyType }, by: actor.name }),
      (r) => (r.ok ? r.result : failOutcome(r)),
    );
    return r.ok ? Response.json(r) : failResponse(r);
  }

  // ---------- 终端票据 ----------
  if (key === 'POST /v1/admin/shell/ticket') {
    const b = await readJson(req);
    const connection = connParam(b.connection);
    const row = await getConn(env, connection);
    if (!row) throw new HttpError(404, `连接不存在: ${connection}`);
    // 黑白名单只约束 exec（命令面板、CLI、MCP）；终端只有管理员能开，输入的命令逐条记审计
    const expiresAt = Date.now() + TICKET_TTL;
    const ticket = await signTicket(env, { c: connection, a: actor.name, n: randomId('', 16), e: expiresAt });
    return Response.json({ ticket, expiresAt });
  }

  return null;
}
