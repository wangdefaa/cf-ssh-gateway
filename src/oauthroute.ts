// OAuth 的 HTTP 入口：两份发现文档、令牌接口、授权页，以及管理网页用的批准、拒绝、列出和吊销接口。
// 协议和存储的逻辑在 oauth.ts；谁能批准、范围怎么定见 docs/security.md 的「OAuth 授权」。
import type { Env } from './env';
import type { Actor } from './auth';
import { accessMisconfigured } from './auth';
import { type AuditEntry, audit } from './db';
import { assertConnsExist, envTokenNames, isoTime, scopeSummary } from './admin';
import { actorNameKey } from './aliases';
import { getActorAliases } from './settings';
import { randomId } from './crypto';
import { HttpError, audited, readJson, revokeTokenJobs, withJobsNote } from './http';
import {
  ASM_PATH,
  CODE_TTL_MS,
  GRANT_ID_RE,
  MCP_PATH,
  OAuthError,
  PRM_PATH,
  TOKEN_PATH,
  type AuthorizeRequest,
  type CimdOptions,
  type GrantRow,
  type RevokeReason,
  type TokenResult,
  activeTokenNamed,
  authorizationServerMetadata,
  createGrantWithCode,
  deleteRevokedGrant,
  exchangeCode,
  fetchClientMetadata,
  getGrant,
  listGrants,
  mcpResource,
  oauthActorName,
  parseAuthorizeRequest,
  parseTokenForm,
  protectedResourceMetadata,
  redirectWith,
  refreshTokens,
  revokeGrant,
} from './oauth';
import { validateLabel, validateScopeInput, validateTokenLimits } from './policy';
import { type TokenScope, scopeFromRow } from './scope';

type Log = (e: Omit<AuditEntry, 'actor'>) => void;

const NO_STORE = { 'Cache-Control': 'no-store', Pragma: 'no-cache' };
const TOKEN_BODY_MAX = 16 * 1024;
const LOOPBACK = new Set(['127.0.0.1', 'localhost', '[::1]']);

function hostOf(u: string): string {
  try {
    return new URL(u).host;
  } catch {
    return u;
  }
}

// ---------- 发现文档和令牌接口（不经鉴权，也不验 Access JWT） ----------

function metadata(req: Request, doc: Record<string, unknown>): Response {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
  }
  return Response.json(doc, { headers: NO_STORE });
}

function tokenError(error: string, description: string, status = 400): Response {
  return Response.json({ error, error_description: description }, { status, headers: NO_STORE });
}

/** 令牌接口顺带吊销了授权（授权码或刷新令牌被重用、授权码校验没过）：停掉它开的后台命令，记一条审计 */
async function afterAutoRevoke(env: Env, grant: GrantRow, reason: RevokeReason): Promise<void> {
  const jobs = await revokeTokenJobs(env, oauthActorName(grant.name));
  const why =
    reason === 'code-reuse'
      ? `${grant.name}：授权码被用了第二次，授权已吊销`
      : reason === 'refresh-reuse'
        ? `${grant.name}：换掉的刷新令牌又被拿来用，授权已吊销`
        : `${grant.name}：授权码校验没通过，授权已作废`;
  await audit(env, { actor: 'system', action: 'oauth.revoke', detail: withJobsNote(why, jobs), outcome: 'ok' });
}

/**
 * 读请求体，最多 max 字节，超了返回 null。边读边数，不把整个请求体收进内存：
 * 令牌接口不用登录就能调，不带 Content-Length 的大包也要在这里截住
 */
async function readCappedBody(req: Request, max: number): Promise<string | null> {
  if (Number(req.headers.get('content-length') || 0) > max) return null;
  if (!req.body) return '';
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return new TextDecoder().decode(all);
}

async function tokenEndpoint(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  if (req.method !== 'POST') return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'POST' } });
  const type = (req.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/x-www-form-urlencoded') {
    return tokenError('invalid_request', 'Content-Type must be application/x-www-form-urlencoded');
  }
  const body = await readCappedBody(req, TOKEN_BODY_MAX);
  if (body === null) return tokenError('invalid_request', 'request body too large');
  const f = parseTokenForm(body);
  if (!f) return tokenError('invalid_request', 'a parameter is repeated');

  const now = Date.now();
  let r: TokenResult;
  try {
    if (f.grant_type === 'authorization_code') {
      r = await exchangeCode(
        env.DB,
        { code: f.code, clientId: f.client_id, redirectUri: f.redirect_uri, codeVerifier: f.code_verifier, resource: f.resource },
        now,
      );
    } else if (f.grant_type === 'refresh_token') {
      r = await refreshTokens(env.DB, { refreshToken: f.refresh_token, clientId: f.client_id, resource: f.resource }, now);
    } else {
      return tokenError('unsupported_grant_type', 'grant_type must be authorization_code or refresh_token');
    }
  } catch (err) {
    console.error('oauth token endpoint failed', f.grant_type, (err as Error)?.message);
    return tokenError('server_error', 'internal error', 500);
  }
  if (!r.ok) {
    if (r.revoked) ctx.waitUntil(afterAutoRevoke(env, r.revoked.grant, r.revoked.reason));
    return tokenError(r.error, r.description);
  }
  if (r.first) {
    ctx.waitUntil(
      audit(env, {
        actor: oauthActorName(r.grant.name),
        action: 'oauth.connect',
        detail: `${r.grant.name}（客户端 ${hostOf(r.grant.client_id)}）`,
        outcome: 'ok',
      }),
    );
  }
  return Response.json(
    { access_token: r.accessToken, token_type: 'Bearer', expires_in: r.expiresIn, refresh_token: r.refreshToken },
    { headers: NO_STORE },
  );
}

/**
 * 两份发现文档和令牌接口。claude.ai 的服务器来取，带不了 Access 凭证，也没有网关令牌：
 * 发现文档本来就是公开内容；令牌接口只认一次性授权码（加 PKCE）和刷新令牌。不是这几个路径返回 null
 */
export async function oauthPublicRoute(req: Request, env: Env, ctx: ExecutionContext, url: URL): Promise<Response | null> {
  const p = url.pathname;
  const isMeta = p === PRM_PATH || p === PRM_PATH + MCP_PATH || p === ASM_PATH;
  if (!isMeta && p !== TOKEN_PATH) return null;
  // Access 只配了一半时整个网关拒绝服务，这里也一样
  const bad = accessMisconfigured(env);
  if (bad) return bad;
  if (p === TOKEN_PATH) return tokenEndpoint(req, env, ctx);
  return metadata(req, p === ASM_PATH ? authorizationServerMetadata(url.origin) : protectedResourceMetadata(url.origin));
}

// ---------- 授权页 ----------

/**
 * GET /oauth/authorize：返回管理网页的外壳（和首页是同一份 index.html），页面自己读地址里的参数、要求管理员登录。
 * 调用方已经做过 Access 校验。和别的页面只差一个响应头：不带 Cross-Origin-Opener-Policy。
 * claude.ai 用弹窗打开这个地址，带着 same-origin 弹窗会和它断开联系，授权完回不去。
 * 防嵌入的 frame-ancestors 'none'、X-Frame-Options 和其余 CSP 照旧（来自 public/_headers），拿不到就拒绝出页面
 */
export async function authorizePage(req: Request, env: Env): Promise<Response> {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    return new Response('Method Not Allowed', { status: 405, headers: { Allow: 'GET, HEAD' } });
  }
  const res = await env.ASSETS.fetch(new Request(new URL('/', req.url), { method: 'GET' }));
  const headers = new Headers(res.headers);
  if (res.status !== 200 || !/frame-ancestors 'none'/.test(headers.get('Content-Security-Policy') || '')) {
    console.error('oauth authorize page: unexpected asset response', res.status);
    return Response.json({ error: '网关内部错误' }, { status: 500 });
  }
  headers.delete('Cross-Origin-Opener-Policy');
  headers.set('Cache-Control', 'no-store');
  headers.delete('ETag');
  return new Response(req.method === 'HEAD' ? null : res.body, { status: 200, headers });
}

// ---------- 管理网页用的接口（/v1/admin/oauth/…，只有管理身份能调） ----------

/** 授权列表里的一条（不含任何哈希） */
function grantPublic(r: GrantRow) {
  const scope = scopeFromRow(r);
  return {
    id: r.id,
    name: r.name,
    actor: oauthActorName(r.name),
    clientId: r.client_id,
    clientHost: hostOf(r.client_id),
    redirectUri: r.redirect_uri,
    resource: r.resource,
    createdAt: r.created_at,
    createdBy: r.created_by,
    activatedAt: r.activated_at,
    expiresAt: r.expires_at,
    lastUsedAt: r.last_used_at,
    revokedAt: r.revoked_at,
    revokedReason: r.revoked_reason,
    connections: scope.connections,
    commandWhitelist: scope.commandWhitelist,
    commandBlacklist: scope.commandBlacklist,
  };
}

/**
 * 本地开发和 e2e：.dev.vars 的 OAUTH_CIMD_FIXTURE 放一份客户端元数据文档，代替联网去 claude.ai 取。
 * 只在请求打到回环地址（wrangler dev）时生效；client_id 和回调地址的允许列表照样写死，不因此放宽。线上不要配
 */
function cimdOptions(env: Env, url: URL): CimdOptions {
  const fixture = env.OAUTH_CIMD_FIXTURE;
  if (!fixture || !LOOPBACK.has(url.hostname)) return {};
  return { fetch: async () => new Response(fixture, { headers: { 'content-type': 'application/json' } }) };
}

function objectField(b: Record<string, unknown>, field: string): Record<string, unknown> {
  const v = b[field];
  if (!v || typeof v !== 'object' || Array.isArray(v)) throw new HttpError(400, `${field} 必须是对象`);
  return v as Record<string, unknown>;
}

/** 校验授权页转交过来的授权请求参数；不合规的报 400（页面上原样显示，不会跳回客户端） */
function authorizeRequest(b: Record<string, unknown>, url: URL): AuthorizeRequest {
  try {
    return parseAuthorizeRequest(objectField(b, 'request'), mcpResource(url.origin));
  } catch (e) {
    if (e instanceof OAuthError) throw new HttpError(400, e.message);
    throw e;
  }
}

async function clientMetadata(env: Env, url: URL, ar: AuthorizeRequest) {
  try {
    return await fetchClientMetadata(ar.clientId, ar.redirectUri, cimdOptions(env, url));
  } catch (e) {
    if (e instanceof OAuthError) throw new HttpError(400, e.message);
    throw e;
  }
}

/** oauth.authorize 的审计内容：名字、客户端的主机名，再写有限制的范围和有效期。每种组合整句写出来 */
function authorizeDetail(name: string, clientHost: string, scope: string, expiresAt: number | null): string {
  if (scope && expiresAt !== null) return `${name}（客户端 ${clientHost}） ${scope}；有效期至 ${isoTime(expiresAt)}`;
  if (scope) return `${name}（客户端 ${clientHost}） ${scope}`;
  if (expiresAt !== null) return `${name}（客户端 ${clientHost}） 有效期至 ${isoTime(expiresAt)}`;
  return `${name}（客户端 ${clientHost}）`;
}

function grantIdOf(pathname: string, re: RegExp): string | null {
  const m = re.exec(pathname);
  if (!m) return null;
  let id: string;
  try {
    id = decodeURIComponent(m[1]);
  } catch {
    throw new HttpError(400, '授权 id 非法');
  }
  if (!GRANT_ID_RE.test(id)) throw new HttpError(400, '授权 id 非法');
  return id;
}

export async function oauthAdminRoute(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  url: URL,
  log: Log,
): Promise<Response | null> {
  const key = `${req.method} ${url.pathname}`;

  // 授权页打开时先问一次：这个请求合不合规、客户端是谁、要跳回哪里。只读，不留记录
  if (key === 'POST /v1/admin/oauth/authorize/check') {
    const b = await readJson(req, 32 * 1024);
    const ar = authorizeRequest(b, url);
    const meta = await clientMetadata(env, url, ar);
    // 占着名字的：已经连上的，和刚批准、授权码还没过期的（另一位管理员正在连，推荐名要避开，免得把他那条顶掉）
    const now = Date.now();
    const taken = (await listGrants(env.DB))
      .filter((g) => g.revoked_at === null && (g.activated_at !== null || g.created_at + CODE_TTL_MS > now))
      .map((g) => g.name);
    let suggested = 'claude-ai';
    for (let i = 2; taken.includes(suggested); i++) suggested = `claude-ai-${i}`;
    return Response.json(
      {
        client: { id: ar.clientId, host: hostOf(ar.clientId), name: meta.clientName },
        redirect: { uri: ar.redirectUri, host: hostOf(ar.redirectUri) },
        resource: ar.resource,
        suggestedName: suggested,
        takenNames: taken,
      },
      { headers: NO_STORE },
    );
  }

  // 批准：先写审计（写不进去就拒绝），再写授权记录和一次性授权码，返回带授权码的回调地址让页面跳过去
  if (key === 'POST /v1/admin/oauth/authorize') {
    const b = await readJson(req, 256 * 1024);
    const ar = authorizeRequest(b, url);
    const g = objectField(b, 'grant');
    const nameErr = validateLabel(g.name, '授权名');
    if (nameErr) throw new HttpError(400, nameErr);
    const name = g.name as string;
    // 和令牌名一样：/ 会和 MCP 身份的 /mcp 混，@ 会被看成邮箱
    if (name.includes('/') || name.includes('@')) throw new HttpError(400, '授权名不能包含 / 或 @');
    if (g.maxUses !== undefined && g.maxUses !== null) throw new HttpError(400, 'OAuth 授权不支持次数上限');
    // 升级前签发的令牌、API_TOKENS 里的名字、身份别名的显示名可能本来就叫 oauth:xxx：授权不能和它们撞成同一个身份
    const actorKey = actorNameKey(oauthActorName(name));
    if (
      envTokenNames(env).some((n) => actorNameKey(n) === actorKey) ||
      (await getActorAliases(env)).some((a) => actorNameKey(a.name) === actorKey) ||
      (await activeTokenNamed(env.DB, actorKey))
    ) {
      throw new HttpError(409, `已有令牌或身份别名叫 ${oauthActorName(name)}，换一个授权名`);
    }
    // 范围和有效期必须写明（不限传 null）：漏传不能变成「全部机器、永不过期」
    if (!('connections' in g) || !('expiresAt' in g)) {
      throw new HttpError(400, '批准时要写明机器范围 connections 和有效期 expiresAt，不限传 null');
    }
    const input = validateScopeInput(g);
    if (typeof input === 'string') throw new HttpError(400, input);
    const limits = validateTokenLimits({ expiresAt: g.expiresAt }, Date.now());
    if (typeof limits === 'string') throw new HttpError(400, limits);
    // null 是不限：全部机器、永不过期；黑白名单没传就是没有
    const scope: TokenScope = {
      connections: input.connections ?? null,
      commandWhitelist: input.commandWhitelist ?? [],
      commandBlacklist: input.commandBlacklist ?? [],
    };
    const expiresAt = limits.expiresAt ?? null;
    await assertConnsExist(env, scope.connections);
    await clientMetadata(env, url, ar);
    const id = randomId('og_', 9);
    const taken = `已有同名的有效授权: ${name}`;
    const gone = '指定的机器已不存在，请刷新后重试';
    const r = await audited(
      env,
      ctx,
      actor,
      { action: 'oauth.authorize', detail: authorizeDetail(name, hostOf(ar.clientId), scopeSummary(scope), expiresAt) },
      async () =>
        await createGrantWithCode(
          env.DB,
          {
            id,
            name,
            clientId: ar.clientId,
            redirectUri: ar.redirectUri,
            resource: ar.resource,
            codeChallenge: ar.codeChallenge,
            createdBy: actor.name,
            expiresAt,
            scope,
          },
          Date.now(),
        ),
      (r) => (r.ok ? 'ok' : r.reason === 'name-taken' ? `error 409: ${taken}` : `error 400: ${gone}`),
    );
    if (!r.ok) throw r.reason === 'name-taken' ? new HttpError(409, taken) : new HttpError(400, gone);
    return Response.json(
      { id, name, redirectTo: redirectWith(ar.redirectUri, { code: r.code, state: ar.state, iss: url.origin }), codeExpiresAt: r.codeExpiresAt },
      { status: 201, headers: NO_STORE },
    );
  }

  // 拒绝：只跳回允许列表里的回调地址，带 access_denied
  if (key === 'POST /v1/admin/oauth/authorize/deny') {
    const b = await readJson(req, 32 * 1024);
    const ar = authorizeRequest(b, url);
    log({ action: 'oauth.deny', detail: `客户端 ${hostOf(ar.clientId)}`, outcome: 'ok' });
    return Response.json(
      { redirectTo: redirectWith(ar.redirectUri, { error: 'access_denied', state: ar.state, iss: url.origin }) },
      { headers: NO_STORE },
    );
  }

  if (key === 'GET /v1/admin/oauth/grants') {
    return Response.json((await listGrants(env.DB)).map(grantPublic));
  }

  // 吊销：下一次请求就 401，它开的后台命令停掉
  const revokeId = req.method === 'DELETE' ? grantIdOf(url.pathname, /^\/v1\/admin\/oauth\/grants\/([^/]+)$/) : null;
  if (revokeId) {
    const r = await revokeGrant(env.DB, revokeId, 'admin', Date.now());
    const jobs = r ? await revokeTokenJobs(env, oauthActorName(r.name)) : { stopped: 0, failed: 0 };
    log({ action: 'oauth.revoke', detail: r ? withJobsNote(r.name, jobs) : revokeId, outcome: r ? 'ok' : 'missing' });
    if (!r) throw new HttpError(404, `授权不存在或已吊销: ${revokeId}`);
    return Response.json({ ok: true, stoppedJobs: jobs.stopped, jobsNotStopped: jobs.failed });
  }

  // 删掉已吊销的授权，从列表里去掉。没吊销的要先吊销；审计记录不动
  const purgeId = req.method === 'POST' ? grantIdOf(url.pathname, /^\/v1\/admin\/oauth\/grants\/([^/]+)\/purge$/) : null;
  if (purgeId) {
    const r = await deleteRevokedGrant(env.DB, purgeId);
    if (!r) {
      const now = await getGrant(env.DB, purgeId);
      if (now) throw new HttpError(409, `授权还没吊销，先吊销再删除: ${now.name}`);
      log({ action: 'oauth.delete', detail: purgeId, outcome: 'missing' });
      throw new HttpError(404, `授权不存在: ${purgeId}`);
    }
    log({ action: 'oauth.delete', detail: r.name, outcome: 'ok' });
    return Response.json({ ok: true });
  }

  return null;
}
