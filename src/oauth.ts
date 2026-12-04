// 网关自己当 OAuth 授权服务器（给 claude.ai 自定义连接器用）：发现文档、授权请求和客户端元数据文档的校验、
// PKCE、授权码和令牌的签发与轮换。HTTP 入口在 oauthroute.ts，鉴权在 auth.ts。
//
// 只认 Anthropic 托管的那一份客户端（Client ID Metadata Document），不开动态注册，不支持本机回调：
// 本机的 Claude Code 和 cfssh 继续用网页签发的令牌。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

import type { ScopeColumns, TokenScope } from './scope';

// ---------- 常量 ----------

/** 授权码、访问令牌、刷新令牌：各自的前缀 + 32 字节的 base64url，和网页签发令牌的 cfs_ 区分开 */
export const AUTH_CODE_RE = /^cfc_[A-Za-z0-9_-]{43}$/;
export const ACCESS_TOKEN_RE = /^cfo_[A-Za-z0-9_-]{43}$/;
export const REFRESH_TOKEN_RE = /^cfr_[A-Za-z0-9_-]{43}$/;
export const GRANT_ID_RE = /^og_[A-Za-z0-9_-]{8,64}$/;

export const CODE_TTL_MS = 60_000;
export const ACCESS_TTL_MS = 3_600_000;
/** 刷新令牌闲置这么久就失效（每次轮换重新算），不会超过授权自己的有效期 */
export const REFRESH_TTL_MS = 30 * 86_400_000;

export interface OAuthClient {
  clientId: string;
  redirectUris: readonly string[];
}

/**
 * 允许的客户端：只有 Anthropic 给 claude.ai（网页、桌面、手机）托管的那一份，回调地址也只有一个。
 * Claude Code 的那份（回调在本机）不在这里
 */
export const OAUTH_CLIENTS: readonly OAuthClient[] = [
  {
    clientId: 'https://claude.ai/oauth/mcp-oauth-client-metadata',
    redirectUris: ['https://claude.ai/api/mcp/auth_callback'],
  },
];

/** 客户端元数据文档只从这些主机取 */
export const CIMD_HOSTS: readonly string[] = ['claude.ai'];
export const CIMD_TIMEOUT_MS = 5_000;
export const CIMD_MAX_BYTES = 64 * 1024;

export const PRM_PATH = '/.well-known/oauth-protected-resource';
export const ASM_PATH = '/.well-known/oauth-authorization-server';
export const AUTHORIZE_PATH = '/oauth/authorize';
export const TOKEN_PATH = '/oauth/token';
export const MCP_PATH = '/mcp';

/** 审计里的身份名：oauth: 加批准时起的名字 */
export const OAUTH_ACTOR_PREFIX = 'oauth:';

export function oauthActorName(name: string): string {
  return OAUTH_ACTOR_PREFIX + name;
}

/** OAuth 协议层面的错误：code 是规范里的错误码，message 给人看 */
export class OAuthError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

// ---------- 小工具 ----------

const enc = new TextEncoder();

function b64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function b64url(bytes: Uint8Array): string {
  return b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256(text: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(text)));
}

/** 授权码和令牌的存储形式：SHA-256 的 base64（本身有 256 位熵，不需要加盐慢哈希） */
export async function oauthHash(secret: string): Promise<string> {
  return b64(await sha256(secret));
}

function newSecret(prefix: string): string {
  return prefix + b64url(crypto.getRandomValues(new Uint8Array(32)));
}

// ---------- PKCE（只支持 S256） ----------

const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

export async function pkceChallenge(verifier: string): Promise<string> {
  return b64url(await sha256(verifier));
}

export async function pkceMatches(verifier: unknown, challenge: string): Promise<boolean> {
  if (typeof verifier !== 'string' || !PKCE_VERIFIER_RE.test(verifier)) return false;
  return (await pkceChallenge(verifier)) === challenge;
}

// ---------- 资源地址和发现文档 ----------

/** 规范写法：协议和主机小写、去掉默认端口和结尾的斜杠；带查询串、片段或用户名的不认 */
export function canonicalUrl(raw: string): string | null {
  if (typeof raw !== 'string' || raw.includes('#') || raw.includes('?')) return null;
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
  if (u.username || u.password) return null;
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, '')}`;
}

/** 这个网关的 MCP 资源地址，也就是填进 claude.ai 的那个 URL */
export function mcpResource(origin: string): string {
  return origin + MCP_PATH;
}

export function sameResource(given: string, expected: string): boolean {
  const c = canonicalUrl(given);
  return c !== null && c === canonicalUrl(expected);
}

/** RFC 9728 受保护资源元数据 */
export function protectedResourceMetadata(origin: string): Record<string, unknown> {
  return {
    resource: mcpResource(origin),
    authorization_servers: [origin],
    bearer_methods_supported: ['header'],
    resource_name: 'SSH Gateway',
  };
}

/**
 * RFC 8414 授权服务器元数据。client_id_metadata_document_supported 和 none 要同时声明，
 * Claude 才会用它托管的客户端元数据文档；不给 registration_endpoint，就没有动态注册
 */
export function authorizationServerMetadata(origin: string): Record<string, unknown> {
  return {
    issuer: origin,
    authorization_endpoint: origin + AUTHORIZE_PATH,
    token_endpoint: origin + TOKEN_PATH,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none'],
    code_challenge_methods_supported: ['S256'],
    client_id_metadata_document_supported: true,
    // 回调里带 iss（RFC 9207）：claude.ai 的连接器共用一个回调地址，客户端可以据此认出授权码是谁发的
    authorization_response_iss_parameter_supported: true,
  };
}

/** /mcp 返回 401 时的 WWW-Authenticate：Claude 靠 resource_metadata 找到上面两份文档 */
export function bearerChallenge(origin: string, error?: 'invalid_token'): string {
  const meta = `resource_metadata="${origin}${PRM_PATH}${MCP_PATH}"`;
  return error ? `Bearer error="${error}", ${meta}` : `Bearer ${meta}`;
}

// ---------- 授权请求 ----------

export interface AuthorizeRequest {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  /** 客户端带来的 state，原样带回去；没带是 null */
  state: string | null;
  /** 这次授权绑定的资源：就是网关自己的 MCP 地址 */
  resource: string;
}

const CONTROL = /[\u0000-\u001f\u007f]/;

/** 可选的字符串参数：没带是 null；带了但不是字符串、过长或有控制字符是 undefined（调用方按非法处理） */
function optionalString(v: unknown, max: number): string | null | undefined {
  if (v === undefined || v === null || v === '') return null;
  return typeof v === 'string' && v.length <= max && !CONTROL.test(v) ? v : undefined;
}

/** client_id 这个地址本身有没有问题（协议、主机）。没问题返回 null */
export function clientIdProblem(clientId: unknown): string | null {
  if (typeof clientId !== 'string' || !clientId || clientId.length > 512) return 'client_id 必须是 https 地址';
  let u: URL;
  try {
    u = new URL(clientId);
  } catch {
    return 'client_id 必须是 https 地址';
  }
  if (u.protocol !== 'https:') return 'client_id 必须是 https 地址';
  if (u.username || u.password || clientId.includes('#')) return 'client_id 不能带用户名或片段';
  if (u.port !== '' || !CIMD_HOSTS.includes(u.hostname)) return `client_id 的主机 ${u.host} 不在允许列表里`;
  return null;
}

export function allowedClient(clientId: string): OAuthClient | null {
  return OAUTH_CLIENTS.find((c) => c.clientId === clientId) ?? null;
}

/**
 * 校验授权请求的参数（不联网）。先看客户端和回调地址，这两项不对的请求哪里都不会跳回去。
 * 回调地址只做整串精确比较；PKCE 必须是 S256；resource 带了就必须是网关自己的 MCP 地址
 */
export function parseAuthorizeRequest(p: Record<string, unknown>, expectedResource: string): AuthorizeRequest {
  const urlProblem = clientIdProblem(p.clientId);
  if (urlProblem) throw new OAuthError('invalid_client', urlProblem);
  const clientId = p.clientId as string;
  const client = allowedClient(clientId);
  if (!client) throw new OAuthError('invalid_client', `client_id 不在允许列表里: ${clientId}`);
  if (typeof p.redirectUri !== 'string' || !client.redirectUris.includes(p.redirectUri)) {
    throw new OAuthError('invalid_request', '回调地址 redirect_uri 不在允许列表里');
  }
  if (p.responseType !== 'code') throw new OAuthError('unsupported_response_type', 'response_type 只支持 code');
  if (p.codeChallengeMethod !== 'S256') throw new OAuthError('invalid_request', 'code_challenge_method 只支持 S256');
  if (typeof p.codeChallenge !== 'string' || !PKCE_CHALLENGE_RE.test(p.codeChallenge)) {
    throw new OAuthError('invalid_request', 'code_challenge 必须是 43 个字符的 base64url');
  }
  const state = optionalString(p.state, 4096);
  if (state === undefined) throw new OAuthError('invalid_request', 'state 过长或含有控制字符');
  // 网关不分 scope，能做什么由管理员在授权页上定；带来的 scope 只检查格式
  if (optionalString(p.scope, 1024) === undefined) throw new OAuthError('invalid_scope', 'scope 过长或含有控制字符');
  const resource = optionalString(p.resource, 2048);
  if (resource === undefined || (resource !== null && !sameResource(resource, expectedResource))) {
    throw new OAuthError('invalid_target', `resource 必须是 ${expectedResource}`);
  }
  return { clientId, redirectUri: p.redirectUri, codeChallenge: p.codeChallenge, state, resource: expectedResource };
}

/** 在回调地址后面接上参数（值为 null 的不带） */
export function redirectWith(redirectUri: string, params: Record<string, string | null>): string {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) if (v !== null) u.searchParams.set(k, v);
  return u.toString();
}

// ---------- 客户端元数据文档（CIMD） ----------

export interface ClientMetadata {
  clientId: string;
  /** 文档里自己写的名字，只能当参考；授权页上以 client_id 的主机名为准 */
  clientName: string | null;
  redirectUris: string[];
}

/** 取文档时自报家门：对方的防护把没有 User-Agent 的请求当机器人拦掉的可能性小一些 */
const CIMD_USER_AGENT = 'cf-ssh-gateway (OAuth client metadata fetch)';

export interface CimdOptions {
  /** 只给测试和本地开发用：默认是全局 fetch */
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  timeoutMs?: number;
  maxBytes?: number;
}

async function readCapped(res: Response, max: number, aborted: Promise<never>): Promise<string> {
  const declared = Number(res.headers.get('content-length') || 0);
  if (declared > max) throw new OAuthError('invalid_client', '客户端元数据文档过大');
  if (!res.body) {
    const text = await Promise.race([res.text(), aborted]);
    if (enc.encode(text).byteLength > max) throw new OAuthError('invalid_client', '客户端元数据文档过大');
    return text;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), aborted]);
      if (done) break;
      total += value.byteLength;
      if (total > max) throw new OAuthError('invalid_client', '客户端元数据文档过大');
      chunks.push(value);
    }
  } catch (e) {
    reader.cancel().catch(() => {});
    throw e;
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  return new TextDecoder().decode(all);
}

/**
 * 取客户端元数据文档并核对。防 SSRF：只取允许列表里写死的 https 地址，不跟随跳转，限时，限大小。
 * 核对：文档的 client_id 等于这个地址，回调地址在文档的 redirect_uris 里、也在网关自己的允许列表里，
 * 并且是公开客户端（token_endpoint_auth_method 为 none 或没写）。不符合就抛 OAuthError
 */
export async function fetchClientMetadata(clientId: string, redirectUri: string, opts: CimdOptions = {}): Promise<ClientMetadata> {
  const urlProblem = clientIdProblem(clientId);
  if (urlProblem) throw new OAuthError('invalid_client', urlProblem);
  const client = allowedClient(clientId);
  if (!client) throw new OAuthError('invalid_client', `client_id 不在允许列表里: ${clientId}`);
  if (!client.redirectUris.includes(redirectUri)) throw new OAuthError('invalid_request', '回调地址 redirect_uri 不在允许列表里');

  const doFetch = opts.fetch ?? ((u: string, init: RequestInit) => fetch(u, init));
  const max = opts.maxBytes ?? CIMD_MAX_BYTES;
  const ctl = new AbortController();
  let onAbort: (() => void) | undefined;
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => reject(new OAuthError('invalid_client', '读取客户端元数据文档超时'));
    ctl.signal.addEventListener('abort', onAbort);
  });
  aborted.catch(() => {});
  const timer = setTimeout(() => ctl.abort(), opts.timeoutMs ?? CIMD_TIMEOUT_MS);
  let text: string;
  try {
    let res: Response;
    try {
      res = await Promise.race([
        doFetch(clientId, { method: 'GET', redirect: 'manual', signal: ctl.signal, headers: { Accept: 'application/json', 'User-Agent': CIMD_USER_AGENT } }),
        aborted,
      ]);
    } catch (e) {
      if (e instanceof OAuthError) throw e;
      throw new OAuthError('invalid_client', ctl.signal.aborted ? '读取客户端元数据文档超时' : '读不到客户端元数据文档');
    }
    // redirect: 'manual' 时跳转不会被跟随：Workers 和 Node 给出原样的 3xx，浏览器给出 opaqueredirect
    if ((res.type as string) === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      throw new OAuthError('invalid_client', '客户端元数据文档的地址发生了跳转，已拒绝');
    }
    if (res.status !== 200) throw new OAuthError('invalid_client', `客户端元数据文档返回 HTTP ${res.status}`);
    try {
      text = await readCapped(res, max, aborted);
    } catch (e) {
      if (e instanceof OAuthError) throw e;
      throw new OAuthError('invalid_client', ctl.signal.aborted ? '读取客户端元数据文档超时' : '读不到客户端元数据文档');
    }
  } finally {
    clearTimeout(timer);
    if (onAbort) ctl.signal.removeEventListener('abort', onAbort);
  }

  let doc: Record<string, unknown>;
  try {
    const v: unknown = JSON.parse(text);
    if (!v || typeof v !== 'object' || Array.isArray(v)) throw new Error('not an object');
    doc = v as Record<string, unknown>;
  } catch {
    throw new OAuthError('invalid_client', '客户端元数据文档不是 JSON 对象');
  }
  if (doc.client_id !== clientId) throw new OAuthError('invalid_client', '客户端元数据文档里的 client_id 和它的地址不一致');
  const uris = doc.redirect_uris;
  if (!Array.isArray(uris) || !uris.every((u) => typeof u === 'string') || !uris.includes(redirectUri)) {
    throw new OAuthError('invalid_request', '回调地址不在客户端元数据文档的 redirect_uris 里');
  }
  const method = doc.token_endpoint_auth_method;
  if (method !== undefined && method !== 'none') {
    throw new OAuthError('invalid_client', '只支持公开客户端（token_endpoint_auth_method 为 none）');
  }
  const name = typeof doc.client_name === 'string' ? doc.client_name.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 100) : '';
  return { clientId, clientName: name || null, redirectUris: uris as string[] };
}

// ---------- 存储：授权、授权码、令牌 ----------

export type RevokeReason = 'admin' | 'code-reuse' | 'code-failed' | 'refresh-reuse';

export interface GrantRow extends ScopeColumns {
  id: string;
  name: string;
  client_id: string;
  redirect_uri: string;
  resource: string;
  created_at: number;
  created_by: string;
  /** 授权码换到令牌的时间；NULL 是批准了还没换 */
  activated_at: number | null;
  /** 毫秒时间戳，NULL 表示永不过期 */
  expires_at: number | null;
  last_used_at: number | null;
  revoked_at: number | null;
  revoked_reason: string | null;
}

interface CodeRow {
  code_hash: string;
  grant_id: string;
  client_id: string;
  redirect_uri: string;
  resource: string;
  code_challenge: string;
  expires_at: number;
  used_at: number | null;
}

export interface NewGrant {
  id: string;
  name: string;
  clientId: string;
  redirectUri: string;
  resource: string;
  codeChallenge: string;
  createdBy: string;
  expiresAt: number | null;
  scope: TokenScope;
}

export type CreateGrantResult =
  | { ok: true; code: string; codeExpiresAt: number }
  /** name-taken：已有同名的未吊销授权；scope-gone：范围里的机器在写入时已经不存在 */
  | { ok: false; reason: 'name-taken' | 'scope-gone' };

/** 写入条件：范围里的机器此刻都存在（和 db.ts 签发令牌时的条件一样，放在同一条语句里） */
const SCOPE_CONNS_EXIST =
  '(? IS NULL OR NOT EXISTS (SELECT 1 FROM json_each(?) j WHERE j.value NOT IN (SELECT name FROM connections)))';

/**
 * 管理员批准后：写一条授权记录和一个一次性授权码（60 秒），放在同一个事务里。
 * 同名、批准了但一直没换到令牌的旧记录直接换掉：它只有一个没用过的授权码，留着只会占名字
 */
export async function createGrantWithCode(db: D1Database, g: NewGrant, now: number): Promise<CreateGrantResult> {
  const code = newSecret('cfc_');
  const conns = g.scope.connections === null ? null : JSON.stringify(g.scope.connections);
  const expiresAt = now + CODE_TTL_MS;
  try {
    const res = await db.batch([
      // 和下面插入用同一个条件：这次批准写不进去（机器已经不在了）的话，旧的那条也不动
      db
        .prepare(`DELETE FROM oauth_grants WHERE name = ? AND activated_at IS NULL AND revoked_at IS NULL AND ${SCOPE_CONNS_EXIST}`)
        .bind(g.name, conns, conns),
      db
        .prepare(
          `INSERT INTO oauth_grants (id, name, client_id, redirect_uri, resource, created_at, created_by, expires_at,
             connections, command_whitelist, command_blacklist)
           SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ${SCOPE_CONNS_EXIST}`,
        )
        .bind(
          g.id,
          g.name,
          g.clientId,
          g.redirectUri,
          g.resource,
          now,
          g.createdBy,
          g.expiresAt,
          conns,
          JSON.stringify(g.scope.commandWhitelist),
          JSON.stringify(g.scope.commandBlacklist),
          conns,
          conns,
        ),
      db
        .prepare(
          `INSERT INTO oauth_codes (code_hash, grant_id, client_id, redirect_uri, resource, code_challenge, created_at, expires_at)
           SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM oauth_grants WHERE id = ?)`,
        )
        .bind(await oauthHash(code), g.id, g.clientId, g.redirectUri, g.resource, g.codeChallenge, now, expiresAt, g.id),
    ]);
    if ((res[1].meta.changes ?? 0) === 0) return { ok: false, reason: 'scope-gone' };
  } catch (e) {
    if (/UNIQUE constraint failed/i.test(String((e as Error)?.message ?? e))) return { ok: false, reason: 'name-taken' };
    throw e;
  }
  return { ok: true, code, codeExpiresAt: expiresAt };
}

/** 有没有未吊销的网页签发令牌叫这个名字（不分大小写）。批准授权前查，免得和升级前签发的 oauth:xxx 令牌撞身份 */
export async function activeTokenNamed(db: D1Database, nameKey: string): Promise<boolean> {
  const row = await db
    .prepare('SELECT 1 AS ok FROM api_tokens WHERE lower(name) = ? AND revoked_at IS NULL LIMIT 1')
    .bind(nameKey.toLowerCase())
    .first<{ ok: number }>();
  return row !== null;
}

export async function getGrant(db: D1Database, id: string): Promise<GrantRow | null> {
  return db.prepare('SELECT * FROM oauth_grants WHERE id = ?').bind(id).first<GrantRow>();
}

export async function listGrants(db: D1Database): Promise<GrantRow[]> {
  const { results } = await db.prepare('SELECT * FROM oauth_grants ORDER BY revoked_at IS NOT NULL, created_at DESC').all<GrantRow>();
  return results;
}

/**
 * 吊销一条授权，同时删掉它的授权码和令牌：下一次请求按哈希就查不到了。
 * 返回吊销后的行；不存在或已经吊销返回 null
 */
export async function revokeGrant(db: D1Database, id: string, reason: RevokeReason, now: number): Promise<GrantRow | null> {
  const res = await db.batch<GrantRow>([
    db.prepare('UPDATE oauth_grants SET revoked_at = ?, revoked_reason = ? WHERE id = ? AND revoked_at IS NULL RETURNING *').bind(now, reason, id),
    db.prepare('DELETE FROM oauth_tokens WHERE grant_id = ? AND EXISTS (SELECT 1 FROM oauth_grants WHERE id = ? AND revoked_at IS NOT NULL)').bind(id, id),
    db.prepare('DELETE FROM oauth_codes WHERE grant_id = ? AND used_at IS NULL').bind(id),
  ]);
  return res[0].results?.[0] ?? null;
}

/** 删掉已吊销的授权（连同剩下的授权码记录）；没吊销或不存在返回 null */
export async function deleteRevokedGrant(db: D1Database, id: string): Promise<GrantRow | null> {
  return db.prepare('DELETE FROM oauth_grants WHERE id = ? AND revoked_at IS NOT NULL RETURNING *').bind(id).first<GrantRow>();
}

export interface IssuedTokens {
  accessToken: string;
  refreshToken: string;
  /** 访问令牌还有多少秒过期 */
  expiresIn: number;
}

export type TokenResult =
  | ({ ok: true; grant: GrantRow; first: boolean } & IssuedTokens)
  | {
      ok: false;
      error: 'invalid_request' | 'invalid_grant' | 'invalid_target';
      description: string;
      /** 这次失败顺带吊销了哪条授权（授权码或刷新令牌被重用、授权码校验没过） */
      revoked?: { grant: GrantRow; reason: RevokeReason };
    };

function deny(error: 'invalid_request' | 'invalid_grant' | 'invalid_target', description: string): TokenResult {
  return { ok: false, error, description };
}

async function denyAndRevoke(db: D1Database, grantId: string, reason: RevokeReason, description: string, now: number): Promise<TokenResult> {
  const grant = await revokeGrant(db, grantId, reason, now);
  return { ok: false, error: 'invalid_grant', description, ...(grant ? { revoked: { grant, reason } } : {}) };
}

function grantUsable(g: GrantRow | null, now: number): g is GrantRow {
  return !!g && g.revoked_at === null && (g.expires_at === null || g.expires_at > now);
}

/** 写入条件：这条授权此刻没吊销、没过期 */
const GRANT_USABLE = 'EXISTS (SELECT 1 FROM oauth_grants WHERE id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?))';

/** 这条授权此刻还能不能用。执行机器操作前再看一次：鉴权之后才吊销或过期的也拦得住（http.ts 的 audited） */
export async function grantActive(db: D1Database, id: string, now: number): Promise<boolean> {
  const row = await db.prepare(`SELECT 1 AS ok WHERE ${GRANT_USABLE}`).bind(id, now).first<{ ok: number }>();
  return row !== null;
}

/**
 * 作废一个凭据（授权码或刷新令牌）并发一对新令牌，放在同一个事务里：要么旧的作废、新的发出，要么什么都没变。
 * 中途出错（D1 抖动）不会留下「旧的废了、新的没发」，客户端照原样重试也不会被当成重用。
 * 作废是一条带条件的 UPDATE（还没用过、授权还有效才改），并发也只有一个能改到；后面几条插入只在它改到了才写。
 * 没抢到（已经被用过，或者授权刚被吊销）返回 null，什么都不写。
 * 访问令牌一小时，刷新令牌 30 天，都不超过授权自己的有效期；顺手删掉这条授权已经过期的旧令牌
 */
async function consumeAndIssue(
  db: D1Database,
  grant: GrantRow,
  old: { table: 'oauth_codes'; column: 'code_hash'; hash: string } | { table: 'oauth_tokens'; column: 'token_hash'; hash: string },
  now: number,
): Promise<IssuedTokens | null> {
  const accessToken = newSecret('cfo_');
  const refreshToken = newSecret('cfr_');
  const cap = grant.expires_at ?? Number.MAX_SAFE_INTEGER;
  const accessExp = Math.min(now + ACCESS_TTL_MS, cap);
  const refreshExp = Math.min(now + REFRESH_TTL_MS, cap);
  // 这一次作废留下的记号：used_at 等于这次的时间。同一毫秒撞上的另一个请求 UPDATE 改不到行，
  // 调用方按重用处理并吊销授权，它多写的令牌随吊销一起删掉
  const consumed = `EXISTS (SELECT 1 FROM ${old.table} WHERE ${old.column} = ? AND used_at = ?)`;
  const insert = `INSERT INTO oauth_tokens (token_hash, grant_id, kind, created_at, expires_at)
                  SELECT ?, ?, ?, ?, ? WHERE ${consumed} AND ${GRANT_USABLE}`;
  const res = await db.batch<{ grant_id: string }>([
    db.prepare('DELETE FROM oauth_tokens WHERE grant_id = ? AND expires_at <= ?').bind(grant.id, now),
    db
      .prepare(`UPDATE ${old.table} SET used_at = ? WHERE ${old.column} = ? AND used_at IS NULL AND ${GRANT_USABLE} RETURNING grant_id`)
      .bind(now, old.hash, grant.id, now),
    db.prepare(insert).bind(await oauthHash(accessToken), grant.id, 'access', now, accessExp, old.hash, now, grant.id, now),
    db.prepare(insert).bind(await oauthHash(refreshToken), grant.id, 'refresh', now, refreshExp, old.hash, now, grant.id, now),
    db
      .prepare(`UPDATE oauth_grants SET activated_at = COALESCE(activated_at, ?) WHERE id = ? AND ${consumed}`)
      .bind(now, grant.id, old.hash, now),
  ]);
  if (!res[1].results?.[0]) return null;
  return { accessToken, refreshToken, expiresIn: Math.max(1, Math.floor((accessExp - now) / 1000)) };
}

/**
 * 用授权码换令牌。授权码只要被出示过就作废：
 * - 已经用过的又被拿来用（包括两个请求同时拿同一个来换）：吊销整条授权，之前发出去的令牌一起失效
 * - 过期、客户端或回调地址不一致、resource 不一致、PKCE 校验没过：这次授权作废（吊销，授权码一并删掉）
 */
export async function exchangeCode(
  db: D1Database,
  p: { code: unknown; clientId: unknown; redirectUri: unknown; codeVerifier: unknown; resource?: unknown },
  now: number,
): Promise<TokenResult> {
  if (typeof p.code !== 'string' || typeof p.clientId !== 'string' || typeof p.redirectUri !== 'string' || typeof p.codeVerifier !== 'string') {
    return deny('invalid_request', 'code, client_id, redirect_uri and code_verifier are required');
  }
  if (!AUTH_CODE_RE.test(p.code)) return deny('invalid_grant', 'invalid authorization code');
  const hash = await oauthHash(p.code);
  const row = await db.prepare('SELECT * FROM oauth_codes WHERE code_hash = ?').bind(hash).first<CodeRow>();
  if (!row) return deny('invalid_grant', 'invalid authorization code');
  if (row.used_at !== null) return denyAndRevoke(db, row.grant_id, 'code-reuse', 'authorization code already used', now);
  if (row.expires_at <= now) return denyAndRevoke(db, row.grant_id, 'code-failed', 'authorization code expired', now);
  if (row.client_id !== p.clientId) return denyAndRevoke(db, row.grant_id, 'code-failed', 'client_id mismatch', now);
  if (row.redirect_uri !== p.redirectUri) return denyAndRevoke(db, row.grant_id, 'code-failed', 'redirect_uri mismatch', now);
  if (p.resource !== undefined && p.resource !== null && p.resource !== '') {
    if (typeof p.resource !== 'string' || !sameResource(p.resource, row.resource)) {
      return denyAndRevoke(db, row.grant_id, 'code-failed', 'resource mismatch', now);
    }
  }
  if (!(await pkceMatches(p.codeVerifier, row.code_challenge))) {
    return denyAndRevoke(db, row.grant_id, 'code-failed', 'PKCE verification failed', now);
  }
  const grant = await getGrant(db, row.grant_id);
  if (!grantUsable(grant, now)) return deny('invalid_grant', 'authorization revoked or expired');
  const tokens = await consumeAndIssue(db, grant, { table: 'oauth_codes', column: 'code_hash', hash }, now);
  // 两个请求同时拿同一个授权码来换：只有一个能成，另一个按重用处理
  if (!tokens) return denyAndRevoke(db, row.grant_id, 'code-reuse', 'authorization code already used', now);
  return { ok: true, grant, first: true, ...tokens };
}

/**
 * 刷新：旧刷新令牌作废，换一对新的（公开客户端必须轮换）。
 * 已经换掉的刷新令牌又被拿来用，说明它泄露过或者被复制了：吊销整条授权。
 * 先核对再作废：客户端或 resource 写错的请求不会把一条好好的授权弄坏
 */
export async function refreshTokens(
  db: D1Database,
  p: { refreshToken: unknown; clientId: unknown; resource?: unknown },
  now: number,
): Promise<TokenResult> {
  if (typeof p.refreshToken !== 'string' || typeof p.clientId !== 'string') {
    return deny('invalid_request', 'refresh_token and client_id are required');
  }
  if (!REFRESH_TOKEN_RE.test(p.refreshToken)) return deny('invalid_grant', 'invalid refresh token');
  const hash = await oauthHash(p.refreshToken);
  const tok = await db
    .prepare("SELECT grant_id, expires_at, used_at FROM oauth_tokens WHERE token_hash = ? AND kind = 'refresh'")
    .bind(hash)
    .first<{ grant_id: string; expires_at: number; used_at: number | null }>();
  if (!tok) return deny('invalid_grant', 'invalid refresh token');
  if (tok.used_at !== null) return denyAndRevoke(db, tok.grant_id, 'refresh-reuse', 'refresh token already used', now);
  const grant = await getGrant(db, tok.grant_id);
  if (!grantUsable(grant, now)) return deny('invalid_grant', 'authorization revoked or expired');
  if (tok.expires_at <= now) return deny('invalid_grant', 'refresh token expired');
  if (grant.client_id !== p.clientId) return deny('invalid_grant', 'client_id mismatch');
  if (p.resource !== undefined && p.resource !== null && p.resource !== '') {
    if (typeof p.resource !== 'string' || !sameResource(p.resource, grant.resource)) return deny('invalid_target', 'resource mismatch');
  }
  const tokens = await consumeAndIssue(db, grant, { table: 'oauth_tokens', column: 'token_hash', hash }, now);
  // 两个请求同时拿同一个刷新令牌来换：只有一个能成，另一个按重用处理
  if (!tokens) return denyAndRevoke(db, tok.grant_id, 'refresh-reuse', 'refresh token already used', now);
  return { ok: true, grant, first: false, ...tokens };
}

/** 鉴权时要的列：授权的 id、名字、范围三列、绑定的资源 */
export interface AccessRow extends ScopeColumns {
  grant_id: string;
  name: string;
  resource: string;
  created_at: number;
  expires_at: number | null;
}

/** 按访问令牌找还有效的授权：令牌没过期，授权没吊销、没过期。找不到返回 null */
export async function findAccess(db: D1Database, accessToken: string, now: number): Promise<AccessRow | null> {
  if (!ACCESS_TOKEN_RE.test(accessToken)) return null;
  return db
    .prepare(
      `SELECT g.id AS grant_id, g.name, g.resource, g.created_at, g.expires_at,
              g.connections, g.command_whitelist, g.command_blacklist
       FROM oauth_tokens t JOIN oauth_grants g ON g.id = t.grant_id
       WHERE t.token_hash = ? AND t.kind = 'access' AND t.expires_at > ?
         AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?)`,
    )
    .bind(await oauthHash(accessToken), now, now)
    .first<AccessRow>();
}

/** 记录最近使用时间，每条授权每分钟最多写一次 */
export async function touchGrant(db: D1Database, id: string, now: number): Promise<void> {
  await db
    .prepare('UPDATE oauth_grants SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)')
    .bind(now, id, now - 60_000)
    .run();
}

/**
 * 定时清理：过期的令牌、过期一天以上的授权码、批准后一天都没换到令牌的授权。
 * 用过的授权码留一天，这期间再被拿来用还能认出是重用。
 * 已吊销的授权不在这里删（包括还没换到令牌就被吊销、授权码校验没过自动作废的）：留在列表里给管理员看，由管理员删
 */
export async function cleanupOAuth(db: D1Database, now: number): Promise<void> {
  const dayAgo = now - 86_400_000;
  await db.batch([
    db.prepare('DELETE FROM oauth_tokens WHERE expires_at <= ?').bind(now),
    db.prepare('DELETE FROM oauth_codes WHERE expires_at <= ?').bind(dayAgo),
    db.prepare('DELETE FROM oauth_grants WHERE activated_at IS NULL AND revoked_at IS NULL AND created_at <= ?').bind(dayAgo),
  ]);
}

// ---------- 令牌接口的请求体 ----------

/** 解析 application/x-www-form-urlencoded。同一个参数出现两次的请求不合规范，返回 null */
export function parseTokenForm(body: string): Record<string, string> | null {
  const out: Record<string, string> = {};
  for (const [k, v] of new URLSearchParams(body)) {
    if (k in out) return null;
    out[k] = v;
  }
  return out;
}
