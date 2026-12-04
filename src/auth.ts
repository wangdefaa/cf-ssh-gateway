import type { Env } from './env';
import {
  type AccessJwk,
  accessIdentity,
  isAccessUser,
  isSameOriginWebRequest,
  parseAdminEmails,
  ssoAdminEmail,
  verifyAccessJwt,
} from './access';
import { safeEqual, tokenHash } from './crypto';
import { findActiveToken, touchToken } from './db';
import { ACCESS_TOKEN_RE, MCP_PATH, bearerChallenge, findAccess, mcpResource, oauthActorName, touchGrant } from './oauth';
import { type TokenScope, scopeFromRow } from './scope';

export interface Actor {
  /** token 名字（审计用），Access 身份存在时附在后面；SSO 登录时是邮箱 */
  name: string;
  admin: boolean;
  /** 没带 token，靠 Cloudflare Access 身份登录的管理员 */
  sso?: boolean;
  /**
   * 这次请求是经 Cloudflare Access 登录的人发的：带了有效的 Access JWT，而且 JWT 里有非空的 email 声明。
   * Access 服务令牌（没有 email）不算；没配 Access 时没有这个字段。只来自鉴权结果。
   * 在网页上改 VPC 网络绑定要求它为 true（见 vpc.ts 的 vpcGate）
   */
  access?: boolean;
  /**
   * 使用范围（能访问的机器、自己的命令黑白名单）。只有网页签发的 token（api_tokens 表）才有，
   * 每次请求都从库里现读，修改后下一次请求就生效。
   * 管理 token、Worker Secret 里的静态 token、SSO 管理员没有这个字段，不受限。
   */
  scope?: TokenScope;
  /**
   * 网页签发的 token 才有：id 用来在执行机器操作前占一次使用次数（见 http.ts 的 audited），
   * 另外三项是鉴权时读到的有效期和次数，whoami 原样返回。
   */
  issued?: IssuedToken;
  /**
   * 用 OAuth 访问令牌（cfo_）进来的才有：是哪条授权、什么时候批准的。范围在 scope 里，和网页签发的令牌一样受限。
   * 只在 /mcp 上认，不能调 /v1 的接口，不能开终端，不能登录管理网页
   */
  oauth?: { grantId: string; createdAt: number };
}

/**
 * 这个身份是什么时候开始存在的（令牌的签发时间、OAuth 授权的批准时间）。任务和后台命令按身份名归属：
 * 比它还早开的是吊销前的同名身份留下的，不算这个身份的。管理 token 和静态 token 没有这个时间
 */
export function actorSince(actor: Actor): number | undefined {
  return actor.issued?.createdAt ?? actor.oauth?.createdAt;
}

/** 网页签发的 token 的有效期和次数（鉴权时从库里现读） */
export interface IssuedToken {
  id: string;
  /** 签发时间（毫秒）。任务和后台命令按身份名归属：比它还早开的是吊销前的同名令牌留下的，不算这个令牌的 */
  createdAt: number;
  /** 毫秒时间戳，null 表示永不过期 */
  expiresAt: number | null;
  /** null 表示不限 */
  maxUses: number | null;
  useCount: number;
}

function json(status: number, error: string, headers: Record<string, string> = {}): Response {
  return Response.json({ error }, { status, headers });
}

let apiTokensCache: { raw: string; entries: [string, string][] } | undefined;

function apiTokens(env: Env): [string, string][] {
  if (apiTokensCache && apiTokensCache.raw === env.API_TOKENS) return apiTokensCache.entries;
  let entries: [string, string][] = [];
  try {
    const parsed = JSON.parse(env.API_TOKENS || '{}') as Record<string, unknown>;
    entries = Object.entries(parsed).filter(
      (e): e is [string, string] => typeof e[1] === 'string' && e[1].length >= 32,
    );
  } catch {
    entries = [];
  }
  apiTokensCache = { raw: env.API_TOKENS, entries };
  return entries;
}

/** 网页签发的 API token 格式：cfs_ + 32 字节的 base64url */
export const ISSUED_TOKEN_RE = /^cfs_[A-Za-z0-9_-]{43}$/;

/** 只配了一半时宁可拒绝服务，也不要让人误以为 Access 校验已经生效。配置没问题返回 null */
export function accessMisconfigured(env: Env): Response | null {
  if (!!env.ACCESS_TEAM_DOMAIN === !!env.ACCESS_AUD) return null;
  return json(500, 'Cloudflare Access 配置不完整：ACCESS_TEAM_DOMAIN 和 ACCESS_AUD 必须同时设置');
}

/**
 * 校验可选的 Cloudflare Access JWT。没配置 Access 时返回 null；配置了就必须通过，返回 JWT 的 claims；
 * 失败返回错误响应。
 */
export async function checkAccessClaims(req: Request, env: Env): Promise<Record<string, unknown> | null | Response> {
  const bad = accessMisconfigured(env);
  if (bad) return bad;
  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD) return null;
  const jwt = req.headers.get('Cf-Access-Jwt-Assertion');
  if (!jwt) return json(403, '缺少 Cloudflare Access 凭证');
  const domain = env.ACCESS_TEAM_DOMAIN;
  const claims = await verifyAccessJwt(jwt, domain, env.ACCESS_AUD, (refresh) => accessKeys(domain, refresh));
  if (!claims) return json(403, 'Cloudflare Access 凭证无效');
  return claims;
}

/** 同上，只要身份字符串：没配置 Access 时是空串 */
export async function checkAccess(req: Request, env: Env): Promise<string | Response> {
  const claims = await checkAccessClaims(req, env);
  if (claims instanceof Response) return claims;
  return claims ? accessIdentity(claims) : '';
}

/**
 * 鉴权失败时记一行日志，排查客户端（如 claude.ai 连接器的请求头）填错了什么。
 * 只记格式：有没有 Bearer、长度、逗号个数（多个同名头会被拼成一个）、是不是网页签发令牌的格式。
 * 前缀只记网页签发令牌的前 8 个字符，和库里 api_tokens.prefix、网页上显示的一样
 */
function logAuthFailure(req: Request, reason: string, header: string): void {
  const value = header.trim();
  const bearer = /^Bearer\s+(.*)$/i.exec(value);
  const token = bearer ? bearer[1] : value;
  console.log(
    JSON.stringify({
      msg: 'auth failed',
      reason,
      path: new URL(req.url).pathname,
      ua: req.headers.get('User-Agent') || '',
      scheme: bearer ? 'Bearer' : !value ? 'none' : token.startsWith('cfs_') ? 'bare-token' : 'other',
      headerLength: header.length,
      commas: header.split(',').length - 1,
      tokenLength: token.length,
      issuedFormat: ISSUED_TOKEN_RE.test(token),
      oauthFormat: ACCESS_TOKEN_RE.test(token),
      tokenPrefix: token.startsWith('cfs_') ? token.slice(0, 8) : '',
    }),
  );
}

/** 校验 Bearer token（和可选的 Access JWT）。成功返回 Actor，失败返回错误响应。 */
export async function authenticate(req: Request, env: Env, ctx?: ExecutionContext): Promise<Actor | Response> {
  const claims = await checkAccessClaims(req, env);
  if (claims instanceof Response) return claims;
  const identity = claims ? accessIdentity(claims) : '';
  const url = new URL(req.url);
  const isMcp = url.pathname === MCP_PATH;
  const header = req.headers.get('Authorization') || '';
  // /mcp 的 401 带上 resource_metadata：claude.ai 靠它找到网关的授权服务器，开始 OAuth 登录。
  // 只在没带 Authorization、或带的是 OAuth 访问令牌（cfo_）时给：用 cfs_ 令牌的 Claude Code 令牌过期了，
  // 应该看到原来的报错，而不是被客户端自动带去走一遍它走不通的 OAuth。其他接口照旧
  const challenge = (token?: string) => {
    if (!isMcp) return { 'WWW-Authenticate': 'Bearer' };
    if (token === undefined) return { 'WWW-Authenticate': header ? 'Bearer' : bearerChallenge(url.origin) };
    return { 'WWW-Authenticate': ACCESS_TOKEN_RE.test(token) ? bearerChallenge(url.origin, 'invalid_token') : 'Bearer' };
  };

  const m = /^Bearer\s+(\S+)$/i.exec(header);
  if (!m) {
    // 没带 token：配了 ACCESS_ADMIN_EMAILS 时，名单里的 Access 用户从管理网页直接当管理员
    if (claims && env.ACCESS_ADMIN_EMAILS && url.pathname.startsWith('/v1/')) {
      const email = ssoAdminEmail(claims, parseAdminEmails(env.ACCESS_ADMIN_EMAILS));
      if (email && isSameOriginWebRequest(req)) return { name: email, admin: true, sso: true, access: true };
      if (!email && typeof claims.email === 'string') {
        return json(401, `Access 身份 ${claims.email} 不在管理员名单里`, { 'WWW-Authenticate': 'Bearer' });
      }
    }
    logAuthFailure(req, 'missing-bearer', header);
    return json(401, '缺少 Bearer token', challenge());
  }
  const token = m[1];

  let actor: Actor | undefined;
  if (env.ADMIN_TOKEN && env.ADMIN_TOKEN.length >= 32 && (await safeEqual(token, env.ADMIN_TOKEN))) {
    actor = { name: 'admin', admin: true };
  } else {
    for (const [name, value] of apiTokens(env)) {
      if (await safeEqual(token, value)) {
        actor = { name, admin: false };
        break;
      }
    }
  }
  if (!actor && ISSUED_TOKEN_RE.test(token)) {
    // 按哈希查库：token 有 256 位熵，查询耗时不会泄露有用信息
    const row = await findActiveToken(env, await tokenHash(token));
    if (row) {
      // 过期用服务端时间判断，和「token 无效」分开报，调用方好提示人去换新令牌
      if (row.expires_at !== null && row.expires_at <= Date.now()) {
        logAuthFailure(req, 'expired', header);
        return json(401, 'token 已过期', challenge(token));
      }
      actor = {
        name: row.name,
        admin: false,
        scope: scopeFromRow(row),
        issued: {
          id: row.id,
          createdAt: row.created_at,
          expiresAt: row.expires_at,
          maxUses: row.max_uses,
          useCount: row.use_count,
        },
      };
      const touch = touchToken(env, row.id);
      if (ctx) ctx.waitUntil(touch);
      else await touch;
    }
  }
  if (!actor && isMcp && ACCESS_TOKEN_RE.test(token)) {
    // OAuth 访问令牌只在 /mcp 上认，而且要是给这个地址发的（授权时绑定的 resource）。
    // 每次请求都查库：吊销、过期、改了范围，下一次请求就生效
    const now = Date.now();
    const row = await findAccess(env.DB, token, now);
    if (row && row.resource === mcpResource(url.origin)) {
      actor = {
        name: oauthActorName(row.name),
        admin: false,
        scope: scopeFromRow(row),
        oauth: { grantId: row.grant_id, createdAt: row.created_at },
      };
      const touch = touchGrant(env.DB, row.grant_id, now).catch((err) => console.error('touch oauth grant failed', (err as Error)?.message));
      if (ctx) ctx.waitUntil(touch);
      else await touch;
    }
  }
  if (!actor) {
    logAuthFailure(req, 'no-match', header);
    return json(401, 'token 无效', challenge(token));
  }
  if (identity) actor.name = `${actor.name}(${identity})`;
  if (isAccessUser(claims)) actor.access = true;
  return actor;
}

// ---- Cloudflare Access 公钥（带缓存） ----

let jwksCache: { domain: string; at: number; keys: AccessJwk[] } | undefined;

async function accessKeys(domain: string, refresh = false): Promise<AccessJwk[]> {
  const fresh = jwksCache && jwksCache.domain === domain;
  // 未知 kid 触发的强制刷新最多每分钟一次，防止随机 kid 让每个请求都去拉公钥
  if (fresh && (refresh ? Date.now() - jwksCache!.at < 60_000 : Date.now() - jwksCache!.at < 3600_000)) {
    return jwksCache!.keys;
  }
  const r = await fetch(`https://${domain}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error(`获取 Access 公钥失败: HTTP ${r.status}`);
  const body = (await r.json()) as { keys?: AccessJwk[] };
  jwksCache = { domain, at: Date.now(), keys: body.keys || [] };
  return jwksCache.keys;
}
