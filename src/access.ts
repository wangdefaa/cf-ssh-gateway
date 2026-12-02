// Cloudflare Access：校验 Access 签发的 JWT，以及「名单里的 Access 用户从网页直接当管理员」的判断。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export interface AccessJwk extends JsonWebKey {
  kid?: string;
}

/** 取 Access 公钥；refresh 为真表示遇到了不认识的 kid，需要绕过缓存 */
export type KeyFetcher = (refresh: boolean) => Promise<AccessJwk[]>;

function b64urlBytes(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function b64urlJson(s: string): Record<string, unknown> {
  return JSON.parse(new TextDecoder().decode(b64urlBytes(s))) as Record<string, unknown>;
}

/**
 * 校验 Access JWT（RS256）：签名、过期时间、签发方和 AUD。通过返回 claims，否则返回 null。
 * nowMs 只给测试用。
 */
export async function verifyAccessJwt(
  jwt: string,
  domain: string,
  aud: string,
  getKeys: KeyFetcher,
  nowMs = Date.now(),
): Promise<Record<string, unknown> | null> {
  try {
    const [h, p, s] = jwt.split('.');
    if (!h || !p || !s) return null;
    const header = b64urlJson(h);
    if (header.alg !== 'RS256') return null;
    let jwk = (await getKeys(false)).find((k) => k.kid === header.kid);
    if (!jwk) jwk = (await getKeys(true)).find((k) => k.kid === header.kid);
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, [
      'verify',
    ]);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64urlBytes(s), new TextEncoder().encode(`${h}.${p}`));
    if (!ok) return null;
    const claims = b64urlJson(p);
    const now = Math.floor(nowMs / 1000);
    if (typeof claims.exp !== 'number' || claims.exp < now) return null;
    if (typeof claims.nbf === 'number' && claims.nbf > now + 60) return null;
    if (claims.iss !== `https://${domain}`) return null;
    const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (!auds.includes(aud)) return null;
    return claims;
  } catch {
    return null;
  }
}

/** 审计里记的 Access 身份：用户是邮箱，Service Token 是它的 Client ID */
export function accessIdentity(claims: Record<string, unknown>): string {
  return String(claims.email || claims.common_name || claims.sub || '');
}

/**
 * 这份 Access JWT 是不是一个登录了的人：只认非空的 email 声明。
 * Access 服务令牌（给 CLI、MCP 用的）换来的 JWT 没有 email，不算。
 */
export function isAccessUser(claims: Record<string, unknown> | null | undefined): boolean {
  return !!claims && typeof claims.email === 'string' && claims.email.trim() !== '';
}

/** ACCESS_ADMIN_EMAILS：逗号或空白分隔，不区分大小写 */
export function parseAdminEmails(raw: string | undefined): Set<string> {
  return new Set(
    String(raw || '')
      .split(/[\s,;]+/)
      .map((e) => e.trim().toLowerCase())
      .filter((e) => e.includes('@')),
  );
}

/**
 * Access 身份能否直接当管理员：只认 email 声明（Service Token 的 JWT 没有 email），并且要在名单里。
 * 返回小写邮箱，不行返回 null。
 */
export function ssoAdminEmail(claims: Record<string, unknown>, admins: Set<string>): string | null {
  const email = typeof claims.email === 'string' ? claims.email.trim().toLowerCase() : '';
  if (!email || !admins.has(email)) return null;
  return email;
}

/** 管理网页给每个接口请求带的头。跨站请求带自定义头要先预检，网关不放行预检，所以别的网站带不上它 */
export const WEB_HEADER = 'X-CFSSH-Web';

/**
 * 是不是网关自己的页面发来的请求。SSO 靠 Access 的 cookie，浏览器会自动带上，
 * 必须挡住别的网站借用户的 cookie 发请求（CSRF）：要求自定义头，Origin 和 Sec-Fetch-Site 有就必须是同源。
 */
export function isSameOriginWebRequest(req: Request): boolean {
  if (req.headers.get(WEB_HEADER) !== '1') return false;
  const origin = req.headers.get('Origin');
  if (origin !== null && origin !== new URL(req.url).origin) return false;
  const site = req.headers.get('Sec-Fetch-Site');
  if (site !== null && site !== 'same-origin') return false;
  return true;
}
