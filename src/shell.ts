// 交互式终端的 WebSocket 入口。浏览器的 WebSocket 不能带 Authorization 头，
// 所以由管理接口先签发 30 秒有效的一次性票据，这里校验票据后转给连接对应的 Durable Object。
import type { Env } from './env';
import { checkAccess } from './auth';
import { verifyTicket } from './crypto';
import { type AuditStarted, auditFinish, auditStartRow } from './db';
import { stubFor } from './http';
import type { Lang } from './i18n';

function clampInt(v: string | null, min: number, max: number, dflt: number): number {
  const n = Number(v);
  if (!v || !Number.isInteger(n)) return dflt;
  return Math.min(max, Math.max(min, n));
}

export async function handleShellUpgrade(req: Request, env: Env, ctx: ExecutionContext, url: URL, lang: Lang = 'zh'): Promise<Response> {
  if (req.method !== 'GET') return Response.json({ error: '只支持 GET' }, { status: 405 });
  if ((req.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
    return Response.json({ error: '需要 WebSocket 连接' }, { status: 426 });
  }
  const access = await checkAccess(req, env);
  if (access instanceof Response) return access;
  // 浏览器发起的连接必须来自网关自己的页面（票据已经防住跨站，这里再挡一层）
  const origin = req.headers.get('Origin');
  if (origin && origin !== url.origin) return Response.json({ error: '来源不允许' }, { status: 403 });

  const t = await verifyTicket(env, url.searchParams.get('ticket') || '');
  if (!t) return Response.json({ error: '票据无效或已过期' }, { status: 401 });
  const cols = clampInt(url.searchParams.get('cols'), 10, 500, 80);
  const rows = clampInt(url.searchParams.get('rows'), 5, 200, 24);

  // SSO 登录的管理员票据里已经是 Access 邮箱，不用再重复附一遍
  const actor = access && access.toLowerCase() !== t.a ? `${t.a}(${access})` : t.a;
  // 这条记录的 id 和 ts 一起交给 Durable Object：开了终端录像时，录像在 R2 里的对象 key 按它们算
  let started: AuditStarted;
  try {
    started = await auditStartRow(env, {
      actor,
      action: 'shell',
      connection: t.c,
      detail: `交互式终端 ${cols}x${rows}`,
    });
  } catch (err) {
    console.error('audit start failed', 'shell', (err as Error)?.message);
    return Response.json({ error: '审计日志写入失败，已拒绝执行' }, { status: 503 });
  }
  const auditId = started.id;

  let res: Response;
  try {
    res = await stubFor(env, t.c).fetch('https://session/shell', {
      headers: {
        Upgrade: 'websocket',
        'x-cfssh-connection': t.c,
        'x-cfssh-nonce': t.n,
        'x-cfssh-exp': String(t.e),
        'x-cfssh-audit': String(auditId),
        'x-cfssh-audit-ts': String(started.ts),
        'x-cfssh-actor': encodeURIComponent(actor),
        'x-cfssh-cols': String(cols),
        'x-cfssh-rows': String(rows),
        'x-cfssh-lang': lang,
      },
    });
  } catch (err) {
    ctx.waitUntil(auditFinish(env, auditId, `error: ${(err as Error)?.message ?? err}`, 0));
    throw err;
  }
  if (res.status !== 101) {
    const body = await res.clone().text().catch(() => '');
    let msg = body;
    try {
      msg = (JSON.parse(body) as { error?: string }).error ?? body;
    } catch {}
    ctx.waitUntil(auditFinish(env, auditId, `error ${res.status}: ${msg.slice(0, 300)}`, 0));
  }
  return res;
}
