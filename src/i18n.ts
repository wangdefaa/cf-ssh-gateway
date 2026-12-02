// 管理网页用英文时，网关把报错翻成英文再返回。命令行和 MCP 不带语言标记，照旧是中文。
import { makeLocalizer, type Lang } from './i18n-core';
import en from './locales/en';

export type { Lang };

export const localize = makeLocalizer(en);

/** 网页请求带 X-CFSSH-Lang；终端的 WebSocket 不能带头，用地址参数 lang */
export function reqLang(req: Request, url?: URL): Lang {
  const v = req.headers.get('x-cfssh-lang') || url?.searchParams.get('lang') || '';
  return v.toLowerCase().startsWith('en') ? 'en' : 'zh';
}

/** 出错的 JSON 响应里把 error 字段翻译掉；其他响应原样返回 */
export async function localizeResponse(res: Response, lang: Lang): Promise<Response> {
  if (lang !== 'en' || res.status < 400 || res.webSocket) return res;
  if (!(res.headers.get('content-type') || '').includes('application/json')) return res;
  let data: unknown;
  try {
    data = await res.clone().json();
  } catch {
    return res;
  }
  if (!data || typeof data !== 'object' || typeof (data as { error?: unknown }).error !== 'string') return res;
  const d = data as { error: string };
  const translated = localize(d.error, lang);
  if (translated === d.error) return res;
  const headers = new Headers(res.headers);
  headers.delete('content-length');
  return new Response(JSON.stringify({ ...d, error: translated }), { status: res.status, statusText: res.statusText, headers });
}
