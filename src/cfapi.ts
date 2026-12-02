// Cloudflare API 客户端：读、改这个 Worker 自己的 settings，只给「在网页上配置 VPC 网络绑定」用（见 vpc.ts、vpcroute.ts）。
// API 地址和 fetch 都能注入，单元测试传假的；线上不注入，固定请求 api.cloudflare.com。
// Token 只放进请求头：不进报错、日志、审计和返回值。Cloudflare 返回的报错只转述错误码和消息，并且再过一遍 scrubSecrets。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export const CF_API_BASE = 'https://api.cloudflare.com/client/v4';

/** 每次调用最多等多久 */
const TIMEOUT_MS = 15_000;
/** 报错里最多转述几条 Cloudflare 的错误、每条最长多少字符 */
const MAX_ERRORS = 3;
const MAX_ERROR_LEN = 300;

export type CfFetch = (url: string, init: RequestInit) => Promise<Response>;

export interface CfApiConfig {
  accountId: string;
  /** Worker 的名字（wrangler.jsonc 的 name） */
  scriptName: string;
  token: string;
  /** 只给测试用：默认 CF_API_BASE */
  base?: string;
  /** 只给测试用：默认全局 fetch */
  fetch?: CfFetch;
}

/** settings 里的一条绑定。只用到 type 和 name；VPC 绑定再读 network_id / tunnel_id */
export interface CfBinding {
  type: string;
  name: string;
  [key: string]: unknown;
}

export interface CfErrorItem {
  code: number | null;
  message: string;
}

/** message 已经是可以直接给用户看的中文，不含 Token */
export class CfApiError extends Error {
  /** HTTP 状态码；请求没发出去（网络错误、超时）时是 null */
  httpStatus: number | null;
  errors: CfErrorItem[];
  constructor(message: string, httpStatus: number | null, errors: CfErrorItem[] = []) {
    super(message);
    this.name = 'CfApiError';
    this.httpStatus = httpStatus;
    this.errors = errors;
  }
}

/**
 * 把文字里可能是凭据的部分盖掉：传进来的 secrets 原文、Bearer 后面的值、Authorization 之类的头、
 * 40 个字符以上的连续 token 样字符串。再去掉控制字符，超长截断。
 * Cloudflare 的报错按理不会回显请求头，这是兜底。
 */
export function scrubSecrets(text: unknown, secrets: readonly string[] = []): string {
  let s = typeof text === 'string' ? text : String(text ?? '');
  for (const secret of secrets) {
    if (secret && secret.length >= 8) s = s.split(secret).join('***');
  }
  s = s
    .replace(/\b(authorization|x-auth-key|x-auth-user-service-key|cf-access-jwt-assertion|cf-access-client-secret|cookie)\b\s*[:=]\s*(?:bearer\s+)?\S+/gi, '$1: ***')
    .replace(/\bbearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, 'Bearer ***')
    .replace(/[A-Za-z0-9_-]{40,}/g, '***')
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .trim();
  return s.length > MAX_ERROR_LEN ? `${s.slice(0, MAX_ERROR_LEN)}…` : s;
}

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v);
}

function parseErrors(v: unknown, token: string): CfErrorItem[] {
  if (!Array.isArray(v)) return [];
  const out: CfErrorItem[] = [];
  for (const e of v) {
    if (!isObj(e)) continue;
    const code = typeof e.code === 'number' && Number.isFinite(e.code) ? e.code : null;
    const message = typeof e.message === 'string' ? scrubSecrets(e.message, [token]) : '';
    if (code === null && !message) continue;
    out.push({ code, message });
    if (out.length >= MAX_ERRORS) break;
  }
  return out;
}

function errorItemsText(items: CfErrorItem[]): string {
  return items.map((i) => (i.code === null ? i.message : i.message ? `${i.code} ${i.message}` : String(i.code))).join('; ');
}

function badFormat(httpStatus: number): CfApiError {
  return new CfApiError(`Cloudflare API 返回的内容不是预期的格式（HTTP ${httpStatus}）`, httpStatus);
}

function scriptUrl(cfg: CfApiConfig, suffix: string): string {
  const base = (cfg.base ?? CF_API_BASE).replace(/\/+$/, '');
  return `${base}/accounts/${encodeURIComponent(cfg.accountId)}/workers/scripts/${encodeURIComponent(cfg.scriptName)}${suffix}`;
}

/** 调一次 Cloudflare API，返回信封里的 result。任何失败都抛 CfApiError（message 不含 Token） */
async function call(cfg: CfApiConfig, method: string, suffix: string, body?: FormData): Promise<unknown> {
  const doFetch: CfFetch = cfg.fetch ?? ((u, i) => fetch(u, i));
  let res: Response;
  try {
    res = await doFetch(scriptUrl(cfg, suffix), {
      method,
      headers: { Authorization: `Bearer ${cfg.token}` },
      body,
      // 不跟随重定向：Authorization 头不能被带到别的地址去
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
  } catch (e) {
    throw new CfApiError(`连不上 Cloudflare API：${scrubSecrets((e as Error)?.message ?? e, [cfg.token])}`, null);
  }
  let data: unknown = null;
  try {
    data = JSON.parse(await res.text());
  } catch {
    data = null;
  }
  const envelope = isObj(data) ? data : null;
  if (!res.ok || !envelope || envelope.success !== true) {
    const errors = parseErrors(envelope?.errors, cfg.token);
    if (errors.length) {
      throw new CfApiError(`Cloudflare API 报错（HTTP ${res.status}）：${errorItemsText(errors)}`, res.status, errors);
    }
    if (!res.ok) throw new CfApiError(`Cloudflare API 报错（HTTP ${res.status}）`, res.status);
    throw badFormat(res.status);
  }
  return envelope.result;
}

/**
 * 从 settings 的 result 里取出绑定列表。格式不对就抛错，不当成「没有绑定」：
 * 绑定是整体替换的，读漏一条，写回去时那条就被删了。
 */
function bindingsOf(result: unknown, httpStatus: number): CfBinding[] {
  const list = isObj(result) ? result.bindings : undefined;
  if (!Array.isArray(list)) {
    throw badFormat(httpStatus);
  }
  for (const b of list) {
    if (!isObj(b) || typeof b.type !== 'string' || !b.type || typeof b.name !== 'string' || !b.name) {
      throw badFormat(httpStatus);
    }
  }
  return list as CfBinding[];
}

/** 读这个 Worker 现在的全部绑定：GET /accounts/{account_id}/workers/scripts/{script_name}/settings */
export async function readWorkerBindings(cfg: CfApiConfig): Promise<CfBinding[]> {
  return bindingsOf(await call(cfg, 'GET', '/settings'), 200);
}

/**
 * 整体替换这个 Worker 的绑定：PATCH 同一个地址，multipart/form-data，一个名为 settings 的部分，内容是 JSON。
 * 只带 bindings，别的设置不动。Cloudflare 会生成一个新版本并部署。成功才返回，返回的内容不用。
 * 抛出的 CfApiError 里 httpStatus 是 null（超时、断连）或 5xx 时，改没改成是不确定的，调用方要重读确认。
 */
export async function patchWorkerBindings(cfg: CfApiConfig, bindings: CfBinding[]): Promise<void> {
  const form = new FormData();
  // 和官方 SDK 一样：settings 作为一个带 application/json 类型的文件部分发出去
  form.set('settings', new Blob([JSON.stringify({ bindings })], { type: 'application/json' }), 'settings');
  await call(cfg, 'PATCH', '/settings', form);
}

export interface CfDeployment {
  id: string | null;
  /** 毫秒时间戳，解析不了是 null */
  createdOn: number | null;
  /** 这次部署里的版本和各自的流量比例 */
  versions: { versionId: string; percentage: number }[];
}

/**
 * 这个 Worker 最近的部署：GET .../deployments，列表第一项就是正在生效的部署。两个用处：
 * 改之前确认 CF_SCRIPT_NAME 指向的就是当前这个 Worker（当前版本的 id 要在里面），顺带记下改前的版本；
 * settings 的 PATCH 不返回新版本的 id，改完以后再查一次。
 */
export async function listDeployments(cfg: CfApiConfig): Promise<CfDeployment[]> {
  const result = await call(cfg, 'GET', '/deployments');
  const list = isObj(result) ? result.deployments : undefined;
  if (!Array.isArray(list)) {
    throw badFormat(200);
  }
  const out: CfDeployment[] = [];
  for (const d of list) {
    if (!isObj(d)) continue;
    const versions: CfDeployment['versions'] = [];
    for (const v of Array.isArray(d.versions) ? d.versions : []) {
      // 版本 id 会写进审计和设置，只认 UUID 那样的字符
      if (!isObj(v) || typeof v.version_id !== 'string' || !/^[0-9A-Fa-f-]{8,64}$/.test(v.version_id)) continue;
      versions.push({ versionId: v.version_id.toLowerCase(), percentage: typeof v.percentage === 'number' ? v.percentage : 0 });
    }
    const created = typeof d.created_on === 'string' ? Date.parse(d.created_on) : NaN;
    out.push({ id: typeof d.id === 'string' ? d.id : null, createdOn: Number.isFinite(created) ? created : null, versions });
  }
  return out;
}

/** 有还没部署的版本、或者正在按比例灰度时，Cloudflare 不让改 settings，报这两个错误码 */
const PENDING_VERSION_CODES = [10214, 10215];
/** Token 没有 Workers VPC 的权限（Connectivity Directory）时报这个错误码 */
const VPC_PERMISSION_CODE = 10196;

/** 调 Cloudflare API 出错时给用户看的文字（不含 Token） */
export function cfErrorText(e: unknown, token: string): string {
  if (e instanceof CfApiError) {
    if (e.errors.some((x) => x.code !== null && PENDING_VERSION_CODES.includes(x.code))) {
      return `有还没部署的版本或正在灰度，先部署再改（${e.message}）`;
    }
    if (e.errors.some((x) => x.code === VPC_PERMISSION_CODE)) {
      return `Token 缺少 Workers VPC 的权限：绑 cf1:network 或虚拟网络要加 Account → Connectivity Directory → Bind，直接绑隧道要 Connectivity Directory Admin（${e.message}）`;
    }
    return e.message;
  }
  return `调用 Cloudflare API 失败：${scrubSecrets((e as Error)?.message ?? e, [token])}`;
}
