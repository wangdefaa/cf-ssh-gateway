// 在网页上配置 Workers VPC 网络绑定：GET / PUT /v1/admin/vpc。
// 网关拿着 CF_API_TOKEN 调 Cloudflare API 改自己的绑定（cfapi.ts），校验和拼装在 vpc.ts。
//
// 安全上的几条：
// - 只有这次请求是经 Access 登录的人发的（JWT 带 email）、是管理身份、又配了 Token 时才会用 Token（读也一样）。
// - 修改另外要求是管理网页自己发的同源请求，而且 CF_SCRIPT_NAME 指向的确实是当前这个 Worker。
// - 先审计再执行：PATCH 之前先写 vpc.update 的 started，写不进去就拒绝。
// - Token 不进日志、报错、审计和返回值；Cloudflare 的报错只转述错误码和消息。
import type { Env } from './env';
import type { Actor } from './auth';
import { type AuditEntry, getSettingValue, networkUsers, putSetting } from './db';
import { HttpError, audited, readJson } from './http';
import { localize, reqLang } from './i18n';
import { isNetworkName, listNetworks } from './network';
import { isSameOriginWebRequest } from './access';
import { type CfApiConfig, cfErrorText, listDeployments, patchWorkerBindings, readWorkerBindings } from './cfapi';
import {
  type VpcApplied,
  type VpcBlocked,
  type VpcCurrent,
  type VpcGateInput,
  applyVpcUpdate,
  buildVpcView,
  currentVpc,
  parseApplied,
  validateVpcBase,
  validateVpcBindings,
  vpcGate,
  vpcPutDenied,
} from './vpc';

type Log = (e: Omit<AuditEntry, 'actor'>) => void;

/** settings 里存上次在网页上应用的结果（绑定列表、时间、谁、新版本 id），一行存完 */
const K_APPLIED = 'vpc.applied';
/** 没配 CF_SCRIPT_NAME 时的 Worker 名字，和 wrangler.jsonc 的 name 一致 */
const DEFAULT_SCRIPT_NAME = 'cf-ssh-gateway';

function gateInput(env: Env, actor: Actor): VpcGateInput {
  return {
    accessConfigured: !!env.ACCESS_TEAM_DOMAIN && !!env.ACCESS_AUD,
    accessUser: actor.access === true,
    admin: actor.admin,
    apiToken: !!env.CF_API_TOKEN?.trim(),
    accountId: !!env.CF_ACCOUNT_ID?.trim(),
  };
}

/** 调用前已经过了门槛（vpcGate 返回 null），两项一定有值 */
function cfConfig(env: Env): CfApiConfig {
  return {
    accountId: (env.CF_ACCOUNT_ID ?? '').trim(),
    scriptName: env.CF_SCRIPT_NAME?.trim() || DEFAULT_SCRIPT_NAME,
    token: (env.CF_API_TOKEN ?? '').trim(),
  };
}

async function loadApplied(env: Env): Promise<VpcApplied | null> {
  return parseApplied(await getSettingValue(env, K_APPLIED), isNetworkName);
}

/** env 里的 VPC 绑定名，目标读不到 */
function envBindings(env: Env): VpcCurrent[] {
  return listNetworks(env).map((name) => ({ name, target: null }));
}

async function getVpc(req: Request, env: Env, actor: Actor, url: URL): Promise<Response> {
  let blocked: VpcBlocked | null = vpcGate(gateInput(env, actor));
  let current: VpcCurrent[] | null = null;
  let readError: string | null = null;
  if (!blocked) {
    const cfg = cfConfig(env);
    try {
      current = currentVpc(await readWorkerBindings(cfg), isNetworkName);
    } catch (e) {
      blocked = 'read-failed';
      readError = localize(cfErrorText(e, cfg.token), reqLang(req, url));
    }
  }
  const [usage, applied] = await Promise.all([networkUsers(env), loadApplied(env)]);
  return Response.json(
    buildVpcView({
      blocked,
      current: current ?? envBindings(env),
      liveNames: listNetworks(env),
      usage,
      applied,
      readError,
    }),
  );
}

async function putVpc(req: Request, env: Env, ctx: ExecutionContext, actor: Actor, log: Log): Promise<Response> {
  const denied = vpcPutDenied({ ...gateInput(env, actor), sameOrigin: isSameOriginWebRequest(req) });
  if (denied) {
    log({ action: 'vpc.update', outcome: `error 403: ${denied.error}` });
    return Response.json({ error: denied.error, ...(denied.blocked ? { blocked: denied.blocked } : {}) }, { status: 403 });
  }
  const body = await readJson(req, 32 * 1024);
  const next = validateVpcBindings(body.bindings, isNetworkName);
  if (typeof next === 'string') throw new HttpError(400, next);
  const base = validateVpcBase(body.base);
  if (typeof base === 'string') throw new HttpError(400, base);
  const cfg = cfConfig(env);
  const versionId = env.CF_VERSION_METADATA?.id;

  const r = await applyVpcUpdate(next, base, {
    isName: isNetworkName,
    by: actor.name,
    currentVersionId: typeof versionId === 'string' && versionId ? versionId : null,
    deployments: async () => {
      try {
        return await listDeployments(cfg);
      } catch (e) {
        console.error('vpc deployments lookup failed', cfErrorText(e, cfg.token));
        throw e;
      }
    },
    readBindings: () => readWorkerBindings(cfg),
    patchBindings: (bindings) => patchWorkerBindings(cfg, bindings),
    usage: () => networkUsers(env),
    // 先写 started 再 PATCH，写不进去 audited 直接拒绝（503）
    audited: (detail, fn, outcome) => audited(env, ctx, actor, { action: 'vpc.update', detail }, fn, outcome),
    log: (detail, outcome) => log({ action: 'vpc.update', detail, outcome }),
    saveApplied: async (applied) => {
      const value = JSON.stringify(applied);
      try {
        await putSetting(env, K_APPLIED, value, actor.name);
      } catch (e) {
        // 绑定已经改了，这一行没写上的话页面会以为设置里的还是现在的：再试一次
        console.error('vpc applied save failed, retrying', (e as Error)?.message);
        try {
          await putSetting(env, K_APPLIED, value, actor.name);
        } catch (e2) {
          console.error('vpc applied save failed', (e2 as Error)?.message);
          throw e2;
        }
      }
    },
    errorText: (e) => cfErrorText(e, cfg.token),
  });
  if (!r.ok) {
    return Response.json(
      {
        error: r.error,
        ...(r.inUse ? { inUse: r.inUse } : {}),
        ...(r.stale ? { stale: true } : {}),
        ...(r.unknown ? { unknown: true } : {}),
      },
      { status: r.status },
    );
  }

  // Cloudflare 已经接受了新列表，直接按它返回。新版本生效要几秒：这时 env 里多半还是旧的绑定，新加的 live 是 false
  return Response.json(
    buildVpcView({
      blocked: null,
      current: next,
      liveNames: listNetworks(env),
      usage: r.usage,
      applied: r.applied,
      readError: null,
    }),
  );
}

/** 处理 /v1/admin/vpc；方法不匹配返回 null。调用方已确认 actor 是管理员 */
export async function vpcRoute(
  req: Request,
  env: Env,
  ctx: ExecutionContext,
  actor: Actor,
  url: URL,
  log: Log,
): Promise<Response | null> {
  if (url.pathname !== '/v1/admin/vpc') return null;
  if (req.method === 'GET') return getVpc(req, env, actor, url);
  if (req.method === 'PUT') return putVpc(req, env, ctx, actor, log);
  return null;
}
