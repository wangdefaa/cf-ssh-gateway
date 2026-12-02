// 在网页上配置 Workers VPC 网络绑定：纯逻辑（校验、门槛、拼绑定列表、在用检查、漂移、wrangler.jsonc 片段）。
// 调 Cloudflare API 在 cfapi.ts，接口在 vpcroute.ts。
//
// 只管类型是 vpc_network、名字又符合 NETWORK_NAME 的绑定；别的绑定一律写成 inherit 原样继承，不看也不改。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。绑定名的判断（network.ts 的 isNetworkName）由调用方传进来。
import type { CfBinding } from './cfapi';

/** 网页上最多配多少个 VPC 网络绑定 */
export const VPC_MAX = 20;
/** 在用的网络不能删：报错里最多列几台机器 */
const IN_USE_LIST_MAX = 5;

export type NameCheck = (v: unknown) => boolean;

/** 网页上配的一条绑定。target 是 cf1:network、cf1:vnet:<uuid> 或隧道 id（UUID），都是小写 */
export interface VpcBinding {
  name: string;
  target: string;
}

/** 现在生效的一条绑定。读不到 Cloudflare 上的配置时 target 是 null */
export interface VpcCurrent {
  name: string;
  target: string | null;
}

/** 上次在网页上成功应用的结果（存在 settings 里） */
export interface VpcApplied {
  bindings: VpcBinding[];
  at: number;
  by: string;
  /** 新版本的 id；改完以后没查到是 null */
  versionId: string | null;
  /** 改之前的版本 id（要退回去就回滚到它）；没查到是 null */
  fromVersionId: string | null;
}

/** 不能改的原因，按顺序取第一个 */
export type VpcBlocked = 'no-access' | 'no-access-user' | 'not-admin' | 'no-api-token' | 'read-failed';

/** vpcGate 能给出的原因（read-failed 要读过 Cloudflare 才知道） */
export type VpcGateBlocked = Exclude<VpcBlocked, 'read-failed'>;

export interface VpcView {
  editable: boolean;
  blocked: VpcBlocked | null;
  bindings: { name: string; target: string | null; machines: string[]; live: boolean }[];
  saved: VpcBinding[] | null;
  drift: boolean;
  snippet: string;
  readError: string | null;
  lastApplied: { at: number; by: string; versionId: string | null; fromVersionId: string | null } | null;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VNET_PREFIX = 'cf1:vnet:';

const byName = (a: { name: string }, b: { name: string }): number => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

/** 合法的 target 返回小写形式，否则 null。大小写都收 */
export function normalizeTarget(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  if (s === 'cf1:network') return s;
  if (s.startsWith(VNET_PREFIX)) return UUID.test(s.slice(VNET_PREFIX.length)) ? s : null;
  return UUID.test(s) ? s : null;
}

/** 校验 PUT /v1/admin/vpc 的 bindings，返回按名字排序的列表；出错返回错误信息。多余的字段忽略 */
export function validateVpcBindings(v: unknown, isName: NameCheck): VpcBinding[] | string {
  if (!Array.isArray(v)) return 'bindings 必须是数组';
  if (v.length > VPC_MAX) return `最多 ${VPC_MAX} 个 VPC 网络绑定`;
  const out: VpcBinding[] = [];
  const seen = new Set<string>();
  for (const item of v) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return 'bindings 的每一项必须是对象';
    const { name, target } = item as { name?: unknown; target?: unknown };
    if (typeof name !== 'string' || !isName(name)) {
      return 'name 必须是 VPC 或 VPC_ 开头的绑定名（大写字母、数字、下划线）';
    }
    if (seen.has(name)) return `绑定名重复: ${name}`;
    seen.add(name);
    const t = normalizeTarget(target);
    if (t === null) return `${name} 的 target 必须是 cf1:network、cf1:vnet:<uuid> 或隧道 id（UUID）`;
    out.push({ name, target: t });
  }
  return out.sort(byName);
}

export interface VpcGateInput {
  /** 配了 Cloudflare Access（ACCESS_TEAM_DOMAIN 和 ACCESS_AUD 都有） */
  accessConfigured: boolean;
  /** 这次请求是经 Access 登录的人发的（JWT 验证通过而且带 email）。服务令牌不算 */
  accessUser: boolean;
  admin: boolean;
  apiToken: boolean;
  accountId: boolean;
}

/**
 * 能不能在网页上改。都满足才行，按顺序给出第一个不满足的原因：
 * 1. 配了 Access；
 * 2. 这次请求是经 Access 登录的人发的（配了 Access 时每个请求都要验 JWT；这里再要求 JWT 带 email，服务令牌不算）；
 * 3. 管理身份；
 * 4. 配了 CF_API_TOKEN 和 CF_ACCOUNT_ID。
 * 读 Cloudflare 失败（read-failed）由调用方在这之后判断。
 */
export function vpcGate(a: VpcGateInput): VpcGateBlocked | null {
  if (!a.accessConfigured) return 'no-access';
  if (!a.accessUser) return 'no-access-user';
  if (!a.admin) return 'not-admin';
  if (!a.apiToken || !a.accountId) return 'no-api-token';
  return null;
}

export function gateMessage(blocked: VpcGateBlocked): string {
  if (blocked === 'no-access') return '没有启用 Cloudflare Access，不能在网页上修改 VPC 网络绑定';
  if (blocked === 'no-access-user') {
    return '这次请求不是经 Cloudflare Access 登录的用户发的（比如用的是服务令牌），不能修改 VPC 网络绑定';
  }
  if (blocked === 'not-admin') return '需要管理 token';
  return '没有配置 CF_API_TOKEN 或 CF_ACCOUNT_ID，不能在网页上修改 VPC 网络绑定';
}

/**
 * PUT 能不能进：先过 vpcGate，再要求是管理网页自己发的同源请求（access.ts 的 isSameOriginWebRequest）。
 * 不能进返回 403 的内容，能进返回 null。
 */
export function vpcPutDenied(a: VpcGateInput & { sameOrigin: boolean }): { status: 403; error: string; blocked?: VpcGateBlocked } | null {
  const blocked = vpcGate(a);
  if (blocked) return { status: 403, error: gateMessage(blocked), blocked };
  if (!a.sameOrigin) return { status: 403, error: '只能从管理网页修改 VPC 网络绑定' };
  return null;
}

/** base 里最多收多少项（现有绑定不会比这多） */
const BASE_MAX = 200;

/**
 * 校验 PUT 的 base：客户端上次 GET 看到的 bindings，每项只取 name 和 target（target 可以是 null）。
 * 返回整理后的列表（target 小写）；出错返回错误信息。
 */
export function validateVpcBase(v: unknown): VpcCurrent[] | string {
  if (!Array.isArray(v) || v.length > BASE_MAX) return 'base 必须是数组（上次读到的 bindings）';
  const out: VpcCurrent[] = [];
  for (const item of v) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return 'base 的每一项必须是带 name 和 target 的对象';
    const { name, target } = item as { name?: unknown; target?: unknown };
    if (typeof name !== 'string' || !name || (target !== null && typeof target !== 'string')) {
      return 'base 的每一项必须是带 name 和 target 的对象';
    }
    out.push({ name, target: target === null ? null : target.trim().toLowerCase() });
  }
  return out;
}

/** 两组绑定是不是一样：不看顺序，target 不分大小写 */
export function sameBindings(a: readonly VpcCurrent[], b: readonly VpcCurrent[]): boolean {
  if (a.length !== b.length) return false;
  const key = (x: VpcCurrent) => JSON.stringify([x.name, x.target === null ? null : x.target.toLowerCase()]);
  const left = a.map(key).sort();
  const right = b.map(key).sort();
  return left.every((k, i) => k === right[i]);
}

/** 这条绑定归不归网页管：类型是 vpc_network，名字符合 NETWORK_NAME */
export function isManagedBinding(b: CfBinding, isName: NameCheck): boolean {
  return b.type === 'vpc_network' && isName(b.name);
}

/** Cloudflare 返回的 VPC 绑定的目标。认不出来（两个字段都没有，或者带了奇怪的字符）返回 null */
function targetOf(b: CfBinding): string | null {
  const raw = typeof b.tunnel_id === 'string' && b.tunnel_id ? b.tunnel_id : b.network_id;
  if (typeof raw !== 'string') return null;
  return normalizeTarget(raw) ?? (/^[A-Za-z0-9:._-]{1,100}$/.test(raw) ? raw.toLowerCase() : null);
}

/** 从 Cloudflare 返回的全部绑定里取出网页管的那些，按名字排序 */
export function currentVpc(bindings: readonly CfBinding[], isName: NameCheck): VpcCurrent[] {
  return bindings
    .filter((b) => isManagedBinding(b, isName))
    .map((b) => ({ name: b.name, target: targetOf(b) }))
    .sort(byName);
}

export function toCfBinding(b: VpcBinding): CfBinding {
  return b.target.startsWith('cf1:')
    ? { type: 'vpc_network', name: b.name, network_id: b.target }
    : { type: 'vpc_network', name: b.name, tunnel_id: b.target };
}

/**
 * 拼出要 PATCH 回去的完整绑定列表。绑定是整体替换的：
 * 不归网页管的（D1、R2、Durable Object、Secret、变量、静态资源……）只取名字，写成 inherit 原样继承，
 * 值和别的字段一概不带（Secret 的内容也就不会经手）；归网页管的换成新列表。
 * 新列表里的名字撞上了不归网页管的绑定时返回 conflict，不能发。
 */
export function planBindings(
  existing: readonly CfBinding[],
  next: readonly VpcBinding[],
  isName: NameCheck,
): { bindings: CfBinding[] } | { conflict: string } {
  const kept: CfBinding[] = existing.filter((b) => !isManagedBinding(b, isName)).map((b) => ({ type: 'inherit', name: b.name }));
  const taken = new Set(kept.map((b) => b.name));
  const clash = next.find((b) => taken.has(b.name));
  if (clash) return { conflict: clash.name };
  return { bindings: [...kept, ...next.map(toCfBinding)] };
}

export interface NetworkInUse {
  name: string;
  machines: string[];
}

/** 这次修改会删掉、但还有机器在用的网络。usage：网络名 → 直连时用它的机器名 */
export function removedInUse(
  current: readonly VpcCurrent[],
  next: readonly VpcBinding[],
  usage: ReadonlyMap<string, string[]>,
): NetworkInUse[] {
  const keep = new Set(next.map((b) => b.name));
  return current
    .filter((c) => !keep.has(c.name) && (usage.get(c.name)?.length ?? 0) > 0)
    .map((c) => ({ name: c.name, machines: [...(usage.get(c.name) ?? [])].sort() }))
    .sort(byName);
}

export function inUseMessage(u: NetworkInUse): string {
  const m = u.machines;
  const list = m.length > IN_USE_LIST_MAX ? `${m.slice(0, IN_USE_LIST_MAX).join('、')} 等 ${m.length} 台` : m.join('、');
  return `网络 ${u.name} 还有机器在用，不能删除：${list}`;
}

/**
 * 网页上应用过的和现在生效的对不上（比如被 wrangler deploy 覆盖了）。
 * 没应用过不算。比名字和目标；现在生效的那边读不到目标（null）时只比名字。
 */
export function isDrift(saved: readonly VpcBinding[] | null, current: readonly VpcCurrent[]): boolean {
  if (!saved) return false;
  if (saved.length !== current.length) return true;
  const now = new Map(current.map((c) => [c.name, c.target]));
  for (const s of saved) {
    if (!now.has(s.name)) return true;
    const t = now.get(s.name);
    if (t !== null && t !== undefined && t.toLowerCase() !== s.target.toLowerCase()) return true;
  }
  return false;
}

/** 可以贴进 wrangler.jsonc 的文本 */
export function vpcSnippet(list: readonly VpcBinding[]): string {
  if (!list.length) return '"vpc_networks": []';
  const rows = list.map((b) => {
    const field = b.target.startsWith('cf1:') ? 'network_id' : 'tunnel_id';
    return `  { "binding": ${JSON.stringify(b.name)}, "${field}": ${JSON.stringify(b.target)} }`;
  });
  return `"vpc_networks": [\n${rows.join(',\n')}\n]`;
}

/** 审计里写一组绑定：VPC=cf1:network、VPC_HOME=<隧道 id>；读不到目标的写 ? */
export function bindingsText(list: readonly VpcCurrent[]): string {
  return list.length ? list.map((b) => `${b.name}=${b.target ?? '?'}`).join('、') : '无';
}

/** 一次部署里的版本（cfapi.ts 的 CfDeployment 的一部分） */
export interface DeploymentVersions {
  versions: { versionId: string; percentage: number }[];
}

/** 一次部署里流量比例最大的版本 */
export function topVersionId(d: DeploymentVersions | undefined): string | null {
  let best: { versionId: string; percentage: number } | null = null;
  for (const v of d?.versions ?? []) if (!best || v.percentage > best.percentage) best = v;
  return best ? best.versionId : null;
}

/** 这些部署里有没有这个版本 */
export function deploymentsInclude(list: readonly DeploymentVersions[], versionId: string): boolean {
  const id = versionId.toLowerCase();
  return list.some((d) => d.versions.some((v) => v.versionId.toLowerCase() === id));
}

/**
 * 发出去的修改有没有结果是不确定的：请求没收到响应（超时、断连，httpStatus 是 null）或者 Cloudflare 回了 5xx。
 * 4xx、重定向是明确没改。认不出来的错误也当不确定。
 */
function isUncertain(e: unknown): boolean {
  const status = (e as { httpStatus?: unknown } | null)?.httpStatus;
  return typeof status !== 'number' || status >= 500;
}

/** applyVpcUpdate 要用到的外部动作，全部由调用方传进来（接口里是真的，单元测试里是假的） */
export interface VpcUpdateDeps {
  isName: NameCheck;
  /** 谁在改（审计身份） */
  by: string;
  /** 正在运行的这个版本的 id（version_metadata 绑定）；没有这个绑定是 null */
  currentVersionId: string | null;
  /** CF_SCRIPT_NAME 指向的那个 Worker 最近的部署，第一项是最新的（只读） */
  deployments: () => Promise<DeploymentVersions[]>;
  /** 读 Cloudflare 上现有的全部绑定（只读） */
  readBindings: () => Promise<CfBinding[]>;
  /** 整体替换绑定（真正改东西的一步） */
  patchBindings: (bindings: CfBinding[]) => Promise<void>;
  /** 网络名 → 直连时用它的机器名 */
  usage: () => Promise<ReadonlyMap<string, string[]>>;
  /** 先写一条 started 的审计再跑 fn，跑完补结果。写不进去必须抛错、不能跑 fn */
  audited: <T>(detail: string, fn: () => Promise<T>, outcome: (r: T) => string) => Promise<T>;
  /** 事后记一条审计（还没走到修改那一步就失败的） */
  log: (detail: string, outcome: string) => void;
  saveApplied: (applied: VpcApplied) => Promise<void>;
  /** 把调 Cloudflare API 抛出的错误换成能给用户看的文字（不含 Token） */
  errorText: (e: unknown) => string;
  now?: () => number;
}

export type VpcUpdateResult =
  | { ok: true; applied: VpcApplied; usage: ReadonlyMap<string, string[]> }
  | {
      ok: false;
      status: number;
      error: string;
      inUse?: NetworkInUse[];
      /** 现有绑定和客户端上次看到的不一样了 */
      stale?: true;
      /** 改没改成不知道 */
      unknown?: true;
    };

/** 审计里成功的结果：ok，后面跟新版本、改前的版本和几个标记 */
function okOutcome(a: VpcApplied, flags: { rechecked: boolean; saved: boolean }): string {
  const parts = ['ok'];
  if (a.versionId) parts.push(`version=${a.versionId}`);
  if (a.fromVersionId) parts.push(`from=${a.fromVersionId}`);
  // 修改请求没收到结果，重读以后确认已经生效
  if (flags.rechecked) parts.push('rechecked');
  // 绑定改好了，但结果没记进设置
  if (!flags.saved) parts.push('settings-not-saved');
  return parts.join(' ');
}

/**
 * 把 VPC 网络绑定改成 next（已经校验过）。base 是客户端上次看到的现有绑定。顺序：
 * 1. 查目标脚本的部署（只读）：当前版本的 id 不在里面，说明 CF_SCRIPT_NAME 指向的不是当前这个 Worker，409，不改。
 *    顺带记下改前的版本 id。
 * 2. 读现有绑定（只读）。和 base 不一样：409 stale，不改。
 * 3. 名字撞了不归网页管的绑定、要删的网络还有机器在用：409，不改。
 * 4. 写审计 started（改前 → 改后）。写不进去 audited 抛错，不改。
 * 5. PATCH，不重试。Cloudflare 明确拒绝：502。没收到结果（超时、断连、5xx）：重读一次现有绑定，
 *    和要改成的一致按成功，不一致（没改，或者成了别的样子）按失败（502），读不到就是结果未知（504）。
 * 6. 查新版本的 id（查不到不算失败），把结果存进设置，审计记成功。
 * 第 1、2 步读失败：记一条失败的审计，502。
 */
export async function applyVpcUpdate(next: VpcBinding[], base: readonly VpcCurrent[], d: VpcUpdateDeps): Promise<VpcUpdateResult> {
  const now = d.now ?? Date.now;
  const readFailed = (e: unknown): VpcUpdateResult => {
    const error = d.errorText(e);
    d.log(`修改 VPC 网络绑定为 ${bindingsText(next)}（没读到现有绑定）`, `error 502: ${error}`);
    return { ok: false, status: 502, error };
  };

  if (!d.currentVersionId) {
    return {
      ok: false,
      status: 409,
      error: '没有 version_metadata 绑定（wrangler.jsonc 的 version_metadata），没法确认 CF_SCRIPT_NAME 指向的是当前这个 Worker',
    };
  }
  let before: DeploymentVersions[];
  try {
    before = await d.deployments();
  } catch (e) {
    return readFailed(e);
  }
  if (!deploymentsInclude(before, d.currentVersionId)) {
    return {
      ok: false,
      status: 409,
      error: 'CF_SCRIPT_NAME 指向的不是当前这个 Worker，没有修改。Worker 改过名字、或者用 --env 部署（名字是 name-env）时要配它',
    };
  }
  const fromVersionId = topVersionId(before[0]);

  let existing: CfBinding[];
  try {
    existing = await d.readBindings();
  } catch (e) {
    return readFailed(e);
  }
  const current = currentVpc(existing, d.isName);
  if (!sameBindings(base, current)) {
    return { ok: false, status: 409, error: 'VPC 网络绑定已经被改过，请刷新后再改', stale: true };
  }
  const plan = planBindings(existing, next, d.isName);
  if ('conflict' in plan) return { ok: false, status: 409, error: `绑定名 ${plan.conflict} 已经被别的绑定占用` };
  const usage = await d.usage();
  const inUse = removedInUse(current, next, usage);
  if (inUse.length) return { ok: false, status: 409, error: inUseMessage(inUse[0]), inUse };

  type Step =
    | { ok: true; applied: VpcApplied; rechecked: boolean; saved: boolean }
    | { ok: false; status: number; error: string; unknown?: true };
  const r = await d.audited<Step>(
    `修改 VPC 网络绑定：${bindingsText(current)} → ${bindingsText(next)}`,
    async () => {
      let rechecked = false;
      try {
        await d.patchBindings(plan.bindings);
      } catch (e) {
        const error = d.errorText(e);
        if (!isUncertain(e)) return { ok: false, status: 502, error };
        // 没收到结果：不重发，重读一次看到底改没改
        let after: VpcCurrent[];
        try {
          after = currentVpc(await d.readBindings(), d.isName);
        } catch (e2) {
          return {
            ok: false,
            status: 504,
            error: `修改请求没有收到 Cloudflare 的结果（${error}），重读也失败了（${d.errorText(e2)}）：结果未知，请刷新确认`,
            unknown: true,
          };
        }
        if (!sameBindings(after, next)) {
          return {
            ok: false,
            status: 502,
            error: `修改请求没有收到 Cloudflare 的结果（${error}），重读发现绑定没有变成要改的样子，请刷新后再试`,
          };
        }
        rechecked = true;
      }
      // PATCH 不返回新版本的 id，再查一次最新部署：和改前不一样的才是新版本。查不到不影响结果，只是少记一个版本 id
      let versionId: string | null = null;
      try {
        const latest = topVersionId((await d.deployments())[0]);
        if (latest && latest !== fromVersionId) versionId = latest;
      } catch {
        versionId = null;
      }
      const applied: VpcApplied = { bindings: next, at: now(), by: d.by, versionId, fromVersionId };
      let saved = true;
      try {
        await d.saveApplied(applied);
      } catch {
        saved = false;
      }
      return { ok: true, applied, rechecked, saved };
    },
    (step) => (step.ok ? okOutcome(step.applied, step) : `error ${step.status}: ${step.error}`),
  );
  if (!r.ok) return r;
  if (!r.saved) {
    // 绑定已经改了但没记下来：不报成功，不然页面以为设置里的就是现在的
    return { ok: false, status: 500, error: '绑定已经改好，但结果没记进设置。刷新页面后把现在的列表再保存一次' };
  }
  return { ok: true, applied: r.applied, usage };
}

/** 解析 settings 里存的上次应用结果；没有或者内容不对返回 null */
export function parseApplied(raw: string | null | undefined, isName: NameCheck): VpcApplied | null {
  if (!raw) return null;
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!v || typeof v !== 'object' || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const bindings = validateVpcBindings(o.bindings, isName);
  if (typeof bindings === 'string') return null;
  if (typeof o.at !== 'number' || !Number.isFinite(o.at) || typeof o.by !== 'string') return null;
  const id = (x: unknown): string | null => (typeof x === 'string' && x ? x : null);
  return { bindings, at: o.at, by: o.by, versionId: id(o.versionId), fromVersionId: id(o.fromVersionId) };
}

/**
 * 拼 GET / PUT /v1/admin/vpc 的返回。
 * current：现在生效的绑定（能读 Cloudflare 时以它为准；读不了时是 env 里的绑定名，target 为 null）。
 * snippet 按上次应用的生成；没应用过就按现在生效的，其中有读不到目标的时候给空串（拼不出能用的配置）。
 */
export function buildVpcView(a: {
  blocked: VpcBlocked | null;
  current: readonly VpcCurrent[];
  liveNames: readonly string[];
  usage: ReadonlyMap<string, string[]>;
  applied: VpcApplied | null;
  readError: string | null;
}): VpcView {
  const live = new Set(a.liveNames);
  const current = [...a.current].sort(byName);
  const saved = a.applied ? a.applied.bindings : null;
  const known = current.every((c) => c.target !== null);
  const source = saved ?? (known ? (current as VpcBinding[]) : null);
  return {
    editable: a.blocked === null,
    blocked: a.blocked,
    bindings: current.map((c) => ({
      name: c.name,
      target: c.target,
      machines: [...(a.usage.get(c.name) ?? [])].sort(),
      live: live.has(c.name),
    })),
    saved,
    drift: isDrift(saved, current),
    snippet: source ? vpcSnippet(source) : '',
    readError: a.readError,
    lastApplied: a.applied
      ? { at: a.applied.at, by: a.applied.by, versionId: a.applied.versionId, fromVersionId: a.applied.fromVersionId }
      : null,
  };
}
