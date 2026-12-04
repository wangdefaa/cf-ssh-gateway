// 身份别名：经 Cloudflare Access 进来的身份（邮箱、服务令牌的 ID）在管理网页上显示成易读的名字。
// 只影响网页上的显示：审计记录、导出、筛选和接口里的身份原样不动。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export interface ActorAlias {
  /** Access 身份：邮箱，或者服务令牌的 ID（xxx.access）。存小写 */
  identity: string;
  /** 网页上显示的名字 */
  name: string;
}

export const ACTOR_ALIAS_MAX = 100;
export const ACTOR_ALIAS_IDENTITY_MAX = 128;
export const ACTOR_ALIAS_NAME_MAX = 32;

/** 控制字符、零宽字符、改变文字方向的字符：显示名里有它们，看到的和实际的会不一样 */
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;
const EMAIL = /^[^\s@()/]+@[^\s@()/]+$/;
const SERVICE_TOKEN = /^[^\s@()/]+\.access$/;

/** 网关自己用的身份名：管理 token 记成 admin，定时清理记成 system。显示名和令牌名都不能用（不分大小写） */
export const RESERVED_ACTOR_NAMES: readonly string[] = ['admin', 'system'];

/** 显示名、令牌名互相比较时用的写法：不分大小写 */
export function actorNameKey(name: string): string {
  return name.trim().toLowerCase();
}

/** 长得像 Access 身份（邮箱、服务令牌 ID）：这样的显示名会被看成另一个人 */
export function looksLikeIdentity(name: string): boolean {
  const s = name.trim().toLowerCase();
  return EMAIL.test(s) || SERVICE_TOKEN.test(s);
}

/**
 * 校验一份映射。返回整理好的列表（去首尾空白，身份转小写，按身份排序），出错返回错误信息。
 * 显示名不能有括号和斜杠：审计身份用它们接 Access 身份和 /mcp，显示名里有的话会看成另一种身份。
 * 显示名也不能让人认错成别的主体：不能是 admin、system，不能长得像邮箱或服务令牌 ID。
 * 和令牌重名要查库，在保存的地方另查（admin.ts）。几个身份叫同一个名字是允许的（一个人有邮箱和服务令牌两种身份）。
 * stored：读存下的映射时用，不查「认错主体」这几条——它们是后来加的，不能因为旧数据里有一条不合新规矩就把整份映射当成没有
 */
export function validateActorAliases(v: unknown, stored = false): ActorAlias[] | string {
  if (!Array.isArray(v)) return 'actorAliases 必须是数组';
  if (v.length > ACTOR_ALIAS_MAX) return `身份别名最多 ${ACTOR_ALIAS_MAX} 条`;
  const out: ActorAlias[] = [];
  const seen = new Set<string>();
  for (const item of v as unknown[]) {
    const o = item as { identity?: unknown; name?: unknown } | null;
    if (!o || typeof o !== 'object' || typeof o.identity !== 'string' || typeof o.name !== 'string') {
      return 'actorAliases 的每一项要有 identity 和 name';
    }
    const identity = o.identity.trim().toLowerCase();
    const name = o.name.trim();
    if (
      !identity ||
      identity.length > ACTOR_ALIAS_IDENTITY_MAX ||
      HIDDEN.test(identity) ||
      !(EMAIL.test(identity) || SERVICE_TOKEN.test(identity))
    ) {
      return `身份须为邮箱或以 .access 结尾的 Access 服务令牌 ID（最长 ${ACTOR_ALIAS_IDENTITY_MAX} 字符）`;
    }
    if (!name || [...name].length > ACTOR_ALIAS_NAME_MAX || HIDDEN.test(name) || /[()/]/.test(name)) {
      return `显示名须为 1–${ACTOR_ALIAS_NAME_MAX} 个字符，不能包含括号、斜杠或不可见字符`;
    }
    if (!stored) {
      if (RESERVED_ACTOR_NAMES.includes(actorNameKey(name))) return `显示名不能用 ${name}：这是网关自己的身份名`;
      if (looksLikeIdentity(name)) return `显示名不能是邮箱或服务令牌 ID 的样子: ${name}`;
      // oauth: 开头的是 OAuth 授权在审计里的身份名（oauth.ts 的 OAUTH_ACTOR_PREFIX）
      if (actorNameKey(name).startsWith('oauth:')) return `显示名不能以 oauth: 开头: ${name}`;
    }
    if (seen.has(identity)) return `身份重复: ${identity}`;
    seen.add(identity);
    out.push({ identity, name });
  }
  return out.sort((a, b) => (a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0));
}

/** 还原存下的映射；读不懂的当成没有 */
export function parseActorAliases(raw: string | null | undefined): ActorAlias[] {
  if (!raw) return [];
  try {
    const list = validateActorAliases(JSON.parse(raw), true);
    return typeof list === 'string' ? [] : list;
  } catch {
    return [];
  }
}

export interface ActorAliasChange {
  kind: 'add' | 'remove' | 'rename';
  identity: string;
  /** 现在的显示名；删除时是删掉的那个 */
  name: string;
  /** 改名之前的显示名 */
  before?: string;
}

/** 两份映射差在哪：按身份排好，写审计用 */
export function diffActorAliases(before: ActorAlias[], after: ActorAlias[]): ActorAliasChange[] {
  const old = new Map(before.map((a) => [a.identity, a.name]));
  const now = new Map(after.map((a) => [a.identity, a.name]));
  const out: ActorAliasChange[] = [];
  for (const [identity, name] of now) {
    const prev = old.get(identity);
    if (prev === undefined) out.push({ kind: 'add', identity, name });
    else if (prev !== name) out.push({ kind: 'rename', identity, name, before: prev });
  }
  for (const [identity, name] of old) {
    if (!now.has(identity)) out.push({ kind: 'remove', identity, name });
  }
  return out.sort((a, b) => (a.identity < b.identity ? -1 : a.identity > b.identity ? 1 : 0));
}
