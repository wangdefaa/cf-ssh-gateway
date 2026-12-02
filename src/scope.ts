// 网页签发的 API token 的使用范围：能访问哪些机器、自己的命令黑白名单，以及和机器策略叠加的判断。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

/** 一组命令名单（JavaScript 正则字符串） */
export interface CommandPolicy {
  whitelist: string[];
  blacklist: string[];
}

/**
 * token 的使用范围。只有 api_tokens 表里的 token 才有；
 * 管理 token、Worker Secret 里的静态 token、SSO 管理员没有范围（不受限）。
 */
export interface TokenScope {
  /** null 表示全部机器；数组表示只能访问列出的机器，空数组表示一台都不能访问 */
  connections: string[] | null;
  commandWhitelist: string[];
  commandBlacklist: string[];
}

/** api_tokens 里和范围有关的三列 */
export interface ScopeColumns {
  connections: string | null;
  command_whitelist: string;
  command_blacklist: string;
}

/** 什么都不能做的范围：数据库里的范围读不懂时用它，宁可全拒也不放行 */
const nothing = (): TokenScope => ({ connections: [], commandWhitelist: [], commandBlacklist: [] });

function stringList(text: unknown): string[] | undefined {
  if (typeof text !== 'string') return undefined;
  try {
    const v: unknown = JSON.parse(text);
    if (Array.isArray(v) && v.every((x) => typeof x === 'string')) return v as string[];
  } catch {}
  return undefined;
}

/** 把数据库里的三列还原成范围。任何一列读不懂都按「一台都不能访问」处理 */
export function scopeFromRow(row: ScopeColumns): TokenScope {
  const wl = stringList(row.command_whitelist);
  const bl = stringList(row.command_blacklist);
  if (!wl || !bl) return nothing();
  // 只有明确的 NULL 才是全部机器；缺这一列（undefined）也按读不懂处理
  if (row.connections === null) return { connections: null, commandWhitelist: wl, commandBlacklist: bl };
  const conns = stringList(row.connections);
  if (!conns) return nothing();
  return { connections: conns, commandWhitelist: wl, commandBlacklist: bl };
}

/** 这个范围能不能访问这台机器。没有范围（不受限的身份）一律可以 */
export function scopeAllows(scope: TokenScope | null | undefined, connection: string): boolean {
  if (!scope || scope.connections === null) return true;
  return scope.connections.includes(connection);
}

/** 范围外的机器返回拒绝原因，否则返回 null */
export function scopeDenied(scope: TokenScope | null | undefined, connection: string): string | null {
  return scopeAllows(scope, connection) ? null : `令牌不能访问这台机器: ${connection}`;
}

/** 从列表里去掉范围外的机器 */
export function filterByScope<T extends { name: string }>(scope: TokenScope | null | undefined, list: T[]): T[] {
  if (!scope || scope.connections === null) return list;
  const allowed = new Set(scope.connections);
  return list.filter((c) => allowed.has(c.name));
}

/**
 * 单组名单：白名单非空时必须命中其一，命中任一黑名单即拒绝。fromToken 表示这是令牌自己的名单。
 * 黑名单里的 . 也匹配换行（s 标志）：多行命令在换行处断开，`curl.*\|.*sh` 这类规则就拦不住了。
 * 白名单不加：. 不匹配换行，`^ls .*$` 才不会放过后面另起一行的命令
 */
function checkOne(policy: CommandPolicy, command: string, fromToken: boolean): string | null {
  if (policy.whitelist.length > 0 && !policy.whitelist.some((p) => new RegExp(p).test(command))) {
    return fromToken ? '命令未命中令牌的白名单，拒绝执行' : '命令未命中白名单，拒绝执行';
  }
  if (policy.blacklist.some((p) => new RegExp(p, 's').test(command))) {
    return fromToken ? '命令命中令牌的黑名单，拒绝执行' : '命令命中黑名单，拒绝执行';
  }
  return null;
}

/**
 * 机器的名单和 token 的名单都要通过才能执行（两者 AND）。返回错误信息或 null。
 * 先查机器的，再查 token 的。
 */
export function checkCommandPolicies(
  machine: CommandPolicy,
  scope: TokenScope | null | undefined,
  command: string,
): string | null {
  const deny = checkOne(machine, command, false);
  if (deny) return deny;
  if (!scope) return null;
  return checkOne({ whitelist: scope.commandWhitelist, blacklist: scope.commandBlacklist }, command, true);
}

/**
 * 文件类接口能不能用：机器或 token 任一方配置了白名单就全部禁用，
 * 否则可以借文件读写绕过白名单。返回错误信息或 null。
 */
export function fileAccessDenied(machine: CommandPolicy, scope: TokenScope | null | undefined): string | null {
  if (machine.whitelist.length > 0) return '该连接配置了命令白名单，文件读写接口已禁用';
  if (scope && scope.commandWhitelist.length > 0) return '该令牌配置了命令白名单，文件读写接口已禁用';
  return null;
}
