import type { ConnRow } from './env';
import { isNetworkName } from './network';
import { type CommandPolicy, type TokenScope, checkCommandPolicies } from './scope';

/** 连接配置的输入（管理接口 PUT 的请求体） */
export interface ConnInput {
  host: string;
  port?: number;
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  keyId?: string;
  keyCert?: boolean;
  group?: string | null;
  tags?: string[];
  pty?: boolean | null;
  commandWhitelist?: string[];
  commandBlacklist?: string[];
  network?: string | null;
}

export interface ValidConnInput {
  host: string;
  port: number;
  username: string;
  password?: string;
  privateKey?: string;
  passphrase?: string;
  keyId?: string;
  /** 用密钥库的密钥签发短期证书登录。undefined：没给 keyId 时沿用原来的设置 */
  keyCert?: boolean;
  group: string | null;
  tags: string[];
  pty: boolean | null;
  commandWhitelist: string[];
  commandBlacklist: string[];
  /** 按顺序经过的跳板机器名，[] 是直连 */
  jumpHosts: string[];
  /** 直连时经哪个 Workers VPC 网络，null 是公网；和 jumpHosts 不能同时设 */
  network: string | null;
  privilegeEnabled: boolean;
  /** null 是 root */
  sudoUser: string | null;
  suUser: string | null;
  /** undefined 沿用，null 清除，字符串设置 */
  sudoPassword?: string | null;
  suPassword?: string | null;
  /** undefined 不检查；null 表示必须是新建；数字表示必须等于当前的 updated_at */
  expectedUpdatedAt?: number | null;
}

/** 跳板最多几级 */
export const MAX_JUMP_HOSTS = 3;
const UNIX_USER = /^[A-Za-z_][A-Za-z0-9_.-]{0,31}$/;
/** JavaScript 正则不认 POSIX 字符类，[[:space:]] 会被当成「: s p a c e」里的任一字符，名单悄悄失效 */
const POSIX_CLASS = /\[:(alnum|alpha|blank|cntrl|digit|graph|lower|print|punct|space|upper|xdigit):\]/;

const CONTROL = /[\u0000-\u001f\u007f]/;

export function isKeyId(v: unknown): v is string {
  return typeof v === 'string' && /^k_[A-Za-z0-9_-]{8,64}$/.test(v);
}

export function isTokenId(v: unknown): v is string {
  return typeof v === 'string' && /^t_[A-Za-z0-9_-]{8,64}$/.test(v);
}

/** 密钥名、token 名：1-64 个字符，不能有控制字符、空白、括号（token 名会出现在审计的 actor 里） */
export function validateLabel(v: unknown, what: string): string | null {
  if (typeof v !== 'string' || !v) return `${what}不能为空`;
  if (v.length > 64) return `${what}过长（最多 64 字符）`;
  if (CONTROL.test(v) || /[\s()]/.test(v)) return `${what}不能包含空白、括号或控制字符`;
  return null;
}

/** 把已有连接行还原成输入（切换凭据时用） */
export function rowToInput(r: ConnRow): ValidConnInput {
  return {
    host: r.host,
    port: r.port,
    username: r.username,
    group: r.grp,
    tags: JSON.parse(r.tags) as string[],
    pty: r.pty === null ? null : r.pty === 1,
    commandWhitelist: JSON.parse(r.command_whitelist) as string[],
    commandBlacklist: JSON.parse(r.command_blacklist) as string[],
    jumpHosts: JSON.parse(r.jump_hosts) as string[],
    network: r.network ?? null,
    privilegeEnabled: r.privilege_enabled === 1,
    sudoUser: r.sudo_user,
    suUser: r.su_user,
  };
}

export function validateName(name: unknown): string | null {
  if (typeof name !== 'string' || !name.trim()) return '连接名不能为空';
  if (name !== name.trim()) return '连接名首尾不能有空白';
  if (name.length > 128) return '连接名过长（最多 128 字符）';
  if (CONTROL.test(name) || name.includes('/')) return '连接名不能包含控制字符或 /';
  return null;
}

/** 校验正则列表（机器和 token 的黑白名单共用）。合法返回数组，否则返回错误信息 */
export function regexList(v: unknown, field: string): string[] | string {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) return `${field} 必须是字符串数组`;
  const out: string[] = [];
  for (const p of v) {
    if (typeof p !== 'string' || !p.trim()) return `${field} 必须只包含非空字符串`;
    // 网页按行编辑名单，带换行的条目回填后会被拆成几条
    if (/[\r\n]/.test(p)) return `${field} 的每一条不能包含换行`;
    const posix = POSIX_CLASS.exec(p);
    if (posix) {
      return `${field} 的「${p}」用了 POSIX 字符类 ${posix[0]}，JavaScript 正则不认它：空白写 \\s，数字写 \\d，字母写 [A-Za-z]`;
    }
    try {
      new RegExp(p);
    } catch (e) {
      return `${field} 含有非法正则: ${p}，${(e as Error).message}`;
    }
    out.push(p);
  }
  return out;
}

/** 校验连接输入；existing 表示已有记录（允许不传凭据，沿用旧凭据） */
export function validateConnInput(body: unknown, existing: boolean): ValidConnInput | string {
  if (!body || typeof body !== 'object') return '请求体必须是 JSON 对象';
  const b = body as Record<string, unknown>;
  const host = b.host;
  if (typeof host !== 'string' || !host.trim() || /\s/.test(host) || host.length > 255) return 'host 非法';
  const port = b.port === undefined ? 22 : b.port;
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) return 'port 必须是 1-65535 的整数';
  const username = b.username;
  if (typeof username !== 'string' || !username || CONTROL.test(username)) return 'username 非法';
  const hasPw = typeof b.password === 'string' && b.password.length > 0;
  const hasKey = typeof b.privateKey === 'string' && b.privateKey.length > 0;
  const hasKeyId = typeof b.keyId === 'string' && b.keyId.length > 0;
  if ([hasPw, hasKey, hasKeyId].filter(Boolean).length > 1) return 'password、privateKey、keyId 只能三选一';
  if (!hasPw && !hasKey && !hasKeyId && !existing) return '新连接必须提供 password、privateKey 或 keyId';
  if (hasKeyId && !isKeyId(b.keyId)) return 'keyId 非法';
  if (b.keyCert !== undefined && b.keyCert !== null && typeof b.keyCert !== 'boolean') return 'keyCert 必须是布尔值';
  if (b.keyCert === true && (hasPw || hasKey)) return 'keyCert 只能和密钥库的密钥（keyId）一起用';
  if (b.passphrase !== undefined && b.passphrase !== '' && !hasKey) return 'passphrase 只能和 privateKey 一起使用';
  if (hasKey && !/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(b.privateKey as string)) {
    return 'privateKey 必须是私钥文件内容（不是路径）';
  }
  const group = b.group === undefined || b.group === null || b.group === '' ? null : b.group;
  if (group !== null && (typeof group !== 'string' || group.length > 128)) return 'group 非法';
  let tags: string[] = [];
  if (b.tags !== undefined && b.tags !== null) {
    if (!Array.isArray(b.tags) || b.tags.some((t) => typeof t !== 'string')) return 'tags 必须是字符串数组';
    tags = [...new Set((b.tags as string[]).map((t) => t.trim()).filter(Boolean))];
  }
  const pty = b.pty === undefined || b.pty === null ? null : b.pty;
  if (pty !== null && typeof pty !== 'boolean') return 'pty 必须是布尔值';
  const wl = regexList(b.commandWhitelist, 'commandWhitelist');
  if (typeof wl === 'string') return wl;
  const bl = regexList(b.commandBlacklist, 'commandBlacklist');
  if (typeof bl === 'string') return bl;
  let jumps: string[] = [];
  if (b.jumpHosts !== undefined && b.jumpHosts !== null) {
    if (!Array.isArray(b.jumpHosts)) return 'jumpHosts 必须是机器名数组';
    for (const j of b.jumpHosts) {
      const err = validateName(j);
      if (err) return `jumpHosts 里的机器名非法：${err}`;
    }
    jumps = b.jumpHosts as string[];
    if (jumps.length > MAX_JUMP_HOSTS) return `跳板最多 ${MAX_JUMP_HOSTS} 级`;
    if (new Set(jumps).size !== jumps.length) return 'jumpHosts 不能重复';
  }
  const network = b.network === undefined || b.network === null || b.network === '' ? null : b.network;
  if (network !== null && !isNetworkName(network)) return 'network 必须是 vpc_networks 的绑定名（VPC 或 VPC_ 开头，大写字母、数字、下划线）';
  if (network !== null && jumps.length) return '经跳板时不能再指定网络：第一跳经哪个网络由第一台跳板决定';
  if (b.privilegeEnabled !== undefined && b.privilegeEnabled !== null && typeof b.privilegeEnabled !== 'boolean') {
    return 'privilegeEnabled 必须是布尔值';
  }
  const sudoUser = optUnixUser(b.sudoUser, 'sudoUser');
  if (sudoUser && typeof sudoUser === 'object') return sudoUser.error;
  const suUser = optUnixUser(b.suUser, 'suUser');
  if (suUser && typeof suUser === 'object') return suUser.error;
  const sudoPw = optPrivPassword(b.sudoPassword, 'sudoPassword');
  if (sudoPw && typeof sudoPw === 'object') return sudoPw.error;
  const suPw = optPrivPassword(b.suPassword, 'suPassword');
  if (suPw && typeof suPw === 'object') return suPw.error;
  const expected = b.expectedUpdatedAt;
  if (expected !== undefined && expected !== null && !(typeof expected === 'number' && Number.isSafeInteger(expected))) {
    return 'expectedUpdatedAt 必须是整数或 null';
  }
  return {
    host,
    port,
    username,
    password: hasPw ? (b.password as string) : undefined,
    privateKey: hasKey ? (b.privateKey as string) : undefined,
    passphrase: hasKey && typeof b.passphrase === 'string' && b.passphrase ? b.passphrase : undefined,
    keyId: hasKeyId ? (b.keyId as string) : undefined,
    keyCert: hasKeyId ? b.keyCert === true : typeof b.keyCert === 'boolean' && !hasPw && !hasKey ? b.keyCert : undefined,
    group: group as string | null,
    tags,
    pty: pty as boolean | null,
    commandWhitelist: wl,
    commandBlacklist: bl,
    jumpHosts: jumps,
    network: network as string | null,
    privilegeEnabled: b.privilegeEnabled === true,
    sudoUser: sudoUser as string | null,
    suUser: suUser as string | null,
    sudoPassword: sudoPw as string | null | undefined,
    suPassword: suPw as string | null | undefined,
    expectedUpdatedAt: expected as number | null | undefined,
  };
}

function optUnixUser(v: unknown, field: string): string | null | { error: string } {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string' || !UNIX_USER.test(v)) {
    return { error: `${field} 只能是字母、数字、_、.、-，以字母或 _ 开头，最长 32` };
  }
  return v;
}

function optPrivPassword(v: unknown, field: string): string | null | undefined | { error: string } {
  if (v === undefined || v === null) return v;
  if (typeof v !== 'string' || !v || v.length > 1024 || /[\r\n\0]/.test(v)) {
    return { error: `${field} 必须是 1-1024 个字符，不能含换行` };
  }
  return v;
}

/** 机器自己的命令名单 */
export function machinePolicy(conn: ConnRow): CommandPolicy {
  return {
    whitelist: JSON.parse(conn.command_whitelist) as string[],
    blacklist: JSON.parse(conn.command_blacklist) as string[],
  };
}

/**
 * 白名单非空时必须命中其一，命中任一黑名单即拒绝。返回错误信息或 null。
 * scope 是调用方 token 的范围（没有就只看机器的名单）：机器和 token 的名单都要通过。
 */
export function checkCommand(conn: ConnRow, command: string, scope: TokenScope | null): string | null {
  return checkCommandPolicies(machinePolicy(conn), scope, command);
}

/** token 范围的输入（签发和修改接口的请求体）。没传的字段是 undefined */
export interface ScopeInput {
  /** null 表示全部机器 */
  connections?: string[] | null;
  commandWhitelist?: string[];
  commandBlacklist?: string[];
}

/** 一个 token 最多指定这么多台机器 */
const MAX_SCOPE_CONNECTIONS = 1000;

/**
 * 校验 token 范围的三个可选字段，只返回请求体里出现了的字段。机器是否存在由调用方查库。
 * connections：null 是全部机器，数组是指定机器（空数组表示一台都不能访问）。
 */
export function validateScopeInput(b: Record<string, unknown>): ScopeInput | string {
  const out: ScopeInput = {};
  if (b.connections !== undefined) {
    if (b.connections === null) out.connections = null;
    else {
      if (!Array.isArray(b.connections)) return 'connections 必须是连接名数组，或 null（全部机器）';
      if (b.connections.length > MAX_SCOPE_CONNECTIONS) return `connections 最多 ${MAX_SCOPE_CONNECTIONS} 项`;
      for (const n of b.connections) {
        const err = validateName(n);
        if (err) return `connections 含有非法连接名: ${err}`;
      }
      out.connections = [...new Set(b.connections as string[])];
    }
  }
  // 名单传 null 拒绝：有的客户端用 null 表示「不改」，当成清空会悄悄放开限制。清空请传 []
  for (const f of ['commandWhitelist', 'commandBlacklist'] as const) {
    if (b[f] === null) return `${f} 不能是 null；清空请传 []，不改就不传这个字段`;
  }
  if (b.commandWhitelist !== undefined) {
    const wl = regexList(b.commandWhitelist, 'commandWhitelist');
    if (typeof wl === 'string') return wl;
    out.commandWhitelist = wl;
  }
  if (b.commandBlacklist !== undefined) {
    const bl = regexList(b.commandBlacklist, 'commandBlacklist');
    if (typeof bl === 'string') return bl;
    out.commandBlacklist = bl;
  }
  return out;
}

/** 令牌有效期最长这么多天，次数上限最多这么多次 */
export const TOKEN_MAX_TTL_DAYS = 3650;
export const TOKEN_MAX_USES = 1_000_000;

/** 令牌有效期和次数上限的输入。没传是 undefined，null 表示永不过期 / 不限 */
export interface TokenLimitsInput {
  expiresAt?: number | null;
  maxUses?: number | null;
}

/**
 * 校验签发和修改令牌时的 expiresAt（毫秒时间戳，必须在未来，最长 3650 天）和 maxUses（1-1000000 的整数）。
 * 只返回请求体里出现了的字段；now 用服务端时间。
 */
export function validateTokenLimits(b: Record<string, unknown>, now: number): TokenLimitsInput | string {
  const out: TokenLimitsInput = {};
  if (b.expiresAt !== undefined) {
    const v = b.expiresAt;
    if (v === null) out.expiresAt = null;
    else {
      if (typeof v !== 'number' || !Number.isSafeInteger(v)) return 'expiresAt 必须是毫秒时间戳，或 null（永不过期）';
      if (v <= now) return 'expiresAt 必须在未来';
      if (v > now + TOKEN_MAX_TTL_DAYS * 86_400_000) return `expiresAt 最多是 ${TOKEN_MAX_TTL_DAYS} 天以后`;
      out.expiresAt = v;
    }
  }
  if (b.maxUses !== undefined) {
    const v = b.maxUses;
    if (v === null) out.maxUses = null;
    else {
      if (typeof v !== 'number' || !Number.isInteger(v) || v < 1 || v > TOKEN_MAX_USES) {
        return `maxUses 必须是 1-${TOKEN_MAX_USES} 的整数，或 null（不限）`;
      }
      out.maxUses = v;
    }
  }
  return out;
}

/** shell 单引号转义 */
export function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** 控制字符（含换行、回车、NUL）和 DEL */
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;

/**
 * 工作目录里有没有控制字符。单引号在 POSIX shell 里包得住换行，csh / tcsh 包不住：
 * 换行后面的内容会被登录 shell 当成另一条命令执行，而命令名单只查 command。入口处一律拒绝
 */
export function badDirectory(directory: string): boolean {
  return CONTROL_CHARS.test(directory);
}

/**
 * 先进目录再执行。目录进不去就整条不执行：命令里有 ; 或换行时，`cd … && 命令` 只拦得住第一段，
 * 后面的会在登录目录里照常执行。
 * 写成一行（用 ; 不用换行）：提权时整条会包进单引号交给登录 shell，csh / tcsh 的单引号里不能有换行。
 * 登录 shell 是 csh / tcsh 时这个保证做不到：它们的 cd 失败不会走到 `|| exit 1`，命令照样在登录目录里执行
 */
export function withDirectory(directory: string | undefined, command: string): string {
  return directory ? `cd -- ${shQuote(directory)} || exit 1; ${command}` : command;
}
