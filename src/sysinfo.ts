// 机器的系统和架构：管理员测试连接时读 /etc/os-release（SFTP，不经 shell）、执行 uname -m，
// 结果存在 connections.sysinfo（JSON）里，只用于在网页上显示。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export interface OsInfo {
  /** os-release 的 ID，小写，如 debian、ubuntu、alpine */
  id: string;
  /** ID_LIKE，如 ["rhel", "fedora"]：认不出 id 时按它找图标 */
  idLike: string[];
  /** NAME，如 Debian GNU/Linux */
  name: string;
  /** VERSION_ID，如 13、24.04 */
  version: string;
  /** PRETTY_NAME，如 Debian GNU/Linux 13 (trixie) */
  pretty: string;
}

export interface SysInfo {
  os: OsInfo | null;
  /** uname -m 的原样输出，如 x86_64、aarch64 */
  arch: string | null;
  /** 没读到架构的原因：denied 是机器的命令名单不允许执行 uname -m，failed 是执行失败 */
  archNote?: 'denied' | 'failed';
  /** 读取时间（毫秒） */
  at: number;
}

/** os-release 最多读这么多字节 */
export const OS_RELEASE_MAX = 64 * 1024;
/** 读取顺序：/etc/os-release 不在时读 /usr/lib/os-release（规范里的后备位置） */
export const OS_RELEASE_PATHS = ['/etc/os-release', '/usr/lib/os-release'];
/** 执行的命令：只读架构 */
export const ARCH_COMMAND = 'uname -m';

const CONTROL = /[\u0000-\u001f\u007f]/g;

function clean(v: string | undefined, max: number): string {
  return (v ?? '').replace(CONTROL, ' ').trim().slice(0, max);
}

/** 按 os-release(5) 的规则取一个值：双引号、单引号、反斜杠转义 */
function unquote(raw: string): string {
  const s = raw.trim();
  if (s.length >= 2 && (s[0] === '"' || s[0] === "'") && s[s.length - 1] === s[0]) {
    const body = s.slice(1, -1);
    return s[0] === '"' ? body.replace(/\\(["\\`$])/g, '$1') : body;
  }
  return s.replace(/\\(.)/g, '$1');
}

const ID_RE = /^[a-z0-9._-]{1,40}$/;

/** 解析 os-release。认不出（没有 ID 也没有 NAME）时返回 null */
export function parseOsRelease(text: string): OsInfo | null {
  const kv = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z][A-Z0-9_]*)=(.*)$/.exec(line);
    if (m && !kv.has(m[1])) kv.set(m[1], unquote(m[2]));
  }
  const rawId = (kv.get('ID') ?? '').toLowerCase().trim();
  const id = ID_RE.test(rawId) ? rawId : '';
  const idLike = (kv.get('ID_LIKE') ?? '')
    .toLowerCase()
    .split(/\s+/)
    .filter((x) => ID_RE.test(x))
    .slice(0, 6);
  const name = clean(kv.get('NAME'), 80);
  const version = clean(kv.get('VERSION_ID'), 40);
  const pretty = clean(kv.get('PRETTY_NAME'), 120) || [name, version].filter(Boolean).join(' ');
  if (!id && !name) return null;
  return { id: id || 'linux', idLike, name: name || id, version, pretty: pretty || name || id };
}

/** uname -m 的输出：只认一行字母数字，别的当没读到 */
export function parseArch(stdout: string): string | null {
  const s = stdout.trim();
  return /^[A-Za-z0-9_.-]{1,32}$/.test(s) ? s : null;
}

/** 从数据库里的 JSON 读回来；格式不对就当没有 */
export function sysinfoFromColumn(v: unknown): SysInfo | null {
  if (typeof v !== 'string' || !v) return null;
  try {
    const o = JSON.parse(v) as Partial<SysInfo>;
    if (!o || typeof o !== 'object' || typeof o.at !== 'number') return null;
    const os = o.os && typeof o.os === 'object' && typeof o.os.id === 'string' ? (o.os as OsInfo) : null;
    const arch = typeof o.arch === 'string' ? o.arch : null;
    const archNote = o.archNote === 'denied' || o.archNote === 'failed' ? o.archNote : undefined;
    return { os, arch, at: o.at, ...(archNote ? { archNote } : {}) };
  } catch {
    return null;
  }
}
