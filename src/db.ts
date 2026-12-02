import type { ConnPublic, ConnRow, Env, KeyRow, PrivSecret } from './env';
import type { ArchiveRow } from './archive';
import type { ExecOutputMark } from './execout';
import type { RecordingMark } from './recording';
import type { ValidConnInput } from './policy';
import type { ScopeColumns, TokenScope } from './scope';
import { type RouteHop, b64encode, openPrivSecret, routeOf, sealPrivSecret, sealSecret, sha256 } from './crypto';
import { networkBinding } from './network';
import {
  AUDIT_TS_SLACK,
  OUTCOME_FAILED,
  OUTCOME_SQL,
  machinesCountSql,
  recentFailuresSql,
  summarizeWindow,
  sumTotals,
  tokenStatsSql,
  windowStatsSql,
  type ActivityBucket,
  type AuditOutcomeFilter,
  type OverviewTotals,
  type RangeWindow,
  type RecentFailure,
  type SqlQuery,
  type TokenStats,
  type TopAction,
  type TopActor,
  type TopMachine,
  type WindowStatRow,
} from './overview';

export { AUDIT_TS_SLACK, OUTCOME_FAILED, OUTCOME_SQL, type AuditOutcomeFilter };

export async function getConn(env: Env, name: string): Promise<ConnRow | null> {
  return env.DB.prepare('SELECT * FROM connections WHERE name = ?').bind(name).first<ConnRow>();
}

export function toPublic(r: ConnRow): ConnPublic {
  return {
    name: r.name,
    group: r.grp,
    tags: JSON.parse(r.tags) as string[],
    host: r.host,
    port: r.port,
    username: r.username,
    network: r.network ?? null,
    privilegeEnabled: r.privilege_enabled === 1,
  };
}

export async function listConns(env: Env, group?: string | null, tag?: string | null): Promise<ConnPublic[]> {
  const { results } = await env.DB.prepare('SELECT * FROM connections ORDER BY name').all<ConnRow>();
  return results
    .map(toPublic)
    .filter((c) => (group ? c.group === group : true))
    .filter((c) => (tag ? c.tags.includes(tag) : true));
}

export class InputError extends Error {}
export class ConflictError extends Error {}

function isUniqueViolation(e: unknown): boolean {
  return /UNIQUE constraint failed/i.test(String((e as Error)?.message ?? e));
}

/**
 * 新增或更新连接。未提供凭据时沿用原有密文，但 host/port/username 变了就必须重新提供凭据，
 * 否则持管理 token 的人可以把已有密码“改指向”自己的服务器取走。
 */
/** 保存时机器的当前状态和 expectedUpdatedAt 对不上 */
export class ConnConflictError extends ConflictError {
  constructor(
    message: string,
    readonly updatedAt: number | null,
  ) {
    super(message);
  }
}

/** sudo / su 密码：解开旧密文，按输入合并，再按新的 host/port/username 加密 */
/** 按名字取跳板的地址（顺序同 names），用来绑定凭据密文。缺了哪台就报错 */
export async function loadRoute(env: Env, names: string[]): Promise<RouteHop[]> {
  if (!names.length) return [];
  const rows = await Promise.all(names.map((n) => getConn(env, n)));
  const missing = names.filter((_, i) => !rows[i]);
  if (missing.length) throw new InputError(`跳板机器不存在: ${missing.join('、')}`);
  return routeOf(rows as ConnRow[]);
}

/** 目标或路线变了：没重新提供的凭据不能沿用，否则可以把已存的密码“改指向”到别的服务器 */
function targetMoved(existing: ConnRow, input: ValidConnInput): boolean {
  return (
    existing.host !== input.host ||
    existing.port !== input.port ||
    existing.username !== input.username ||
    (existing.network ?? null) !== input.network ||
    existing.jump_hosts !== JSON.stringify(input.jumpHosts)
  );
}

async function mergePrivSecret(
  env: Env,
  name: string,
  input: ValidConnInput,
  existing: ConnRow | null,
  route: RouteHop[],
): Promise<{ iv: string | null; ct: string | null; sudo: boolean; su: boolean }> {
  let priv: PrivSecret = {};
  if (existing?.priv_iv && existing.priv_ct) {
    const both = input.sudoPassword !== undefined && input.suPassword !== undefined;
    // 关掉提权时，绑不到新地址（或解不开）的密码直接丢掉：网页上提权区收起后没法点「清除」
    const drop = !input.privilegeEnabled;
    try {
      priv = await openPrivSecret(
        env,
        {
          name,
          host: existing.host,
          port: existing.port,
          username: existing.username,
          network: existing.network,
          route: await loadRoute(env, JSON.parse(existing.jump_hosts) as string[]),
        },
        existing.priv_iv,
        existing.priv_ct,
      );
    } catch {
      if (!both && !drop) {
        throw new InputError('原来保存的 sudo / su 密码解不开（MASTER_KEY 变了或记录被改过），请重新填写或清除');
      }
    }
    if (targetMoved(existing, input)) {
      if (priv.sudoPassword !== undefined && input.sudoPassword === undefined) {
        if (!drop) throw new InputError('修改 host、port、username、网络或跳板时，已保存的 sudo 密码要重新填写或清除');
        delete priv.sudoPassword;
      }
      if (priv.suPassword !== undefined && input.suPassword === undefined) {
        if (!drop) throw new InputError('修改 host、port、username、网络或跳板时，已保存的 su 密码要重新填写或清除');
        delete priv.suPassword;
      }
    }
  }
  if (input.sudoPassword === null) delete priv.sudoPassword;
  else if (input.sudoPassword !== undefined) priv.sudoPassword = input.sudoPassword;
  if (input.suPassword === null) delete priv.suPassword;
  else if (input.suPassword !== undefined) priv.suPassword = input.suPassword;
  const sudo = priv.sudoPassword !== undefined;
  const su = priv.suPassword !== undefined;
  if (!sudo && !su) return { iv: null, ct: null, sudo, su };
  const sealed = await sealPrivSecret(
    env,
    { name, host: input.host, port: input.port, username: input.username, network: input.network, route },
    priv,
  );
  return { ...sealed, sudo, su };
}

/** 返回新的 updated_at */
export async function upsertConn(env: Env, name: string, input: ValidConnInput, existing: ConnRow | null): Promise<number> {
  if (input.expectedUpdatedAt === null && existing) {
    throw new ConnConflictError(`已有同名机器: ${name}`, existing.updated_at);
  }
  if (typeof input.expectedUpdatedAt === 'number' && (!existing || existing.updated_at !== input.expectedUpdatedAt)) {
    throw new ConnConflictError('这台机器在你编辑期间被修改或删除了', existing?.updated_at ?? null);
  }
  if (input.jumpHosts.includes(name)) throw new InputError('跳板不能是这台机器自己');
  if (input.network && !networkBinding(env, input.network)) {
    throw new InputError(`网络 ${input.network} 没有配置：wrangler.jsonc 的 vpc_networks 里没有这个绑定`);
  }
  const route = await loadRoute(env, input.jumpHosts);
  let authType: 'password' | 'key';
  let iv: string;
  let ct: string;
  let keyId: string | null = null;
  const binding = { name, host: input.host, port: input.port, username: input.username, network: input.network, route };
  if (input.password !== undefined) {
    authType = 'password';
    ({ iv, ct } = await sealSecret(env, binding, { password: input.password }));
  } else if (input.privateKey !== undefined) {
    authType = 'key';
    ({ iv, ct } = await sealSecret(env, binding, { privateKey: input.privateKey, passphrase: input.passphrase }));
  } else if (input.keyId !== undefined) {
    if (!(await getKey(env, input.keyId))) throw new InputError(`密钥不存在: ${input.keyId}`);
    authType = 'key';
    iv = ct = '';
    keyId = input.keyId;
  } else if (existing?.key_id) {
    // 密钥库的密钥做公钥认证，换到别的主机也不会泄露私钥，所以允许直接改 host/port/username 和跳板
    authType = 'key';
    iv = ct = '';
    keyId = existing.key_id;
  } else if (existing) {
    if (targetMoved(existing, input)) {
      throw new InputError('修改 host、port、username、网络或跳板时必须重新提供 password 或 privateKey');
    }
    authType = existing.auth_type;
    iv = existing.secret_iv;
    ct = existing.secret_ct;
  } else {
    throw new InputError('缺少凭据');
  }
  const priv = await mergePrivSecret(env, name, input, existing, route);
  // 保证 updated_at 单调递增，DO 据此判断缓存连接是否过期
  const now = Math.max(Date.now(), (existing?.updated_at ?? 0) + 1);
  const values = [
    input.host,
    input.port,
    input.username,
    authType,
    iv,
    ct,
    input.group,
    JSON.stringify(input.tags),
    input.pty === null ? null : input.pty ? 1 : 0,
    JSON.stringify(input.commandWhitelist),
    JSON.stringify(input.commandBlacklist),
    now,
    keyId,
    JSON.stringify(input.jumpHosts),
    input.privilegeEnabled ? 1 : 0,
    input.sudoUser,
    input.suUser,
    priv.iv,
    priv.ct,
    priv.sudo ? 1 : 0,
    priv.su ? 1 : 0,
    input.network,
  ];
  const cols = `host, port, username, auth_type, secret_iv, secret_ct, grp, tags, pty,
       command_whitelist, command_blacklist, updated_at, key_id, jump_hosts, privilege_enabled, sudo_user, su_user,
       priv_iv, priv_ct, sudo_pw_set, su_pw_set, network`;
  if (typeof input.expectedUpdatedAt === 'number') {
    // 防覆盖：只有 updated_at 还是打开表单时的值才更新
    const r = await env.DB.prepare(
      `UPDATE connections SET (${cols}) = (${values.map(() => '?').join(', ')})
       WHERE name = ? AND updated_at = ?`,
    )
      .bind(...values, name, input.expectedUpdatedAt)
      .run();
    if (!r.meta.changes) {
      const cur = await getConn(env, name);
      throw new ConnConflictError('这台机器在你编辑期间被修改或删除了', cur?.updated_at ?? null);
    }
    return now;
  }
  const insert = `INSERT INTO connections (name, ${cols}) VALUES (?, ${values.map(() => '?').join(', ')})`;
  if (input.expectedUpdatedAt === null) {
    try {
      await env.DB.prepare(insert).bind(name, ...values).run();
    } catch (e) {
      if (isUniqueViolation(e)) throw new ConnConflictError(`已有同名机器: ${name}`, (await getConn(env, name))?.updated_at ?? null);
      throw e;
    }
    return now;
  }
  const row = await env.DB.prepare(
    `${insert}
     ON CONFLICT(name) DO UPDATE SET host = excluded.host, port = excluded.port, username = excluded.username,
       auth_type = excluded.auth_type, secret_iv = excluded.secret_iv, secret_ct = excluded.secret_ct,
       grp = excluded.grp, tags = excluded.tags, pty = excluded.pty,
       command_whitelist = excluded.command_whitelist, command_blacklist = excluded.command_blacklist,
       updated_at = MAX(excluded.updated_at, connections.updated_at + 1), key_id = excluded.key_id, jump_hosts = excluded.jump_hosts,
       privilege_enabled = excluded.privilege_enabled, sudo_user = excluded.sudo_user, su_user = excluded.su_user,
       priv_iv = excluded.priv_iv, priv_ct = excluded.priv_ct, sudo_pw_set = excluded.sudo_pw_set,
       su_pw_set = excluded.su_pw_set, network = excluded.network
     RETURNING updated_at`,
  )
    .bind(name, ...values)
    .first<{ updated_at: number }>();
  // 不带 expectedUpdatedAt 的并发写：按库里的当前值再加 1，保证单调，返回实际写入的值
  return row?.updated_at ?? now;
}

/** 把这台机器当跳板的其他机器 */
export async function jumpDependents(env: Env, name: string): Promise<string[]> {
  const { results } = await env.DB.prepare(
    `SELECT c.name FROM connections c
     WHERE EXISTS (SELECT 1 FROM json_each(c.jump_hosts) j WHERE j.value = ?) ORDER BY c.name`,
  )
    .bind(name)
    .all<{ name: string }>();
  return results.map((r) => r.name);
}

/** 网络名 → 直连时用这个网络的机器名（按名字排序）。经跳板的机器 network 是 NULL，不算 */
export async function networkUsers(env: Env): Promise<Map<string, string[]>> {
  const { results } = await env.DB.prepare('SELECT name, network FROM connections WHERE network IS NOT NULL ORDER BY name').all<{
    name: string;
    network: string;
  }>();
  const out = new Map<string, string[]>();
  for (const r of results) out.set(r.network, [...(out.get(r.network) ?? []), r.name]);
  return out;
}

/**
 * 删除连接，并在同一个事务（D1 batch）里把它的名字从所有 token 的范围里去掉：
 * 之后再建同名机器，旧 token 不会自动获得访问权。范围被删空后是 []（一台都不能访问），不会变成 NULL（全部）。
 */
export async function deleteConn(env: Env, name: string): Promise<boolean> {
  const [del] = await env.DB.batch([
    env.DB.prepare('DELETE FROM connections WHERE name = ?').bind(name),
    env.DB.prepare(
      `UPDATE api_tokens
         SET connections = (SELECT json_group_array(j.value) FROM json_each(api_tokens.connections) j WHERE j.value <> ?)
       WHERE connections IS NOT NULL
         AND CASE WHEN json_valid(connections)
               THEN EXISTS (SELECT 1 FROM json_each(api_tokens.connections) j WHERE j.value = ?)
               ELSE 0 END`,
    ).bind(name, name),
  ]);
  return (del.meta.changes ?? 0) > 0;
}

export interface KnownHost {
  key_type: string;
  fingerprint: string;
}

export async function getKnownHosts(env: Env, host: string, port: number): Promise<KnownHost[]> {
  const { results } = await env.DB.prepare(
    'SELECT key_type, fingerprint FROM known_hosts WHERE host = ? AND port = ? ORDER BY key_type',
  )
    .bind(host, port)
    .all<KnownHost>();
  return results;
}

/** 只插入，不覆盖已有记录 */
export async function addKnownHost(
  env: Env,
  host: string,
  port: number,
  keyType: string,
  fingerprint: string,
  by: string,
): Promise<boolean> {
  const r = await env.DB.prepare(
    `INSERT INTO known_hosts (host, port, key_type, fingerprint, added_at, added_by) VALUES (?, ?, ?, ?, ?, ?)
     ON CONFLICT(host, port, key_type) DO NOTHING`,
  )
    .bind(host, port, keyType, fingerprint, Date.now(), by)
    .run();
  return (r.meta.changes ?? 0) > 0;
}

export async function deleteKnownHost(env: Env, host: string, port: number, keyType?: string): Promise<number> {
  const r = keyType
    ? await env.DB.prepare('DELETE FROM known_hosts WHERE host = ? AND port = ? AND key_type = ?')
        .bind(host, port, keyType)
        .run()
    : await env.DB.prepare('DELETE FROM known_hosts WHERE host = ? AND port = ?').bind(host, port).run();
  return r.meta.changes ?? 0;
}

export interface AuditEntry {
  actor: string;
  action: string;
  connection?: string;
  detail?: string;
  outcome: string;
  durationMs?: number;
}

const DETAIL_MAX = 16 * 1024;

/** 超长内容保留头尾和整体 SHA-256，防止用长前缀把真正的命令挤出审计 */
async function compactDetail(detail: string | undefined): Promise<string | null> {
  if (detail === undefined) return null;
  if (detail.length <= DETAIL_MAX) return detail;
  const hash = b64encode(await sha256(detail));
  return `${detail.slice(0, 8192)}\n…（共 ${detail.length} 字符，中间省略，sha256=${hash}）…\n${detail.slice(-4096)}`;
}

/** 一次性写入（事后记录用）；失败只打日志 */
export async function audit(env: Env, e: AuditEntry): Promise<void> {
  try {
    await env.DB.prepare(
      'INSERT INTO audit (ts, actor, action, connection, detail, outcome, duration_ms) VALUES (?, ?, ?, ?, ?, ?, ?)',
    )
      .bind(Date.now(), e.actor, e.action, e.connection ?? null, await compactDetail(e.detail), e.outcome.slice(0, 500), e.durationMs ?? null)
      .run();
  } catch (err) {
    console.error('audit write failed', e.action, e.connection, (err as Error)?.message);
  }
}

/** 刚写下的 started 记录：id 和写入的 ts（exec 输出留存用它们算 R2 的对象 key） */
export interface AuditStarted {
  id: number;
  ts: number;
}

/** 操作开始前先落一行（outcome=started）。写失败会抛错，调用方据此拒绝执行 */
export async function auditStartRow(env: Env, e: Omit<AuditEntry, 'outcome' | 'durationMs'>): Promise<AuditStarted> {
  const ts = Date.now();
  const row = await env.DB.prepare(
    'INSERT INTO audit (ts, actor, action, connection, detail, outcome) VALUES (?, ?, ?, ?, ?, ?) RETURNING id',
  )
    .bind(ts, e.actor, e.action, e.connection ?? null, await compactDetail(e.detail), 'started')
    .first<{ id: number }>();
  if (!row) throw new Error('审计日志写入失败');
  return { id: row.id, ts };
}

export async function auditStart(env: Env, e: Omit<AuditEntry, 'outcome' | 'durationMs'>): Promise<number> {
  return (await auditStartRow(env, e)).id;
}

export async function auditFinish(env: Env, id: number, outcome: string, durationMs?: number): Promise<void> {
  try {
    await env.DB.prepare('UPDATE audit SET outcome = ?, duration_ms = ? WHERE id = ?')
      .bind(outcome.slice(0, 500), durationMs ?? null, id)
      .run();
  } catch (err) {
    console.error('audit finish failed', id, (err as Error)?.message);
  }
}

/** 给 exec 的审计行标上输出有没有存下来（见 execout.ts 的 ExecOutputMark）。失败会抛错，调用方只打日志 */
export async function setExecOutputMark(env: Env, id: number, mark: ExecOutputMark): Promise<void> {
  await env.DB.prepare("UPDATE audit SET exec_output = ? WHERE id = ? AND action = 'exec'").bind(mark, id).run();
}

/** 查看 exec 输出前取那条审计记录：算对象 key 要 ts 和 id，解密要机器名 */
export interface ExecAuditRow {
  id: number;
  ts: number;
  action: string;
  connection: string | null;
  detail: string | null;
  exec_output: string | null;
}

export async function getExecAuditRow(env: Env, id: number): Promise<ExecAuditRow | null> {
  return env.DB.prepare('SELECT id, ts, action, connection, detail, exec_output FROM audit WHERE id = ? AND parent_id IS NULL')
    .bind(id)
    .first<ExecAuditRow>();
}

/** 给终端会话的审计行标上录像的状态（见 recording.ts 的 RecordingMark）。失败会抛错，调用方只打日志 */
export async function setRecordingMark(env: Env, id: number, mark: RecordingMark): Promise<void> {
  await env.DB.prepare("UPDATE audit SET recording = ? WHERE id = ? AND action = 'shell'").bind(mark, id).run();
}

/** 回放录像前取那条审计记录：算对象 key 要 ts 和 id，解密要机器名 */
export interface RecordingAuditRow {
  id: number;
  ts: number;
  action: string;
  connection: string | null;
  recording: string | null;
}

export async function getRecordingAuditRow(env: Env, id: number): Promise<RecordingAuditRow | null> {
  return env.DB.prepare('SELECT id, ts, action, connection, recording FROM audit WHERE id = ? AND parent_id IS NULL')
    .bind(id)
    .first<RecordingAuditRow>();
}

/**
 * 结束一条导出记录（audit.export）：只认同一个身份开的、还在 started 的那条，耗时按开始时间算。
 * 返回是否改到了
 */
export async function finishAuditExport(env: Env, id: number, actor: string, outcome: string): Promise<boolean> {
  const r = await env.DB.prepare(
    `UPDATE audit SET outcome = ?, duration_ms = MAX(0, ? - ts)
     WHERE id = ? AND parent_id IS NULL AND action = 'audit.export' AND outcome = 'started' AND actor = ?`,
  )
    .bind(outcome.slice(0, 500), Date.now(), id, actor)
    .run();
  return (r.meta.changes ?? 0) > 0;
}

/** 终端命令逐条写成审计子记录（parent_id 指向终端会话那一行）。写失败会抛错，调用方据此断开终端 */
export async function insertShellCommands(
  env: Env,
  parentId: number,
  actor: string,
  connection: string,
  cmds: { ts: number; kind: string; text: string }[],
): Promise<void> {
  if (!cmds.length) return;
  const stmt = env.DB.prepare(
    'INSERT INTO audit (ts, actor, action, connection, detail, outcome, parent_id) VALUES (?, ?, ?, ?, ?, ?, ?)',
  );
  const rows = await Promise.all(
    cmds.map(async (c) => stmt.bind(c.ts, actor, 'shell.cmd', connection, await compactDetail(c.text), c.kind, parentId)),
  );
  await env.DB.batch(rows);
}

/** 列表里每个终端会话最多附带最近这么多条命令，其余用 ?parent= 单独取 */
const SESSION_CMDS = 200;

interface AuditListRow {
  id: number;
  action: string;
  commands?: unknown[];
  command_count?: number;
  [k: string]: unknown;
}

/** 审计列表的筛选条件（列表、计数和导出共用） */
export interface AuditFilters {
  connection?: string | null;
  /** 关键字：匹配 detail、actor、connection，以及终端会话里敲过的命令（命中时返回所属会话） */
  q?: string;
  /** 身份名：精确匹配，连同它的「名字/mcp」和「名字(邮箱)」写法 */
  actor?: string;
  /** 精确匹配；以点结尾是前缀，token. 匹配 token 和 token.xxx */
  action?: string;
  /** ts 的范围（毫秒，含两端） */
  from?: number;
  to?: number;
  outcome?: AuditOutcomeFilter;
}

export interface AuditQuery extends AuditFilters {
  limit: number;
  parent?: number;
  /** 只和 parent 一起用：取 id 大于它的子记录（终端命令很多时分页取完） */
  after?: number;
  /** 跳过前面多少条（翻页） */
  offset?: number;
  /** 只取 id 小于它的记录：翻页时固定在第一页的最新一条，新写入的记录不会让页码错位 */
  before?: number;
}

/** 顶层审计记录的筛选条件，列表和计数共用 */
function topFilter(q: AuditQuery): { where: string; binds: unknown[] } {
  const where = ['parent_id IS NULL'];
  const binds: unknown[] = [];
  if (q.connection) {
    where.push('connection = ?');
    binds.push(q.connection);
  }
  if (q.q) {
    // 关键字按子串匹配，不分 ASCII 大小写。用 instr 不用 LIKE：D1 的 LIKE 模式最长 50 字节，
    // 而且 instr 没有通配符，% 和 _ 本来就是普通字符。搜索要扫表，按扫描的行数消耗 D1 读取额度
    const has = (col: string) => `instr(lower(${col}), lower(?)) > 0`;
    where.push(
      `(${has('detail')} OR ${has('actor')} OR ${has('connection')}
        OR (action = 'shell' AND EXISTS (SELECT 1 FROM audit c WHERE c.parent_id = audit.id AND ${has('c.detail')})))`,
    );
    binds.push(q.q, q.q, q.q, q.q);
  }
  if (q.actor) {
    // 同一个身份的几种写法一起算：MCP 调用记成「名字/mcp」，经 Access 的记成「名字(邮箱)」（MCP 时是「名字(邮箱)/mcp」）
    where.push(`(actor = ? OR actor = ? || '/mcp' OR substr(actor, 1, length(?) + 1) = ? || '(')`);
    binds.push(q.actor, q.actor, q.actor, q.actor);
  }
  if (q.action) {
    if (q.action.endsWith('.')) {
      where.push('(action = ? OR instr(action, ?) = 1)');
      binds.push(q.action.slice(0, -1), q.action);
    } else {
      where.push('action = ?');
      binds.push(q.action);
    }
  }
  // 时间范围再换算成 id 边界，外层按 id 倒序扫时只扫这段时间（见 AUDIT_TS_SLACK）。ts 条件照样保留，结果不变
  if (q.from !== undefined) {
    where.push(
      'ts >= ?',
      'id > COALESCE((SELECT id FROM audit INDEXED BY audit_ts WHERE ts < ? AND parent_id IS NULL ORDER BY ts DESC LIMIT 1), 0)',
    );
    binds.push(q.from, q.from - AUDIT_TS_SLACK);
  }
  if (q.to !== undefined) {
    where.push(
      'ts <= ?',
      `id < COALESCE((SELECT id FROM audit INDEXED BY audit_ts WHERE ts > ? AND parent_id IS NULL ORDER BY ts LIMIT 1), ${Number.MAX_SAFE_INTEGER})`,
    );
    binds.push(q.to, q.to + AUDIT_TS_SLACK);
  }
  if (q.outcome) where.push(OUTCOME_SQL[q.outcome]);
  if (q.before !== undefined) {
    where.push('id < ?');
    binds.push(q.before);
  }
  return { where: where.join(' AND '), binds };
}

/** 计数最多往后数这么多条：D1 按扫描的行数计费，审计表很大时也不会每次都扫全表 */
export const AUDIT_COUNT_CAP = 1000;

/** 数到的这些记录按结果分几类：被拒绝（error 403）单列，不算在失败里 */
export interface AuditOutcomeCounts {
  success: number;
  failure: number;
  denied: number;
  running: number;
}

const OUTCOME_DENIED = "outcome LIKE 'error 403:%'";

/**
 * 从这一页开头（before + offset）往后数，最多数 AUDIT_COUNT_CAP 条。
 * 返回的 total 含 offset；more 表示后面还有没数到的。
 * outcomes 是数到的这些记录按结果的分类，和计数在同一次扫描里算，不多读行；没数完（more）时不给
 */
export async function countAudit(
  env: Env,
  q: AuditQuery,
): Promise<{ total: number; more: boolean; outcomes: AuditOutcomeCounts | null }> {
  const { where, binds } = topFilter(q);
  const offset = q.offset ?? 0;
  const sum = (cond: string) => `COALESCE(SUM(CASE WHEN ${cond} THEN 1 ELSE 0 END), 0)`;
  const r = await env.DB.prepare(
    `SELECT COUNT(*) AS n,
       ${sum(OUTCOME_SQL.success)} AS success,
       ${sum(`${OUTCOME_SQL.failure} AND NOT ${OUTCOME_DENIED}`)} AS failure,
       ${sum(OUTCOME_DENIED)} AS denied,
       ${sum(OUTCOME_SQL.running)} AS running
     FROM (SELECT action, outcome FROM audit WHERE ${where} ORDER BY id DESC LIMIT ? OFFSET ?)`,
  )
    .bind(...binds, AUDIT_COUNT_CAP + 1, offset)
    .first<{ n: number } & AuditOutcomeCounts>();
  const n = r?.n ?? 0;
  if (n > AUDIT_COUNT_CAP) return { total: offset + AUDIT_COUNT_CAP, more: true, outcomes: null };
  const outcomes = {
    success: r?.success ?? 0,
    failure: r?.failure ?? 0,
    denied: r?.denied ?? 0,
    running: r?.running ?? 0,
  };
  return { total: offset + n, more: false, outcomes };
}

/** 每次清理最多删这么多条。删一条要写 3-4 行（含索引），免费版每天只能写 10 万行，积压的分几天删完 */
export const AUDIT_PRUNE_MAX = 5000;
export const AUDIT_PRUNE_BATCH = 1000;

/** 取 ts 早于 cutoff 的审计记录（含终端命令子记录），按 id 升序，最多 limit 条 */
export async function selectAuditBatch(env: Env, cutoff: number, limit: number): Promise<ArchiveRow[]> {
  const { results } = await env.DB.prepare(
    `SELECT id, ts, actor, action, connection, detail, outcome, duration_ms, parent_id
     FROM audit WHERE ts < ? ORDER BY id ASC LIMIT ?`,
  )
    .bind(cutoff, limit)
    .all<ArchiveRow>();
  return results;
}

/** 删除 ts 早于 cutoff 且 minId <= id <= maxId 的审计记录，返回删了几条 */
export async function deleteAuditRange(env: Env, cutoff: number, minId: number, maxId: number): Promise<number> {
  const r = await env.DB.prepare('DELETE FROM audit WHERE ts < ? AND id >= ? AND id <= ?')
    .bind(cutoff, minId, maxId)
    .run();
  return r.meta.changes ?? 0;
}

/** 删除 ts 早于 cutoff 的审计记录（含终端命令子记录），返回删了多少条 */
export async function pruneAudit(env: Env, cutoff: number): Promise<{ deleted: number; more: boolean }> {
  let deleted = 0;
  while (deleted < AUDIT_PRUNE_MAX) {
    const r = await env.DB.prepare(
      'DELETE FROM audit WHERE id IN (SELECT id FROM audit WHERE ts < ? ORDER BY ts LIMIT ?)',
    )
      .bind(cutoff, AUDIT_PRUNE_BATCH)
      .run();
    const n = r.meta.changes ?? 0;
    deleted += n;
    if (n < AUDIT_PRUNE_BATCH) return { deleted, more: false };
  }
  return { deleted, more: true };
}

// ---------- 设置 ----------

export async function getSettingRows(env: Env): Promise<Map<string, { value: string; updated_at: number; updated_by: string | null }>> {
  const rows = (
    await env.DB.prepare('SELECT key, value, updated_at, updated_by FROM settings').all<{
      key: string;
      value: string;
      updated_at: number;
      updated_by: string | null;
    }>()
  ).results;
  return new Map(rows.map((r) => [r.key, r]));
}

/** 只取一项设置的值，没设置过返回 null */
export async function getSettingValue(env: Env, key: string): Promise<string | null> {
  const row = await env.DB.prepare('SELECT value FROM settings WHERE key = ?').bind(key).first<{ value: string }>();
  return row?.value ?? null;
}

export async function putSetting(env: Env, key: string, value: string, by: string | null): Promise<void> {
  await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, ?)
     ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
  )
    .bind(key, value, Date.now(), by)
    .run();
}

/**
 * 记下一次清理（exec 输出、终端录像）的结果，返回实际存下的内容。
 * through（早于它的都删了）只增不减：和库里已有的取较大的那个，在同一条语句里做完，不是先读后写。
 * 删除全部和定时清理同时跑时，后写的那次不会把 through 盖小（盖小了，已经删掉的又会被当成没过期）；
 * 其余字段是后写的那次的，也就是「上次清理」。库里原来的值不是合法 JSON 或没有 through 时当 0
 */
export async function putPruneResult<T extends { through: number }>(env: Env, key: string, result: T): Promise<T> {
  const row = await env.DB.prepare(
    `INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?, ?, NULL)
     ON CONFLICT(key) DO UPDATE SET
       value = json_set(excluded.value, '$.through', MAX(
         json_extract(excluded.value, '$.through'),
         CASE WHEN json_valid(settings.value)
           THEN CASE WHEN json_type(settings.value, '$.through') IN ('integer', 'real')
             THEN json_extract(settings.value, '$.through') ELSE 0 END
           ELSE 0 END)),
       updated_at = excluded.updated_at, updated_by = excluded.updated_by
     RETURNING value`,
  )
    .bind(key, JSON.stringify(result), Date.now())
    .first<{ value: string }>();
  if (!row) throw new Error('清理结果写入失败'); // i18n-skip
  return JSON.parse(row.value) as T;
}

export async function listAudit(env: Env, q: AuditQuery): Promise<unknown[]> {
  if (q.parent !== undefined) {
    return (
      await env.DB.prepare('SELECT * FROM audit WHERE parent_id = ? AND id > ? ORDER BY id LIMIT ?')
        .bind(q.parent, q.after ?? 0, q.limit)
        .all()
    ).results;
  }
  const { where, binds } = topFilter(q);
  const stmt = env.DB.prepare(`SELECT * FROM audit WHERE ${where} ORDER BY id DESC LIMIT ? OFFSET ?`).bind(
    ...binds,
    q.limit,
    q.offset ?? 0,
  );
  const rows = (await stmt.all<AuditListRow>()).results;
  const shells = new Map<number, AuditListRow>();
  for (const r of rows) {
    if (r.action !== 'shell') continue;
    r.commands = [];
    r.command_count = 0;
    shells.set(r.id, r);
  }
  const ids = [...shells.keys()];
  for (let i = 0; i < ids.length; i += 90) {
    const chunk = ids.slice(i, i + 90);
    const res = await env.DB.prepare(
      `SELECT id, ts, parent_id, detail, outcome, cnt FROM (
         SELECT id, ts, parent_id, detail, outcome,
                ROW_NUMBER() OVER (PARTITION BY parent_id ORDER BY id DESC) AS rn,
                COUNT(*) OVER (PARTITION BY parent_id) AS cnt
         FROM audit WHERE parent_id IN (${chunk.map(() => '?').join(',')})
       ) WHERE rn <= ? ORDER BY id`,
    )
      .bind(...chunk, SESSION_CMDS)
      .all<{ id: number; ts: number; parent_id: number; detail: string | null; outcome: string; cnt: number }>();
    for (const c of res.results) {
      const p = shells.get(c.parent_id);
      if (!p) continue;
      p.commands!.push({ id: c.id, ts: c.ts, detail: c.detail, outcome: c.outcome });
      p.command_count = c.cnt;
    }
  }
  return rows;
}

// ---------- 密钥库 ----------

export interface KeyPublic {
  id: string;
  name: string;
  keyType: string;
  fingerprint: string;
  publicKey: string;
  comment: string;
  encrypted: boolean;
  createdAt: number;
  createdBy: string;
  usedBy: string[];
}

export function keyToPublic(r: KeyRow, usedBy: string[] = []): KeyPublic {
  return {
    id: r.id,
    name: r.name,
    keyType: r.key_type,
    fingerprint: r.fingerprint,
    publicKey: r.public_key,
    comment: r.comment,
    encrypted: r.encrypted === 1,
    createdAt: r.created_at,
    createdBy: r.created_by,
    usedBy,
  };
}

export async function getKey(env: Env, id: string): Promise<KeyRow | null> {
  return env.DB.prepare('SELECT * FROM ssh_keys WHERE id = ?').bind(id).first<KeyRow>();
}

export async function keyUsers(env: Env, id: string): Promise<string[]> {
  const { results } = await env.DB.prepare('SELECT name FROM connections WHERE key_id = ? ORDER BY name')
    .bind(id)
    .all<{ name: string }>();
  return results.map((r) => r.name);
}

export async function listKeys(env: Env): Promise<KeyPublic[]> {
  const [keys, users] = await env.DB.batch([
    env.DB.prepare('SELECT * FROM ssh_keys ORDER BY name'),
    env.DB.prepare('SELECT key_id, name FROM connections WHERE key_id IS NOT NULL ORDER BY name'),
  ]);
  const byKey = new Map<string, string[]>();
  for (const u of users.results as { key_id: string; name: string }[]) {
    byKey.set(u.key_id, [...(byKey.get(u.key_id) ?? []), u.name]);
  }
  return (keys.results as unknown as KeyRow[]).map((k) => keyToPublic(k, byKey.get(k.id) ?? []));
}

export async function insertKey(env: Env, r: KeyRow): Promise<void> {
  try {
    await env.DB.prepare(
      `INSERT INTO ssh_keys (id, name, key_type, fingerprint, public_key, comment, encrypted, secret_iv, secret_ct,
         created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(r.id, r.name, r.key_type, r.fingerprint, r.public_key, r.comment, r.encrypted, r.secret_iv, r.secret_ct, r.created_at, r.created_by)
      .run();
  } catch (e) {
    if (isUniqueViolation(e)) throw new ConflictError(`密钥名已存在: ${r.name}`);
    throw e;
  }
}

/** 删除密钥；仍被连接使用时抛 ConflictError（D1 的外键约束也会兜底） */
export async function deleteKey(env: Env, id: string): Promise<{ deleted: boolean; usedBy: string[] }> {
  const usedBy = await keyUsers(env, id);
  if (usedBy.length) return { deleted: false, usedBy };
  try {
    const r = await env.DB.prepare('DELETE FROM ssh_keys WHERE id = ?').bind(id).run();
    return { deleted: (r.meta.changes ?? 0) > 0, usedBy: [] };
  } catch (e) {
    if (/FOREIGN KEY/i.test(String((e as Error)?.message))) return { deleted: false, usedBy: await keyUsers(env, id) };
    throw e;
  }
}

// ---------- 网页签发的 API token ----------

export interface TokenRow extends ScopeColumns {
  id: string;
  name: string;
  token_hash: string;
  prefix: string;
  created_at: number;
  created_by: string;
  last_used_at: number | null;
  revoked_at: number | null;
  /** 毫秒时间戳，NULL 表示永不过期 */
  expires_at: number | null;
  /** 次数上限，NULL 表示不限 */
  max_uses: number | null;
  use_count: number;
}

export async function listTokenRows(env: Env): Promise<TokenRow[]> {
  const { results } = await env.DB.prepare(
    'SELECT * FROM api_tokens ORDER BY revoked_at IS NOT NULL, created_at DESC',
  ).all<TokenRow>();
  return results;
}

export async function getTokenRow(env: Env, id: string): Promise<TokenRow | null> {
  return env.DB.prepare('SELECT * FROM api_tokens WHERE id = ?').bind(id).first<TokenRow>();
}

/** 给出的连接名里哪些不存在 */
export async function missingConns(env: Env, names: string[]): Promise<string[]> {
  if (!names.length) return [];
  const { results } = await env.DB.prepare(
    'SELECT j.value AS name FROM json_each(?) j WHERE j.value NOT IN (SELECT name FROM connections)',
  )
    .bind(JSON.stringify(names))
    .all<{ name: string }>();
  return results.map((r) => r.name);
}

/**
 * 写入条件：范围里的机器此刻都存在。和写入放在同一条语句里，
 * 避免「校验通过后机器被删、名字却留在范围里」，以后同名机器重建时旧 token 白拿访问权。
 */
const SCOPE_CONNS_EXIST =
  '(? IS NULL OR NOT EXISTS (SELECT 1 FROM json_each(?) j WHERE j.value NOT IN (SELECT name FROM connections)))';

/** 范围里的机器在写入时已不存在 */
export class ScopeGoneError extends Error {}

export async function insertToken(
  env: Env,
  r: Omit<TokenRow, 'last_used_at' | 'revoked_at' | 'use_count' | keyof ScopeColumns>,
  scope: TokenScope,
): Promise<void> {
  const conns = scope.connections === null ? null : JSON.stringify(scope.connections);
  let res: D1Result;
  try {
    res = await env.DB.prepare(
      `INSERT INTO api_tokens (id, name, token_hash, prefix, created_at, created_by,
         connections, command_whitelist, command_blacklist, expires_at, max_uses)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? WHERE ${SCOPE_CONNS_EXIST}`,
    )
      .bind(
        r.id,
        r.name,
        r.token_hash,
        r.prefix,
        r.created_at,
        r.created_by,
        conns,
        JSON.stringify(scope.commandWhitelist),
        JSON.stringify(scope.commandBlacklist),
        r.expires_at,
        r.max_uses,
        conns,
        conns,
      )
      .run();
  } catch (e) {
    if (isUniqueViolation(e)) {
      // 同名唯一索引只看 revoked_at：过期但没吊销的令牌仍占着名字，提示先吊销它
      const clash = await env.DB.prepare('SELECT expires_at FROM api_tokens WHERE name = ? AND revoked_at IS NULL')
        .bind(r.name)
        .first<{ expires_at: number | null }>();
      if (clash && clash.expires_at !== null && clash.expires_at <= Date.now()) {
        throw new ConflictError(`同名的令牌已过期但还没吊销，先吊销它才能复用这个名字: ${r.name}`);
      }
      throw new ConflictError(`已有同名的有效 token: ${r.name}`);
    }
    throw e;
  }
  if ((res.meta.changes ?? 0) === 0) throw new ScopeGoneError('指定的机器不存在');
}

/**
 * 修改未吊销 token 的范围、有效期和次数上限，只动 patch 里出现的字段（已用次数不能改）。返回修改后的行；
 * token 不存在、已吊销，或者范围里的机器此刻不存在时返回 null（调用方再查原因）。
 */
export async function updateToken(
  env: Env,
  id: string,
  patch: {
    connections?: string[] | null;
    commandWhitelist?: string[];
    commandBlacklist?: string[];
    expiresAt?: number | null;
    maxUses?: number | null;
  },
): Promise<TokenRow | null> {
  const sets: string[] = [];
  const binds: unknown[] = [];
  let guard = '';
  const guardBinds: unknown[] = [];
  if (patch.connections !== undefined) {
    const conns = patch.connections === null ? null : JSON.stringify(patch.connections);
    sets.push('connections = ?');
    binds.push(conns);
    guard = ` AND ${SCOPE_CONNS_EXIST}`;
    guardBinds.push(conns, conns);
  }
  if (patch.commandWhitelist !== undefined) {
    sets.push('command_whitelist = ?');
    binds.push(JSON.stringify(patch.commandWhitelist));
  }
  if (patch.commandBlacklist !== undefined) {
    sets.push('command_blacklist = ?');
    binds.push(JSON.stringify(patch.commandBlacklist));
  }
  if (patch.expiresAt !== undefined) {
    sets.push('expires_at = ?');
    binds.push(patch.expiresAt);
  }
  if (patch.maxUses !== undefined) {
    sets.push('max_uses = ?');
    binds.push(patch.maxUses);
  }
  if (!sets.length) return null;
  return env.DB.prepare(`UPDATE api_tokens SET ${sets.join(', ')} WHERE id = ? AND revoked_at IS NULL${guard} RETURNING *`)
    .bind(...binds, id, ...guardBinds)
    .first<TokenRow>();
}

export async function revokeToken(env: Env, id: string): Promise<TokenRow | null> {
  return env.DB.prepare('UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL RETURNING *')
    .bind(Date.now(), id)
    .first<TokenRow>();
}

/** 鉴权时要的列：id、名字、范围三列、有效期和次数 */
export type ActiveTokenRow = { id: string; name: string; expires_at: number | null; max_uses: number | null; use_count: number } & ScopeColumns;

/** 按哈希找未吊销的 token（过期与否由调用方判断，好给出不同的报错） */
export async function findActiveToken(env: Env, hash: string): Promise<ActiveTokenRow | null> {
  return env.DB.prepare(
    `SELECT id, name, connections, command_whitelist, command_blacklist, expires_at, max_uses, use_count
     FROM api_tokens WHERE token_hash = ? AND revoked_at IS NULL`,
  )
    .bind(hash)
    .first<ActiveTokenRow>();
}

/**
 * 占一次使用次数：一条带条件的 UPDATE，未吊销、没过期、次数没用完才加一，并发请求也不会超额。
 * 成功返回加一后的次数；条件不满足返回 null（调用方用 tokenLimitRow 查原因）。写失败会抛错。
 */
export async function consumeTokenUse(env: Env, id: string, now: number): Promise<{ use_count: number } | null> {
  return env.DB.prepare(
    `UPDATE api_tokens SET use_count = use_count + 1
     WHERE id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)
       AND (max_uses IS NULL OR use_count < max_uses)
     RETURNING use_count`,
  )
    .bind(id, now)
    .first<{ use_count: number }>();
}

/** 占次数失败后查原因用 */
export async function tokenLimitRow(
  env: Env,
  id: string,
): Promise<{ revoked_at: number | null; expires_at: number | null; max_uses: number | null; use_count: number } | null> {
  return env.DB.prepare('SELECT revoked_at, expires_at, max_uses, use_count FROM api_tokens WHERE id = ?')
    .bind(id)
    .first();
}

/** 记录最近使用时间，每个 token 每分钟最多写一次 */
export async function touchToken(env: Env, id: string): Promise<void> {
  const now = Date.now();
  try {
    await env.DB.prepare(
      'UPDATE api_tokens SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)',
    )
      .bind(now, id, now - 60_000)
      .run();
  } catch (err) {
    console.error('touch token failed', (err as Error)?.message);
  }
}

// ---------- 总览统计 ----------

export interface OverviewQueryData {
  machines: { total: number };
  tokens: TokenStats;
  activity: ActivityBucket[];
  totals: OverviewTotals;
  topMachines: TopMachine[];
  topActors: TopActor[];
  topActions: TopAction[];
  recentFailures: RecentFailure[];
}

function prep(env: Env, q: SqlQuery): D1PreparedStatement {
  const s = env.DB.prepare(q.sql);
  return q.binds.length ? s.bind(...q.binds) : s;
}

/** 一次 D1 batch 取出总览页需要的全部汇总数据（只读，不写审计） */
export async function getOverviewData(env: Env, w: RangeWindow, now: number): Promise<OverviewQueryData> {
  const [machinesRes, tokensRes, statsRes, failuresRes] = await env.DB.batch([
    prep(env, machinesCountSql()),
    prep(env, tokenStatsSql(now)),
    prep(env, windowStatsSql(w)),
    prep(env, recentFailuresSql(w, 10)),
  ]);
  const mRow = (machinesRes.results[0] ?? {}) as { total?: number };
  const tRow = (tokensRes.results[0] ?? {}) as Partial<TokenStats>;
  const { activity, topMachines, topActors, topActions } = summarizeWindow(statsRes.results as unknown as WindowStatRow[], w, 5);
  const recentFailures = (failuresRes.results as unknown as RecentFailure[]).map((r) => ({
    id: Number(r.id),
    ts: Number(r.ts),
    actor: String(r.actor ?? ''),
    action: String(r.action ?? ''),
    connection: r.connection ?? null,
    outcome: String(r.outcome ?? '').slice(0, 200),
  }));
  return {
    machines: { total: Number(mRow.total) || 0 },
    tokens: {
      active: Number(tRow.active) || 0,
      expiringSoon: Number(tRow.expiringSoon) || 0,
      nearLimit: Number(tRow.nearLimit) || 0,
      exhausted: Number(tRow.exhausted) || 0,
      expired: Number(tRow.expired) || 0,
      revoked: Number(tRow.revoked) || 0,
    },
    activity,
    totals: sumTotals(activity),
    topMachines,
    topActors,
    topActions,
    recentFailures,
  };
}
