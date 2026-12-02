// 审计页的筛选和导出：筛选条件和地址栏 hash 互转、换成接口参数，按筛选条件分页拉取，生成 CSV / JSON Lines。
// 全是纯函数（不碰 DOM、不调 t()），node 里可以直接单测（test/unit-audit-export.mjs）。

/** 时间范围：全部、最近 24 小时 / 7 天 / 30 天、自定义 */
export const RANGES = ['', '24h', '7d', '30d', 'custom'];
const RANGE_MS = { '24h': 86_400_000, '7d': 7 * 86_400_000, '30d': 30 * 86_400_000 };

/** 结果：全部、成功、失败、进行中（分法见 docs/web-ui-api.md） */
export const OUTCOMES = ['', 'success', 'failure', 'running'];

/** 关键字最长 200 个字符，和网关一致 */
export const Q_MAX = 200;

/** 导出最多这么多行（含终端会话里的命令），超了截断并告诉用户 */
export const EXPORT_MAX_ROWS = 100_000;
/** 导出时每页取这么多条顶层记录；终端命令每次取这么多条 */
export const EXPORT_PAGE_SIZE = 1000;
export const CHILD_PAGE_SIZE = 5000;

const FILTER_KEYS = ['q', 'connection', 'actor', 'action', 'range', 'from', 'to', 'outcome'];

export function emptyFilters() {
  return { q: '', connection: '', actor: '', action: '', range: '', from: '', to: '', outcome: '' };
}

const LOCAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/;

/** datetime-local 的值（本地时间，精确到分钟）是否合法 */
function validLocal(v) {
  return typeof v === 'string' && LOCAL_RE.test(v) && Number.isFinite(new Date(v).getTime()) ? v : '';
}

/** 从地址栏 hash 的查询参数读筛选条件；认不出的值当没有 */
export function filtersFromQuery(query) {
  const get = (k) => {
    const v = query.get(k);
    return typeof v === 'string' ? v : '';
  };
  const f = emptyFilters();
  f.q = get('q').trim().slice(0, Q_MAX);
  f.connection = get('connection');
  f.actor = get('actor');
  f.action = get('action');
  f.range = RANGES.includes(get('range')) ? get('range') : '';
  if (f.range === 'custom') {
    f.from = validLocal(get('from'));
    f.to = validLocal(get('to'));
    if (!f.from && !f.to) f.range = '';
  }
  f.outcome = OUTCOMES.includes(get('outcome')) ? get('outcome') : '';
  return f;
}

/** 时间范围是否生效：选了自定义但起止都没填等于没选 */
export function rangeActive(f) {
  return Boolean(f.range) && (f.range !== 'custom' || Boolean(f.from || f.to));
}

/** 筛选条件写成 hash 的查询串（不带 ?）：空值不写，顺序固定；只有自定义时间范围才写 from / to */
export function filtersToQuery(f) {
  const qs = new URLSearchParams();
  for (const k of FILTER_KEYS) {
    if ((k === 'range' || k === 'from' || k === 'to') && !rangeActive(f)) continue;
    if ((k === 'from' || k === 'to') && f.range !== 'custom') continue;
    if (f[k]) qs.set(k, f[k]);
  }
  return qs.toString();
}

/** 关键字之外生效的筛选条件有几个（筛选按钮上的数字） */
export function activeFilterCount(f) {
  return ['connection', 'actor', 'action', 'outcome'].filter((k) => f[k]).length + (rangeActive(f) ? 1 : 0);
}

/** 有没有任何筛选条件（含关键字） */
export function hasFilters(f) {
  return Boolean(f.q) || activeFilterCount(f) > 0;
}

/** 本地时间（datetime-local 的值）转毫秒；不合法返回 undefined */
export function localToMs(v) {
  if (!validLocal(v)) return undefined;
  return new Date(v).getTime();
}

/** 毫秒转 datetime-local 的值（本地时间，精确到分钟） */
export function msToLocal(ms) {
  const d = new Date(ms);
  if (!Number.isFinite(d.getTime())) return '';
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/**
 * 筛选条件换成接口参数：{ q, connection, actor, action, from, to, outcome }，没有的不写。
 * 最近 24 小时这类相对范围按 now 算；自定义的结束时间包含那一分钟（到 59.999 秒）
 */
export function filtersToApi(f, now = Date.now()) {
  const out = {};
  for (const k of ['q', 'connection', 'actor', 'action', 'outcome']) if (f[k]) out[k] = f[k];
  if (RANGE_MS[f.range]) out.from = now - RANGE_MS[f.range];
  else if (f.range === 'custom') {
    const from = localToMs(f.from);
    const to = localToMs(f.to);
    if (from !== undefined) out.from = from;
    if (to !== undefined) out.to = to + 59_999;
  }
  return out;
}

// ---------- 生成文件 ----------

/** 导出的列（CSV 表头和 JSON Lines 的字段，顺序一致） */
export const EXPORT_COLUMNS = ['id', 'time', 'ts', 'actor', 'action', 'connection', 'detail', 'outcome', 'duration_ms', 'parent_id'];

const isoTime = (ts) => (Number.isFinite(ts) ? new Date(ts).toISOString() : '');

/** 一条记录整理成导出的字段：time 是 UTC 的 ISO 时间，缺的字段是 null */
export function exportRecord(r) {
  return {
    id: r.id ?? null,
    time: isoTime(r.ts),
    ts: r.ts ?? null,
    actor: r.actor ?? null,
    action: r.action ?? null,
    connection: r.connection ?? null,
    detail: r.detail ?? null,
    outcome: r.outcome ?? null,
    duration_ms: r.duration_ms ?? null,
    parent_id: r.parent_id ?? null,
  };
}

/**
 * CSV 的一格：null 是空格子。文字以 = + - @ 制表符或回车开头时前面加 '，防止 Excel 当公式执行；
 * 带逗号、分号、引号、换行的用双引号包起来，里面的双引号写两遍。
 * 分号也包：列表分隔符是分号的区域设置下，Excel 按分号拆列，不包的话拆出来的后半段可能以 = 开头
 */
export function csvCell(v) {
  if (v === null || v === undefined) return '';
  let s = String(v);
  if (typeof v === 'string' && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  if (/[",;\r\n]/.test(s)) s = `"${s.replace(/"/g, '""')}"`;
  return s;
}

/** CSV 的一行（CRLF 结尾） */
export function csvLine(values) {
  return `${values.map(csvCell).join(',')}\r\n`;
}

/** 整份 CSV：UTF-8 BOM（Excel 打开中文不乱码）+ 表头 + 每条记录一行 */
export function toCsv(rows) {
  let out = `\uFEFF${csvLine(EXPORT_COLUMNS)}`;
  for (const r of rows) {
    const rec = exportRecord(r);
    out += csvLine(EXPORT_COLUMNS.map((k) => rec[k]));
  }
  return out;
}

/** 整份 JSON Lines：每条记录一行 JSON */
export function toJsonl(rows) {
  let out = '';
  for (const r of rows) out += `${JSON.stringify(exportRecord(r))}\n`;
  return out;
}

/** 文件名带本地时间：cfssh-audit-20261201-153012.csv */
export function exportFileName(format, now = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  const d = now;
  const stamp = `${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
  return `cfssh-audit-${stamp}.${format === 'jsonl' ? 'jsonl' : 'csv'}`;
}

// ---------- 分页拉取 ----------

/**
 * 按筛选条件分页拉取要导出的记录，返回 { rows, truncated, cancelled }。rows 是平铺的：
 * 顶层记录按 id 倒序，终端会话的命令（action=shell.cmd，parent_id 指向会话）紧跟在会话后面、按时间正序。
 *
 * - fetchPage({ before, limit })：取 id 小于 before 的顶层记录（id 倒序），筛选条件由调用方带上。
 * - fetchChildren({ parent, after, limit })：取终端会话 id 大于 after 的命令（id 正序）。
 *   列表里每个会话最多附带最近 200 条命令，不全时用它整份取，不会被截断。
 * - before：快照游标（导出登记那条审计的 id），比它新的记录不导出。
 * - max：最多导出这么多行（含命令），还有没导出的时 truncated 为真。
 * - signal：AbortSignal，取消后在下一次请求前停下，cancelled 为真。
 * - onProgress({ rows, ts })：每取完一页调一次，ts 是已经导出到的最早时间。
 */
export async function collectAuditRows({
  before,
  fetchPage,
  fetchChildren,
  max = EXPORT_MAX_ROWS,
  pageSize = EXPORT_PAGE_SIZE,
  childPageSize = CHILD_PAGE_SIZE,
  signal,
  onProgress,
}) {
  const rows = [];
  let cursor = before;
  const stopped = () => Boolean(signal && signal.aborted);
  const result = (extra) => ({ rows, truncated: false, cancelled: false, ...extra });

  for (;;) {
    if (stopped()) return result({ cancelled: true });
    const page = await fetchPage({ before: cursor, limit: pageSize });
    for (const r of page) {
      if (rows.length >= max) return result({ truncated: true });
      const { commands, command_count: count, run: _stats, ...top } = r;
      rows.push(top);
      // 终端会话里敲的命令、任务里的每一步都跟在后面
      if ((r.action !== 'shell' && r.action !== 'run') || !(count > 0)) continue;
      const embedded = Array.isArray(commands) ? commands : [];
      let kids;
      if (embedded.length >= count) {
        kids = embedded.map((c) => ({
          id: c.id,
          ts: c.ts,
          actor: r.actor,
          action: c.action || 'shell.cmd',
          connection: r.connection,
          detail: c.detail,
          outcome: c.outcome,
          duration_ms: c.duration_ms ?? null,
          parent_id: r.id,
        }));
      } else {
        kids = [];
        let after = 0;
        for (;;) {
          if (stopped()) return result({ cancelled: true });
          const chunk = await fetchChildren({ parent: r.id, after, limit: childPageSize });
          kids.push(...chunk);
          if (chunk.length < childPageSize) break;
          after = chunk[chunk.length - 1].id;
        }
      }
      for (const k of kids) {
        if (rows.length >= max) return result({ truncated: true });
        rows.push(k);
      }
    }
    if (onProgress) onProgress({ rows: rows.length, ts: page.length ? page[page.length - 1].ts : null });
    if (page.length < pageSize) return result();
    cursor = page[page.length - 1].id;
  }
}
