// 审计归档的纯逻辑：分批取出、JSONL+gzip 编码、写 R2 后再删除。
//
// 本文件不能有运行时 import：单元测试用 Node 直接加载 .ts。

export interface ArchiveRow {
  id: number;
  ts: number;
  actor: string;
  action: string;
  connection: string | null;
  detail: string | null;
  outcome: string | null;
  duration_ms: number | null;
  parent_id: number | null;
}

export interface ArchiveDeps {
  /** ts < cutoff 的记录（含子记录），按 id 升序，最多 limit 条 */
  selectBatch(cutoff: number, limit: number): Promise<ArchiveRow[]>;
  /** 写一个 R2 对象；失败就抛异常 */
  put(key: string, body: Uint8Array, meta: Record<string, string>): Promise<void>;
  /** 删除 ts < cutoff 且 minId <= id <= maxId 的记录，返回删了几条 */
  deleteRange(cutoff: number, minId: number, maxId: number): Promise<number>;
}

export interface ArchiveResult {
  deleted: number;
  archived: number;
  objects: string[];
  more: boolean;
  error?: string;
}

const ARCHIVE_KEY_MAX = 256;
const ARCHIVE_KEY_RE = /^audit\/[A-Za-z0-9/_.-]+\.jsonl\.gz$/;
const ARCHIVE_PREFIX = 'audit/';
const LIST_BATCH = 1000;
const LIST_CALL_CAP = 30;

export interface ArchiveListItem {
  key: string;
  size: number;
  uploaded: number;
  rows: number | null;
  minId: number | null;
  maxId: number | null;
  minTs: number | null;
  maxTs: number | null;
}

export interface ArchiveListObject {
  key: string;
  size: number;
  uploaded: Date;
  customMetadata?: Record<string, string>;
}

export interface ArchiveListPage {
  objects: ArchiveListObject[];
  delimitedPrefixes: string[];
  truncated: boolean;
  cursor?: string;
}

export interface ArchiveListSource {
  list(options?: {
    prefix?: string;
    delimiter?: string;
    limit?: number;
    cursor?: string;
    include?: ('httpMetadata' | 'customMetadata')[];
  }): Promise<ArchiveListPage>;
}

function parseMetaInt(meta: Record<string, string> | undefined, field: string): number | null {
  const raw = meta?.[field];
  if (raw === undefined) return null;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : null;
}

function toArchiveItem(o: ArchiveListObject): ArchiveListItem {
  return {
    key: o.key,
    size: o.size,
    uploaded: o.uploaded.getTime(),
    rows: parseMetaInt(o.customMetadata, 'rows'),
    minId: parseMetaInt(o.customMetadata, 'minId'),
    maxId: parseMetaInt(o.customMetadata, 'maxId'),
    minTs: parseMetaInt(o.customMetadata, 'minTs'),
    maxTs: parseMetaInt(o.customMetadata, 'maxTs'),
  };
}

/**
 * 按 key 倒序（新的在前）分页列出 audit/ 下的 .jsonl.gz 归档对象。
 * 桶内对象不超过 1000 个时只调一次 R2 list；超过 1000 个时按年/月/日前缀逐层倒序展开并按游标剪枝。
 * cursor 为上一页最后一条的 key，只返回 key 严格小于它的对象。
 */
export async function listArchiveObjects(
  source: ArchiveListSource,
  opts: { limit: number; cursor?: string },
): Promise<{ items: ArchiveListItem[]; cursor: string | null }> {
  const limit = Math.max(1, opts.limit);
  const target = limit + 1;
  const beforeKey = opts.cursor;
  const collected: ArchiveListObject[] = [];
  let calls = 0;

  const pushIfMatch = (o: ArchiveListObject) => {
    if (collected.length >= target) return;
    if (!o.key.endsWith('.jsonl.gz')) return;
    if (beforeKey && o.key >= beforeKey) return;
    collected.push(o);
  };

  async function collect(prefix: string): Promise<void> {
    if (collected.length >= target || calls >= LIST_CALL_CAP) return;
    if (beforeKey && prefix >= beforeKey) return;

    calls++;
    const flat = await source.list({ prefix, limit: LIST_BATCH, include: ['customMetadata'] });
    if (!flat.truncated) {
      for (let i = flat.objects.length - 1; i >= 0 && collected.length < target; i--) {
        pushIfMatch(flat.objects[i]);
      }
      return;
    }

    // 子树超过 1000 个对象：用 delimiter='/' 拆出子前缀并按字典序倒序递归
    const subPrefixes: string[] = [];
    const directObjs: ArchiveListObject[] = [];
    let delimCursor: string | undefined;
    for (;;) {
      if (calls >= LIST_CALL_CAP) break;
      calls++;
      const res = await source.list({
        prefix,
        delimiter: '/',
        limit: LIST_BATCH,
        cursor: delimCursor,
        include: ['customMetadata'],
      });
      for (const p of res.delimitedPrefixes) subPrefixes.push(p);
      for (const o of res.objects) directObjs.push(o);
      if (!res.truncated || !res.cursor) break;
      delimCursor = res.cursor;
    }

    if (subPrefixes.length > 0) {
      type Entry = { key: string; prefix?: string; obj?: ArchiveListObject };
      const entries: Entry[] = [
        ...subPrefixes.map((p) => ({ key: p, prefix: p })),
        ...directObjs.map((o) => ({ key: o.key, obj: o })),
      ];
      entries.sort((a, b) => (a.key < b.key ? 1 : a.key > b.key ? -1 : 0));
      for (const e of entries) {
        if (collected.length >= target || calls >= LIST_CALL_CAP) break;
        if (e.obj) pushIfMatch(e.obj);
        else if (e.prefix) await collect(e.prefix);
      }
      return;
    }

    // 叶子目录内超过 1000 个对象：沿平铺列表翻完剩余页再倒序取
    const all = [...flat.objects];
    let flatCursor = flat.cursor;
    while (flatCursor && calls < LIST_CALL_CAP) {
      calls++;
      const more = await source.list({
        prefix,
        limit: LIST_BATCH,
        cursor: flatCursor,
        include: ['customMetadata'],
      });
      for (const o of more.objects) all.push(o);
      flatCursor = more.truncated ? more.cursor : undefined;
    }
    for (let i = all.length - 1; i >= 0 && collected.length < target; i--) {
      pushIfMatch(all[i]);
    }
  }

  await collect(ARCHIVE_PREFIX);

  const hasMore = collected.length > limit;
  const page = hasMore ? collected.slice(0, limit) : collected;
  return {
    items: page.map(toArchiveItem),
    cursor: hasMore ? page[page.length - 1].key : null,
  };
}

/** 校验归档对象 key：必须以 audit/ 开头、.jsonl.gz 结尾、不含路径穿越与控制字符 */
export function isValidArchiveKey(key: string): boolean {
  if (!key || key.length > ARCHIVE_KEY_MAX) return false;
  if (!ARCHIVE_KEY_RE.test(key)) return false;
  if (key.includes('..') || key.includes('//') || key.includes('/./')) return false;
  return true;
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

function padId(id: number): string {
  return String(id).padStart(12, '0');
}

function errMsg(e: unknown): string {
  if (e instanceof Error && e.message) return e.message;
  return String(e);
}

/** 对象 key：audit/<第一条记录 ts 的 UTC 日期 YYYY/MM/DD>/<最小 id>-<最大 id>.jsonl.gz，id 补零到 12 位 */
export function archiveKey(rows: ArchiveRow[]): string {
  if (rows.length === 0) throw new Error('归档记录为空');
  const d = new Date(rows[0].ts);
  const yyyy = String(d.getUTCFullYear()).padStart(4, '0');
  const mm = pad2(d.getUTCMonth() + 1);
  const dd = pad2(d.getUTCDate());
  let minId = rows[0].id;
  let maxId = rows[0].id;
  for (let i = 1; i < rows.length; i++) {
    const id = rows[i].id;
    if (id < minId) minId = id;
    if (id > maxId) maxId = id;
  }
  return `audit/${yyyy}/${mm}/${dd}/${padId(minId)}-${padId(maxId)}.jsonl.gz`;
}

function serializeRow(r: ArchiveRow): string {
  return JSON.stringify({
    id: r.id,
    ts: r.ts,
    actor: r.actor,
    action: r.action,
    connection: r.connection ?? null,
    detail: r.detail ?? null,
    outcome: r.outcome ?? null,
    duration_ms: r.duration_ms ?? null,
    parent_id: r.parent_id ?? null,
  });
}

function serializeArchive(rows: ArchiveRow[]): Uint8Array {
  if (rows.length === 0) return new Uint8Array(0);
  const lines = new Array<string>(rows.length);
  for (let i = 0; i < rows.length; i++) lines[i] = serializeRow(rows[i]);
  return new TextEncoder().encode(lines.join('\n') + '\n');
}

async function transformBytes(
  input: Uint8Array,
  stream: TransformStream<ArrayBuffer | ArrayBufferView, Uint8Array>,
): Promise<Uint8Array> {
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      if (input.byteLength > 0) controller.enqueue(input);
      controller.close();
    },
  }).pipeThrough(stream);
  return new Uint8Array(await new Response(readable).arrayBuffer());
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(buf);
  let hex = '';
  for (let i = 0; i < bytes.length; i++) hex += bytes[i].toString(16).padStart(2, '0');
  return hex;
}

/** 每行一条 JSON（字段顺序同 ArchiveRow），用 CompressionStream('gzip') 压缩 */
export async function encodeArchive(rows: ArchiveRow[]): Promise<Uint8Array> {
  return transformBytes(serializeArchive(rows), new CompressionStream('gzip'));
}

/** 解压 gzip 并逐行还原 ArchiveRow 数组 */
export async function decodeArchive(body: Uint8Array): Promise<ArchiveRow[]> {
  const raw = await transformBytes(body, new DecompressionStream('gzip'));
  if (raw.byteLength === 0) return [];
  const text = new TextDecoder().decode(raw);
  const rows: ArchiveRow[] = [];
  for (const line of text.split('\n')) {
    if (!line) continue;
    rows.push(JSON.parse(line) as ArchiveRow);
  }
  return rows;
}

/** 一批一批处理：取一批 → 编码 → put 成功 → 删这一批；put 失败就停，这一批一条都不删 */
export async function archiveAndPrune(
  deps: ArchiveDeps,
  cutoff: number,
  opts: { batch: number; max: number },
): Promise<ArchiveResult> {
  let deleted = 0;
  let archived = 0;
  const objects: string[] = [];

  if (opts.batch <= 0 || opts.max <= 0) {
    return { deleted, archived, objects, more: false };
  }

  while (archived < opts.max) {
    const limit = Math.min(opts.batch, opts.max - archived);
    let rows: ArchiveRow[];
    try {
      rows = await deps.selectBatch(cutoff, limit);
    } catch (e) {
      return { deleted, archived, objects, more: false, error: `读取审计记录失败: ${errMsg(e)}` };
    }
    if (rows.length === 0) return { deleted, archived, objects, more: false };

    let minId = rows[0].id;
    let maxId = rows[0].id;
    let minTs = rows[0].ts;
    let maxTs = rows[0].ts;
    for (let i = 1; i < rows.length; i++) {
      const r = rows[i];
      if (r.id < minId) minId = r.id;
      if (r.id > maxId) maxId = r.id;
      if (r.ts < minTs) minTs = r.ts;
      if (r.ts > maxTs) maxTs = r.ts;
    }

    const key = archiveKey(rows);
    const raw = serializeArchive(rows);
    const [sha256, body] = await Promise.all([sha256Hex(raw), transformBytes(raw, new CompressionStream('gzip'))]);
    const meta: Record<string, string> = {
      rows: String(rows.length),
      minId: String(minId),
      maxId: String(maxId),
      minTs: String(minTs),
      maxTs: String(maxTs),
      sha256,
    };

    try {
      await deps.put(key, body, meta);
    } catch (e) {
      return { deleted, archived, objects, more: false, error: `写入归档失败: ${errMsg(e)}` };
    }
    archived += rows.length;
    objects.push(key);

    let n: number;
    try {
      n = await deps.deleteRange(cutoff, minId, maxId);
    } catch (e) {
      return { deleted, archived, objects, more: false, error: `删除已归档记录失败: ${errMsg(e)}` };
    }
    deleted += n;

    if (rows.length < limit) return { deleted, archived, objects, more: false };
    if (n === 0) return { deleted, archived, objects, more: false, error: '已归档记录未能从数据库删除' };
  }

  return { deleted, archived, objects, more: true };
}
